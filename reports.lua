-- Audit event queue and batch reporter for a legacy Bazaar Compute server:
-- normalizes strict AuditInfo/AuditFailure/AuditContext fields in place, adapts
-- renamed events and timestamps, protects content deltas from omission crashes,
-- and isolates HTTP 422 poison-pill records without wedging the queue.
local bcn <const> = require "bcn"
local link <const> = require "link"

local reports = {}

local NULL <const> = bcn.json.null
local BATCH_BYTES <const> = 512 * 1024
local UNIX_MS_FLOOR <const> = 1000000000000

local TOP_ALLOWED <const> = {
	id = true,
	run_id = true,
	sequence = true,
	event_name = true,
	occurred_at_ms = true,
	observed_at_ms = true,
	monotonic_ns = true,
	context = true,
	payload = true,
	level = true,
	error = true,
}

local CONTEXT_ALLOWED <const> = {
	agent_id = true,
	channel = true,
	connection = true,
	harness = true,
	target_kind = true,
	thread_id = true,
	message_id = true,
	sender_id = true,
	session_id = true,
	turn_id = true,
	call_id = true,
	provider_session_id = true,
	provider_turn_id = true,
}

local VALID_DELTA_KINDS <const> = {
	agent_message = true,
	plan = true,
	reasoning_text = true,
	reasoning_summary = true,
}

local COMPACTION_RENAMES <const> = {
	["harness.context.compaction.started"] = {
		event_name = "harness.compaction.started",
		payload_type = "compaction.started",
	},
	["harness.context.compaction.completed"] = {
		event_name = "harness.compaction.completed",
		payload_type = "compaction.completed",
	},
}

local Reports = {}
Reports.__index = Reports

function reports.new(lnk, on_rejected)
	return setmetatable({
		link = lnk,
		on_rejected = on_rejected,
		q_run = {},
		q_seq = {},
		q_json = {},
		head = 1,
		tail = 0,
		bytes = 0,
		dropped = 0,
		single_mode = false,
		wait_co = nil,
		last_run_id = nil,
		last_prefix = nil,
		last_env_len = 0,
		batch_buf = {},
	}, Reports)
end

function Reports:envelope(run_id)
	if run_id ~= self.last_run_id then
		self.last_run_id = run_id
		self.last_prefix = '{"run_id":' .. bcn.json.encode(run_id) .. ',"events":['
		self.last_env_len = #self.last_prefix + 2
	end
	return self.last_prefix, self.last_env_len
end

function Reports:stop()
	local co = self.wait_co
	if co ~= nil then
		self.wait_co = nil
		bcn.wakeup(co)
	end
end

-- Normalize freshly decoded audit record and its context in place to avoid
-- per-event table allocations on high-frequency streams.
local function adapt_event_in_place(ev, run_id, sequence)
	local event_name = ev.event_name
	if type(event_name) ~= "string" then
		return nil
	end
	for k in pairs(ev) do
		if not TOP_ALLOWED[k] then
			ev[k] = nil
		end
	end
	ev.run_id = run_id
	ev.sequence = sequence

	local ctx = ev.context
	if type(ctx) == "table" then
		for k, v in pairs(ctx) do
			if not CONTEXT_ALLOWED[k] or type(v) ~= "string" then
				ctx[k] = nil
			end
		end
		if ctx.agent_id == nil then
			ctx.agent_id = ""
		end
	else
		ctx = { agent_id = "" }
		ev.context = ctx
	end

	local payload = ev.payload
	if payload == nil then
		payload = NULL
		ev.payload = payload
	end

	local rename <const> = COMPACTION_RENAMES[event_name]
	if rename ~= nil then
		ev.event_name = rename.event_name
		if type(payload) == "table" and type(payload.payload) == "table" then
			payload.payload.type = rename.payload_type
		end
	elseif event_name == "harness.pool.banned" then
		if type(payload) ~= "table" then
			ev.payload = {}
		elseif type(payload.ban_until_ms) == "number" and payload.ban_until_ms < UNIX_MS_FLOOR then
			payload.ban_until_ms = math.floor(bcn.now() + (payload.ban_until_ms - bcn.monotonic_ms()))
		end
	elseif event_name == "channel.connection.connected" or event_name == "channel.connection.failed" then
		if type(payload) ~= "table" then
			ev.payload = {}
		end
	elseif event_name == "harness.content.delta" then
		if ctx.turn_id ~= nil then
			local inner = type(payload) == "table" and payload.payload or nil
			if type(payload) ~= "table"
				or type(payload.session_id) ~= "string"
				or type(payload.turn_id) ~= "string"
				or type(inner) ~= "table"
				or inner.type ~= "content.delta"
				or not VALID_DELTA_KINDS[inner.kind] then
				ctx.turn_id = nil
			elseif type(inner.text) ~= "string" then
				inner.text = ""
			end
		end
	elseif event_name:find("channel.outbound.", 1, true) == 1 then
		if type(payload) == "table" and type(payload.correlation) == "table" then
			local corr <const> = payload.correlation
			if ctx.session_id == nil then
				local sid = corr.runtime_session_id or corr.session_id
				if type(sid) == "string" then
					ctx.session_id = sid
				end
			end
			if ctx.turn_id == nil and type(corr.turn_id) == "string" then
				ctx.turn_id = corr.turn_id
			end
			if ctx.message_id == nil then
				local mid = corr.outbound_message_id or corr.message_id
				if type(mid) == "string" then
					ctx.message_id = mid
				end
			end
		end
	end

	local err_obj = ev.error
	if ev.level == "error" and type(err_obj) == "table" and type(err_obj.kind) == "string" and err_obj.kind ~= "" then
		for k, v in pairs(err_obj) do
			if k ~= "kind" and (k ~= "message" or type(v) ~= "string") then
				err_obj[k] = nil
			end
		end
	else
		ev.level = "info"
		ev.error = nil
	end
	return ev
end

function Reports:put(run_id, sequence, json_line)
	if self.link.stopping or type(run_id) ~= "string" or type(sequence) ~= "number" or type(json_line) ~= "string" then
		return
	end
	-- a full queue drops the record anyway; skip decoding and re-encoding it first
	if self.bytes >= BATCH_BYTES then
		self.dropped = self.dropped + 1
		return
	end
	local ok_dec, decoded = pcall(bcn.json.decode, json_line)
	if not ok_dec or type(decoded) ~= "table" then
		return
	end
	local ev = adapt_event_in_place(decoded, run_id, sequence)
	if ev == nil then
		return
	end
	local ok_enc, encoded = pcall(bcn.json.encode, ev)
	if not ok_enc or type(encoded) ~= "string" then
		return
	end
	local _, env_len = self:envelope(run_id)
	if env_len + #encoded > BATCH_BYTES then
		if ev.event_name == "harness.content.delta"
			and ev.context.turn_id ~= nil
			and type(ev.payload) == "table"
			and type(ev.payload.payload) == "table" then
			-- Keep a valid ContentDelta wrapper because the legacy activity ledger
			-- validates harness.content.delta without checking the omitted sentinel.
			ev.payload.payload.text = ""
		else
			local payload_bytes = 4
			if ev.payload ~= nil and ev.payload ~= NULL then
				local ok_p, enc_p = pcall(bcn.json.encode, ev.payload)
				payload_bytes = (ok_p and type(enc_p) == "string") and #enc_p or 0
			end
			ev.payload = { omitted = payload_bytes }
		end
		local ok_compact, compact = pcall(bcn.json.encode, ev)
		if ok_compact and type(compact) == "string" then
			encoded = compact
		end
	end
	local size <const> = #encoded
	if env_len + size > BATCH_BYTES or self.bytes + size > BATCH_BYTES then
		self.dropped = self.dropped + 1
		return
	end
	local tail <const> = self.tail + 1
	self.tail = tail
	self.q_run[tail] = run_id
	self.q_seq[tail] = sequence
	self.q_json[tail] = encoded
	self.bytes = self.bytes + size
	local co = self.wait_co
	if co ~= nil then
		self.wait_co = nil
		bcn.wakeup(co)
	end
end

local function parse_report(body)
	local ok, confirmed = pcall(bcn.json.decode, body)
	if not ok then
		return nil, confirmed
	end
	if type(confirmed) ~= "table" or type(confirmed.run_id) ~= "string" or type(confirmed.sequence) ~= "number" then
		return nil, "report response must include run_id and sequence"
	end
	return confirmed
end

function Reports:pop_head()
	local idx <const> = self.head
	self.bytes = self.bytes - #self.q_json[idx]
	self.q_run[idx] = nil
	self.q_seq[idx] = nil
	self.q_json[idx] = nil
	self.head = idx + 1
	if self.head > self.tail then
		self.head = 1
		self.tail = 0
		self.bytes = 0
	end
end

function Reports:send()
	local buf <const> = self.batch_buf
	while not self.link.stopping do
		while self.head > self.tail and not self.link.stopping do
			local co <const> = coroutine.running()
			self.wait_co = co
			bcn.wait(co)
			if self.wait_co == co then
				self.wait_co = nil
			end
		end
		if self.link.stopping then
			return
		end
		local head <const> = self.head
		local run_id <const> = self.q_run[head]
		local prefix, size = self:envelope(run_id)
		local count = 0
		local limit_idx <const> = self.single_mode and head or self.tail
		for i = head, limit_idx do
			if self.q_run[i] ~= run_id then
				break
			end
			local item <const> = self.q_json[i]
			local more <const> = #item + (count > 0 and 1 or 0)
			if size + more > BATCH_BYTES then
				break
			end
			count = count + 1
			buf[count] = item
			size = size + more
		end
		local body <const> = prefix .. table.concat(buf, ",", 1, count) .. "]}"
		for i = 1, count do
			buf[i] = nil
		end
		local confirmed, err = self.link:send("report", "POST", "report", link.REQUEST_MS, nil, body, parse_report)
		if err == "rejected" then
			self.on_rejected()
			return
		end
		if err == "stopped" then
			return
		end
		if err == "unprocessable" then
			if count > 1 then
				self.single_mode = true
			else
				bcn.log.warning("dropping audit event rejected by server with HTTP 422 (seq=%d)", self.q_seq[head])
				self:pop_head()
				self.single_mode = false
			end
		elseif confirmed == nil then
			self.link:back_off()
		else
			self.single_mode = false
			local popped = 0
			while self.head <= self.tail
				and self.q_run[self.head] == confirmed.run_id
				and self.q_seq[self.head] <= confirmed.sequence do
				self:pop_head()
				popped = popped + 1
			end
			if self.dropped > 0 then
				bcn.log.warning("%d audit events were dropped while the server did not take them", self.dropped)
				self.dropped = 0
			end
			if popped == 0 and self.head <= self.tail and self.q_run[self.head] == confirmed.run_id then
				self.link:back_off()
			end
		end
	end
end

return reports
