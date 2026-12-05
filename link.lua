-- HTTP link to a legacy Bazaar Compute server over one bearer token: bounded
-- timeouts, deduplicated failure/recovery audit events, and shared backoff.
local bcn <const> = require "bcn"
local http <const> = require "bcn.http"

local link = {}

local REQUEST_MS <const> = 10000
local FIRST_BACKOFF_MS <const> = 1000
local LAST_BACKOFF_MS <const> = 60000
local CONTEXT <const> = { agent_id = "" }

link.REQUEST_MS = REQUEST_MS
link.FIRST_BACKOFF_MS = FIRST_BACKOFF_MS
link.LAST_BACKOFF_MS = LAST_BACKOFF_MS
link.CONTEXT = CONTEXT

local Link = {}
Link.__index = Link

function link.new(base, token)
	local auth <const> = "Bearer " .. token
	return setmetatable({
		base = base,
		auth_headers = { Authorization = auth },
		json_headers = {
			Authorization = auth,
			["Content-Type"] = "application/json",
		},
		backoff_ms = FIRST_BACKOFF_MS,
		failing = {},
		through = false,
		stopping = false,
		waiters = {},
	}, Link)
end

function Link:wake_waiters()
	local entry = next(self.waiters)
	while entry ~= nil do
		local next_entry = next(self.waiters, entry)
		self.waiters[entry] = nil
		if not entry.done then
			entry.done = true
			local h = entry.handle
			if h ~= nil then
				entry.handle = nil
				h()
			end
			if entry.waiting then
				entry.waiting = false
				bcn.wakeup(entry.co)
			end
		end
		entry = next_entry
	end
end

function Link:stop()
	self.stopping = true
	self:wake_waiters()
end

function Link:failed(request, kind, message)
	self.through = false
	if not self.failing[request] then
		self.failing[request] = true
		bcn.audit.publish("starlink.failed", CONTEXT, {
			request = request,
			server = self.base,
		}, nil, {
			kind = kind,
			message = message,
		})
	end
end

-- send performs one HTTP request. When parse is given, it validates the 2xx body
-- before resetting backoff or publishing recovery. Returns:
--   (value, nil)             on 2xx success
--   (nil, "rejected")        on HTTP 401
--   (nil, "unprocessable")   on HTTP 422 (caller handles poison payload)
--   (nil, "stopped")         while stopping
--   (nil, nil)               after noting a transient transport/HTTP/decode failure
function Link:send(request, method, path, limit_ms, query, body, parse)
	if self.stopping then
		return nil, "stopped"
	end
	local url = self.base .. "/" .. path
	if query ~= nil then
		url = url .. "?" .. query
	end
	local ok, res = pcall(http.request, {
		method = method,
		url = url,
		headers = body ~= nil and self.json_headers or self.auth_headers,
		body = body,
		timeout_ms = limit_ms,
	})
	if self.stopping then
		return nil, "stopped"
	end
	if not ok then
		local kind = type(res) == "table" and res.code or "transport"
		self:failed(request, kind, tostring(res))
		return nil, nil
	end
	local status <const> = res.status
	if status == 401 then
		return nil, "rejected"
	end
	if status == 422 and request ~= "listen" then
		return nil, "unprocessable"
	end
	if status < 200 or status >= 300 then
		self:failed(request, "http", tostring(status))
		return nil, nil
	end
	local value = res.body
	if parse ~= nil then
		local parsed, parse_err = parse(res.body)
		if parsed == nil then
			self:failed(request, "decode", tostring(parse_err))
			return nil, nil
		end
		value = parsed
	end
	self.backoff_ms = FIRST_BACKOFF_MS
	self.through = true
	self:wake_waiters()
	if self.failing[request] then
		self.failing[request] = nil
		bcn.audit.publish("starlink.recovered", CONTEXT, { request = request })
	end
	return value, nil
end

function Link:back_off()
	if self.stopping then
		return
	end
	local delay <const> = self.backoff_ms
	local next_delay <const> = delay * 2
	self.backoff_ms = next_delay > LAST_BACKOFF_MS and LAST_BACKOFF_MS or next_delay
	if self.through then
		return
	end
	local co <const> = coroutine.running()
	local entry = { co = co, waiting = false, done = false }
	local ok, handle = pcall(bcn.timeout, delay, function()
		self.waiters[entry] = nil
		entry.handle = nil
		if not entry.done then
			entry.done = true
			if entry.waiting then
				entry.waiting = false
				bcn.wakeup(co)
			end
		end
	end)
	if not ok then
		return
	end
	if entry.done or self.stopping or self.through then
		entry.done = true
		handle()
		return
	end
	entry.handle = handle
	entry.waiting = true
	self.waiters[entry] = true
	bcn.wait(co)
	self.waiters[entry] = nil
	entry.waiting = false
	if entry.handle ~= nil then
		local h = entry.handle
		entry.handle = nil
		h()
	end
end

return link
