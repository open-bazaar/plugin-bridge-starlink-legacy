-- Long-poll remote calls from a legacy Bazaar Compute server, adapted through
-- adapter.dispatch and announced back within the server's answer window.
local adapter <const> = require "adapter"
local bcn <const> = require "bcn"
local link <const> = require "link"

local calls = {}

local HOLD_MS <const> = 25000
local GRACE_MS <const> = 5000
local LISTEN_MS <const> = HOLD_MS + GRACE_MS
local ANSWER_MS <const> = 60000
local MAX_BODY_BYTES <const> = 1024 * 1024

local Calls = {}
Calls.__index = Calls

function calls.new(lnk, on_rejected)
	return setmetatable({
		link = lnk,
		on_rejected = on_rejected,
		after = 0,
	}, Calls)
end

local function answer_call(self, call)
	local taken_ms <const> = bcn.monotonic_ms()
	local deadline_ms <const> = taken_ms + ANSWER_MS
	local body = adapter.dispatch(call.request, deadline_ms)
	if self.link.stopping then
		return
	end
	if #body > MAX_BODY_BYTES then
		body = adapter.encode_error("ResultTooLarge", string.format("the answer is %d bytes, more than the server takes", #body))
	end
	local path <const> = "announce/" .. tostring(call.number)
	while not self.link.stopping and bcn.monotonic_ms() < deadline_ms do
		local announced, err = self.link:send("announce", "PUT", path, link.REQUEST_MS, nil, body)
		if err == "rejected" then
			self.on_rejected()
			return
		end
		if err == "unprocessable" then
			bcn.log.warning("server rejected announce for call %s with HTTP 422", tostring(call.number))
			return
		end
		if err == "stopped" or announced ~= nil then
			return
		end
		self.link:back_off()
	end
end

local function parse_listen(body)
	local ok, decoded = pcall(bcn.json.decode, body)
	if not ok then
		return nil, decoded
	end
	if type(decoded) ~= "table" or type(decoded.calls) ~= "table" then
		return nil, "listen response must be a JSON object with a calls list"
	end
	return decoded.calls
end

function Calls:listen()
	while not self.link.stopping do
		local list, err = self.link:send("listen", "GET", "listen", LISTEN_MS, "after=" .. tostring(self.after), nil, parse_listen)
		if err == "rejected" then
			self.on_rejected()
			return
		end
		if err == "stopped" then
			return
		end
		if list == nil then
			self.link:back_off()
		else
			for i = 1, #list do
				local call = list[i]
				if type(call) == "table" and type(call.number) == "number" then
					if call.number > self.after then
						self.after = call.number
					end
					bcn.fork(answer_call, self, call)
				end
			end
		end
	end
end

return calls
