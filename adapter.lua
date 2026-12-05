-- Remote call protocol adapter between the legacy Bazaar Compute server wire
-- contract and the current node's .ipc / bcn.fs host interfaces.
local bcn <const> = require "bcn"
local fs <const> = require "bcn.fs"

local adapter = {}

local NULL <const> = bcn.json.null
local DIRSEP <const> = bcn.dirsep
local WORKSPACE_PAGE <const> = 50
local READ_LIMIT <const> = 1024 * 1024
local LIST_STAT_OPTS <const> = { stat = true }
local READ_LIMIT_OPTS <const> = { max_bytes = READ_LIMIT + 1 }
local PROVIDER_LABELS <const> = { "channel", "harness" }
local EN_ARGS <const> = { "en" }
local ZH_CN_ARGS <const> = { "zh-CN" }

local PASSTHROUGH <const> = {
	conversation = {
		conversations = true,
		conversation = true,
		history = true,
		timeline = true,
		search = true,
		attachment = true,
		reminders = true,
	},
	collaboration = {
		review_contact = true,
		setting = true,
		set_setting = true,
		pending_contacts = true,
	},
	["agent-configuration"] = {
		inspect = true,
	},
}

local PRESERVED_ERRORS <const> = {
	LookupError = true,
	ConfigConflict = true,
	PermissionError = true,
	TimeoutError = true,
	CancelledError = true,
	ValueError = true,
	TypeError = true,
}

local function is_null(v)
	return v == nil or v == NULL
end

local function raise(kind, message)
	error({ type = kind, message = message }, 0)
end

local function encode_result(value)
	return bcn.json.encode({
		kind = "result",
		value = value == nil and NULL or value,
	})
end

local function encode_error(kind, message)
	return bcn.json.encode({
		kind = "error",
		type = kind,
		message = message,
	})
end

local function map_error_type(kind, message)
	if type(message) == "string" and message:find("config: source changed", 1, true) ~= nil then
		return "ConfigConflict"
	end
	if PRESERVED_ERRORS[kind] then
		return kind
	end
	return "ValueError"
end

local function encode_args_kwargs(args, kwargs)
	local args_json = (type(args) ~= "table" or next(args) == nil) and "" or bcn.json.encode(bcn.json.array(args))
	local kwargs_json = (type(kwargs) ~= "table" or next(kwargs) == nil) and "" or bcn.json.encode(kwargs)
	return args_json, kwargs_json
end

local function raw_ipc(service, method, args, kwargs, deadline_ms)
	local left_ms <const> = deadline_ms - bcn.monotonic_ms()
	if left_ms <= 0 then
		return encode_error("TimeoutError", "call timed out")
	end
	local args_json, kwargs_json = encode_args_kwargs(args, kwargs)
	local ok, status, wire_or_err = pcall(bcn.call, ".ipc", "call", service, method, args_json, kwargs_json, left_ms)
	if not ok then
		local kind = (type(status) == "table" and status.code == "GRANT_DENIED") and "PermissionError" or "RuntimeError"
		return encode_error(kind, tostring(status))
	end
	if status ~= "ok" then
		return encode_error("ValueError", tostring(wire_or_err))
	end
	return wire_or_err
end

local function call_ipc(service, method, args, kwargs, deadline_ms)
	local wire <const> = raw_ipc(service, method, args, kwargs, deadline_ms)
	local ok, decoded = pcall(bcn.json.decode, wire)
	if not ok or type(decoded) ~= "table" then
		raise("RuntimeError", "malformed host ipc reply for " .. service .. "." .. method)
	end
	if decoded.kind == "error" then
		raise(map_error_type(decoded.type, decoded.message), tostring(decoded.message or ""))
	end
	return decoded.value
end

local function bind_args(spec, pos_args, kwargs)
	local params <const> = spec.params
	local n_params <const> = #params
	local required <const> = spec.required or n_params
	local n_pos <const> = type(pos_args) == "table" and #pos_args or 0
	if n_pos > n_params then
		raise("ValueError", "too many positional arguments")
	end
	if type(kwargs) ~= "table" or next(kwargs) == nil then
		if n_pos < required then
			raise("ValueError", "missing required argument: " .. params[n_pos + 1])
		end
		return pos_args
	end
	local bound = table.create(n_params)
	local present = table.create(n_params)
	for i = 1, n_pos do
		bound[i] = pos_args[i]
		present[i] = true
	end
	local index = spec.index
	if index == nil then
		index = {}
		for i = 1, n_params do
			index[params[i]] = i
		end
		spec.index = index
	end
	for k, v in pairs(kwargs) do
		local idx = index[k]
		if idx == nil then
			raise("ValueError", "unexpected keyword argument: " .. tostring(k))
		end
		if present[idx] then
			raise("ValueError", "multiple values for argument: " .. tostring(k))
		end
		bound[idx] = v
		present[idx] = true
	end
	for i = 1, required do
		if not present[i] then
			raise("ValueError", "missing required argument: " .. params[i])
		end
	end
	return bound
end

-- Build secret field lookup tables from installed channel and harness provider metadata.
local function secret_sets(providers_data)
	local sets = { channel = {}, harness = {} }
	if type(providers_data) ~= "table" then
		return sets
	end
	for l = 1, #PROVIDER_LABELS do
		local label <const> = PROVIDER_LABELS[l]
		local list = providers_data[label]
		if type(list) == "table" then
			local by_kind = sets[label]
			for i = 1, #list do
				local item = list[i]
				if type(item) == "table" and type(item.name) == "string" and type(item.options) == "table" then
					local fields = {}
					for opt_name, opt in pairs(item.options) do
						if type(opt) == "table" and opt.write_only == true then
							fields[opt_name] = true
						end
					end
					by_kind[item.name] = fields
				end
			end
		end
	end
	return sets
end

local function mask_providers(items, by_kind)
	if type(items) ~= "table" then
		return bcn.json.array()
	end
	local n <const> = #items
	local out = table.create(n)
	local positions = {}
	for i = 1, n do
		local entry = items[i]
		local kind <const> = entry.kind
		local pos <const> = positions[kind] or 0
		positions[kind] = pos + 1
		local conn <const> = kind .. ":" .. tostring(pos)
		local secrets_map = by_kind and by_kind[kind] or nil
		local values = {}
		local secret_names = {}
		for k, v in pairs(entry) do
			if k ~= "kind" then
				if secrets_map ~= nil and secrets_map[k] then
					if not is_null(v) then
						secret_names[#secret_names + 1] = k
					end
				elseif not is_null(v) then
					values[k] = v
				end
			end
		end
		if #secret_names > 1 then
			table.sort(secret_names)
		end
		out[i] = {
			kind = kind,
			connection = conn,
			values = values,
			secrets = bcn.json.array(secret_names),
		}
	end
	return bcn.json.array(out)
end

local function to_agent_view(agent, sets)
	local mode <const> = (type(agent.mode) == "string" and agent.mode ~= "") and agent.mode or "session"
	local session = NULL
	if mode == "session" then
		local policy <const> = (type(agent.sandbox) == "string" and agent.sandbox ~= "") and agent.sandbox or "workspace-write"
		session = {
			config = {
				sandbox = {
					policy = policy,
				},
			},
		}
	end
	return {
		id = agent.id,
		name = agent.name,
		mode = mode,
		session = session,
		idle_timeout = type(agent.idle_timeout) == "number" and agent.idle_timeout or 0,
		channel = mask_providers(agent.channel, sets.channel),
		harness = mask_providers(agent.harness, sets.harness),
	}
end

local function index_existing_providers(items)
	local by_conn = {}
	if type(items) ~= "table" then
		return by_conn
	end
	local positions = {}
	for i = 1, #items do
		local entry = items[i]
		if type(entry) == "table" and type(entry.kind) == "string" then
			local pos <const> = positions[entry.kind] or 0
			positions[entry.kind] = pos + 1
			by_conn[entry.kind .. ":" .. tostring(pos)] = entry
		end
	end
	return by_conn
end

local function translate_providers(label, incoming, current_items, secrets_by_kind)
	if type(incoming) ~= "table" then
		raise("ValueError", label .. " must be a list")
	end
	local existing <const> = index_existing_providers(current_items)
	local n <const> = #incoming
	local out = table.create(n)
	for i = 1, n do
		local raw = incoming[i]
		if type(raw) ~= "table" or type(raw.kind) ~= "string" or raw.kind == "" then
			raise("ValueError", label .. " entry must be an object with kind")
		end
		local kind <const> = raw.kind
		local conn = type(raw.connection) == "string" and raw.connection or nil
		local secrets_map = secrets_by_kind and secrets_by_kind[kind] or nil
		local item = {}
		for k, v in pairs(raw) do
			if k ~= "connection" and not is_null(v) then
				item[k] = v
			end
		end
		if conn ~= nil and secrets_map ~= nil then
			local source = existing[conn]
			if source ~= nil and source.kind == kind then
				for secret_name in pairs(secrets_map) do
					if raw[secret_name] == nil
						and is_null(item[secret_name .. "_env"])
						and not is_null(source[secret_name]) then
						item[secret_name] = source[secret_name]
					end
				end
			end
		end
		out[i] = item
	end
	return bcn.json.array(out)
end

local function translate_agent_values(values, current, sets)
	if type(values) ~= "table" then
		raise("ValueError", "agent values must be an object")
	end
	local out = {}
	if current ~= nil then
		out.id = current.id
		out.name = current.name
		out.mode = current.mode
		out.sandbox = current.sandbox
		out.idle_timeout = current.idle_timeout
	end
	if not is_null(values.id) then
		out.id = values.id
	end
	if not is_null(values.name) then
		out.name = values.name
	end
	if not is_null(values.idle_timeout) then
		out.idle_timeout = values.idle_timeout
	end
	local mode = out.mode
	if not is_null(values.mode) then
		mode = values.mode
		out.mode = mode
	elseif mode == nil then
		mode = "session"
		out.mode = mode
	end
	if mode == "session" then
		local policy
		if type(values.session) == "table"
			and type(values.session.config) == "table"
			and type(values.session.config.sandbox) == "table"
			and type(values.session.config.sandbox.policy) == "string"
			and values.session.config.sandbox.policy ~= "" then
			policy = values.session.config.sandbox.policy
		elseif type(values.sandbox) == "string" and values.sandbox ~= "" then
			policy = values.sandbox
		elseif type(out.sandbox) == "string" and out.sandbox ~= "" then
			policy = out.sandbox
		else
			policy = "workspace-write"
		end
		out.sandbox = policy
	else
		out.sandbox = ""
	end
	if values.channel ~= nil and values.channel ~= NULL then
		out.channel = translate_providers("channel", values.channel, current and current.channel or nil, sets.channel)
	elseif current ~= nil then
		out.channel = type(current.channel) == "table" and bcn.json.array(current.channel) or bcn.json.array()
	end
	if values.harness ~= nil and values.harness ~= NULL then
		out.harness = translate_providers("harness", values.harness, current and current.harness or nil, sets.harness)
	elseif current ~= nil then
		out.harness = type(current.harness) == "table" and bcn.json.array(current.harness) or bcn.json.array()
	end
	return out
end

local function select_agent(agents, selector)
	if type(selector) ~= "string" or selector == "" then
		raise("ValueError", "agent selector must be a non-empty string")
	end
	local match
	if type(agents) == "table" then
		for i = 1, #agents do
			local a = agents[i]
			if type(a) == "table" and (a.id == selector or a.name == selector) then
				if match ~= nil then
					raise("ValueError", "Agent selector is ambiguous: " .. selector)
				end
				match = a
			end
		end
	end
	if match == nil then
		raise("ValueError", "Agent not found: " .. selector)
	end
	return match
end

local function build_provider_schema(label, p_en, p_zh)
	local properties = {}
	local required = {}
	local en_loc = {}
	local zh_loc = {}
	local env_set = {}
	local env_list = {}
	if type(p_en.env) == "table" then
		for i = 1, #p_en.env do
			local field = p_en.env[i]
			if type(field) == "string" and field ~= "" and not env_set[field] then
				env_set[field] = true
				env_list[#env_list + 1] = field
			end
		end
		if #env_list > 1 then
			table.sort(env_list)
		end
	end
	local zh_options = type(p_zh) == "table" and type(p_zh.options) == "table" and p_zh.options or nil
	if type(p_en.options) == "table" then
		for name, opt in pairs(p_en.options) do
			if type(opt) == "table" then
				local prop = {
					type = (type(opt.type) == "string" and opt.type ~= "") and opt.type or "string",
				}
				if opt.write_only == true then
					prop.writeOnly = true
				end
				if not is_null(opt.default) then
					prop.default = opt.default
				end
				if type(opt.enum) == "table" and #opt.enum > 0 then
					prop.enum = bcn.json.array(opt.enum)
				end
				if label == "harness" and prop.type == "string" and prop.enum == nil then
					if name == "model" then
						prop["x-inspect"] = "models"
					elseif name == "effort" then
						prop["x-inspect"] = "efforts"
					end
				end
				properties[name] = prop
				if opt.required == true and not env_set[name] and opt.write_only ~= true then
					required[#required + 1] = name
				end
				if type(opt.description) == "string" and opt.description ~= "" then
					en_loc[name .. ".description"] = opt.description
				end
				local zh_opt = zh_options and zh_options[name] or nil
				if type(zh_opt) == "table" and type(zh_opt.description) == "string" and zh_opt.description ~= "" then
					zh_loc[name .. ".description"] = zh_opt.description
				end
			end
		end
	end
	for i = 1, #env_list do
		local field <const> = env_list[i]
		local env_name <const> = field .. "_env"
		if properties[env_name] == nil then
			properties[env_name] = { type = "string" }
			en_loc[env_name .. ".description"] = "Environment variable name holding " .. field .. "."
			zh_loc[env_name .. ".description"] = "保存 " .. field .. " 的环境变量名。"
		end
	end
	if #required > 1 then
		table.sort(required)
	end
	return {
		type = "object",
		properties = properties,
		required = bcn.json.array(required),
		["x-locales"] = {
			en = en_loc,
			["zh-CN"] = zh_loc,
		},
	}
end

-- Hydrate missing nullable keys in place on the freshly decoded activity map.
local function normalize_activity(raw)
	if type(raw) ~= "table" then
		return {}
	end
	for _, snap in pairs(raw) do
		if type(snap) == "table" then
			if snap.state == nil then snap.state = "running" end
			if snap.reason == nil then snap.reason = NULL end
			if snap.event == nil then snap.event = NULL end
			if snap.event_at_ms == nil then snap.event_at_ms = NULL end
			if snap.started_at_ms == nil then snap.started_at_ms = NULL end
			if snap.said_at_ms == nil then snap.said_at_ms = bcn.now() end

			local u = snap.usage
			if type(u) == "table" then
				if u.input == nil then u.input = 0 end
				if u.output == nil then u.output = 0 end
				if u.cached == nil then u.cached = 0 end
				if u.cost == nil then u.cost = NULL end
			else
				snap.usage = { input = 0, output = 0, cached = 0, cost = NULL }
			end

			local w = snap.working
			if type(w) == "table" and w.since_ms ~= nil then
				if w.conversation == nil then w.conversation = NULL end
			else
				snap.working = NULL
			end

			snap.turns = type(snap.turns) == "table" and bcn.json.array(snap.turns) or bcn.json.array()

			local channels = snap.channels
			if type(channels) == "table" then
				for i = 1, #channels do
					local ch = channels[i]
					local id = ch.identity
					if type(id) == "table" and not is_null(id.id) then
						id.id = tostring(id.id)
						if id.name == nil then id.name = NULL end
					else
						ch.identity = NULL
					end
					if ch.connected_at_ms == nil then ch.connected_at_ms = NULL end
					if ch.received_at_ms == nil then ch.received_at_ms = NULL end
					if ch.failures == nil then ch.failures = 0 end
					if ch.error == nil then ch.error = NULL end
				end
				bcn.json.array(channels)
			else
				snap.channels = bcn.json.array()
			end

			local runtimes = snap.runtimes
			if type(runtimes) == "table" then
				for i = 1, #runtimes do
					local rt = runtimes[i]
					rt.in_use = rt.in_use == true
					if rt.banned_until_ms == nil then rt.banned_until_ms = NULL end
					local q = rt.quota
					if type(q) == "table" then
						q.windows = type(q.windows) == "table" and bcn.json.array(q.windows) or bcn.json.array()
					else
						rt.quota = NULL
					end
				end
				bcn.json.array(runtimes)
			else
				snap.runtimes = bcn.json.array()
			end
		end
	end
	return raw
end

local function raise_fs_error(err)
	local msg <const> = tostring(err)
	local code = type(err) == "table" and err.code or nil
	if code == "not_found" then
		raise("FileNotFoundError", msg)
	elseif code == "grant_denied" or code == "permission_denied" then
		raise("PermissionError", msg)
	elseif code == "timeout" then
		raise("TimeoutError", msg)
	elseif code == "invalid_argument" then
		raise("ValueError", msg)
	elseif code == "io_failed" then
		local lower <const> = msg:lower()
		if lower:find("not a directory", 1, true) ~= nil then
			raise("NotADirectoryError", msg)
		elseif lower:find("is a directory", 1, true) ~= nil then
			raise("IsADirectoryError", msg)
		end
	end
	raise("OSError", msg)
end

local function list_dir_stat(path)
	local ok, entries = pcall(fs.list, path, LIST_STAT_OPTS)
	if not ok then
		raise_fs_error(entries)
	end
	return entries
end

-- Binary search in os.ReadDir's lexicographically sorted entry list.
local function find_entry(entries, name)
	local lo, hi = 1, #entries
	while lo <= hi do
		local mid <const> = (lo + hi) // 2
		local cur <const> = entries[mid].name
		if cur == name then
			return entries[mid]
		elseif cur < name then
			lo = mid + 1
		else
			hi = mid - 1
		end
	end
	return nil
end

local function parse_rel_parts(raw_path)
	if type(raw_path) ~= "string" then
		raise("ValueError", "path must be a string")
	end
	if raw_path:find("\0", 1, true) ~= nil then
		raise("ValueError", "path is outside the workspace: " .. raw_path)
	end
	local b1 <const> = string.byte(raw_path, 1)
	if b1 == 47 or b1 == 92 or raw_path:find("^[A-Za-z]:") ~= nil then
		raise("ValueError", "path is outside the workspace: " .. raw_path)
	end
	local parts = {}
	for seg in raw_path:gmatch("[^/\\]+") do
		if seg == ".." then
			if #parts == 0 then
				raise("ValueError", "path is outside the workspace: " .. raw_path)
			end
			parts[#parts] = nil
		elseif seg ~= "." then
			parts[#parts + 1] = seg
		end
	end
	return parts
end

-- Walk each segment under root using fs.list(..., { stat = true }) so every
-- intermediate and target component is verified non-symlink inside this workspace.
local function resolve_workspace_path(root, raw_path)
	local parts <const> = parse_rel_parts(raw_path)
	local cur = root
	local entry
	local n <const> = #parts
	for i = 1, n do
		local entries <const> = list_dir_stat(cur)
		entry = find_entry(entries, parts[i])
		if entry == nil then
			raise("FileNotFoundError", "path not found in workspace: " .. raw_path)
		end
		if i < n and not entry.dir then
			raise("NotADirectoryError", "not a directory: " .. raw_path)
		end
		cur = cur .. DIRSEP .. parts[i]
	end
	return cur, n == 0 and "" or table.concat(parts, "/"), entry
end

local function compare_dir_entries(a, b)
	if a.dir ~= b.dir then
		return a.dir
	end
	return a.name < b.name
end

local function agent_workspace_root(agent_id, deadline_ms)
	local agents <const> = call_ipc("agent-configuration", "list", nil, nil, deadline_ms)
	local selected <const> = select_agent(agents, agent_id)
	if type(selected.workspace) ~= "string" or selected.workspace == "" then
		raise("ValueError", "workspace is unavailable for agent: " .. tostring(selected.id))
	end
	return selected.workspace
end

local HANDLERS <const> = {
	["agent-activity"] = {
		agents = {
			params = {},
			required = 0,
			fn = function(_, deadline_ms)
				local raw <const> = call_ipc("agent-activity", "agents", nil, nil, deadline_ms)
				return normalize_activity(raw)
			end,
		},
	},
	["agent-configuration"] = {
		list = {
			params = {},
			required = 0,
			fn = function(_, deadline_ms)
				local agents <const> = call_ipc("agent-configuration", "list", nil, nil, deadline_ms)
				local rev <const> = call_ipc("agent-configuration", "revision", nil, nil, deadline_ms)
				local n <const> = type(agents) == "table" and #agents or 0
				if n == 0 then
					return {
						revision = (type(rev) == "string" and rev ~= "") and rev or NULL,
						agents = bcn.json.array(),
					}
				end
				local providers <const> = call_ipc("plugins", "providers", EN_ARGS, nil, deadline_ms)
				local sets <const> = secret_sets(providers)
				local views = table.create(n)
				for i = 1, n do
					views[i] = to_agent_view(agents[i], sets)
				end
				return {
					revision = (type(rev) == "string" and rev ~= "") and rev or NULL,
					agents = bcn.json.array(views),
				}
			end,
		},
		providers = {
			params = {},
			required = 0,
			fn = function(_, deadline_ms)
				local en_data <const> = call_ipc("plugins", "providers", EN_ARGS, nil, deadline_ms)
				local zh_data <const> = call_ipc("plugins", "providers", ZH_CN_ARGS, nil, deadline_ms)
				local result = {}
				for l = 1, #PROVIDER_LABELS do
					local label <const> = PROVIDER_LABELS[l]
					local en_list = type(en_data) == "table" and type(en_data[label]) == "table" and en_data[label] or {}
					local zh_by_name = {}
					if type(zh_data) == "table" and type(zh_data[label]) == "table" then
						local zh_list = zh_data[label]
						for i = 1, #zh_list do
							local z = zh_list[i]
							if type(z) == "table" and type(z.name) == "string" then
								zh_by_name[z.name] = z
							end
						end
					end
					local n <const> = #en_list
					local schemas = table.create(n)
					for i = 1, n do
						local p_en = en_list[i]
						schemas[i] = {
							kind = p_en.name,
							json_schema = build_provider_schema(label, p_en, zh_by_name[p_en.name]),
						}
					end
					result[label] = bcn.json.array(schemas)
				end
				return result
			end,
		},
		add = {
			params = { "values" },
			required = 1,
			fn = function(bound, deadline_ms)
				local providers <const> = call_ipc("plugins", "providers", EN_ARGS, nil, deadline_ms)
				local sets <const> = secret_sets(providers)
				local translated <const> = translate_agent_values(bound[1], nil, sets)
				local saved <const> = call_ipc("agent-configuration", "add", { translated }, nil, deadline_ms)
				return to_agent_view(saved, sets)
			end,
		},
		edit = {
			params = { "selector", "values", "expected_revision" },
			required = 2,
			fn = function(bound, deadline_ms)
				local selector <const> = bound[1]
				local values <const> = bound[2]
				local expected_rev <const> = bound[3]
				local agents <const> = call_ipc("agent-configuration", "list", nil, nil, deadline_ms)
				local current <const> = select_agent(agents, selector)
				local providers <const> = call_ipc("plugins", "providers", EN_ARGS, nil, deadline_ms)
				local sets <const> = secret_sets(providers)
				local translated <const> = translate_agent_values(values, current, sets)
				local args
				if is_null(expected_rev) then
					args = { selector, translated }
				else
					args = { selector, translated, expected_rev }
				end
				local saved <const> = call_ipc("agent-configuration", "edit", args, nil, deadline_ms)
				return to_agent_view(saved, sets)
			end,
		},
		remove = {
			params = { "selector" },
			required = 1,
			fn = function(bound, deadline_ms)
				local providers <const> = call_ipc("plugins", "providers", EN_ARGS, nil, deadline_ms)
				local sets <const> = secret_sets(providers)
				local removed <const> = call_ipc("agent-configuration", "remove", { bound[1] }, nil, deadline_ms)
				return to_agent_view(removed, sets)
			end,
		},
		workspace = {
			params = { "agent_id", "path", "offset" },
			required = 1,
			fn = function(bound, deadline_ms)
				local agent_id <const> = bound[1]
				local raw_path <const> = is_null(bound[2]) and "" or bound[2]
				local offset = is_null(bound[3]) and 0 or bound[3]
				if type(offset) ~= "number" or offset < 0 or offset ~= math.floor(offset) then
					raise("ValueError", "offset must be a non-negative integer")
				end
				local root <const> = agent_workspace_root(agent_id, deadline_ms)
				local target, norm, entry = resolve_workspace_path(root, raw_path)
				if entry ~= nil and not entry.dir then
					raise("NotADirectoryError", "not a directory: " .. raw_path)
				end
				local entries <const> = list_dir_stat(target)
				local total <const> = #entries
				if total > 1 then
					table.sort(entries, compare_dir_entries)
				end
				local start_idx <const> = offset + 1
				local end_idx <const> = math.min(total, offset + WORKSPACE_PAGE)
				local count <const> = start_idx <= end_idx and (end_idx - start_idx + 1) or 0
				local page = table.create(count)
				for i = 1, count do
					local e = entries[start_idx + i - 1]
					page[i] = {
						name = e.name,
						directory = e.dir == true,
						size = e.size,
						modified_at_ms = e.modified_ms,
					}
				end
				return {
					root = root,
					path = norm,
					total = total,
					entries = bcn.json.array(page),
				}
			end,
		},
		read = {
			params = { "agent_id", "path" },
			required = 2,
			fn = function(bound, deadline_ms)
				local agent_id <const> = bound[1]
				local raw_path <const> = bound[2]
				local root <const> = agent_workspace_root(agent_id, deadline_ms)
				local target, norm, entry = resolve_workspace_path(root, raw_path)
				if entry == nil or entry.dir then
					raise("IsADirectoryError", "path is a directory: " .. tostring(raw_path))
				end
				local content = NULL
				if entry.size <= READ_LIMIT then
					local ok_r, data = pcall(fs.read, target, READ_LIMIT_OPTS)
					if not ok_r then
						raise_fs_error(data)
					end
					if type(data) == "string" and #data <= READ_LIMIT and utf8.len(data) ~= nil then
						content = data
					end
				end
				return {
					path = norm,
					size = entry.size,
					modified_at_ms = entry.modified_ms,
					content = content,
				}
			end,
		},
	},
}

local function run_handler(spec, args, kwargs, deadline_ms)
	local bound <const> = bind_args(spec, args, kwargs)
	return spec.fn(bound, deadline_ms)
end

function adapter.dispatch(req, deadline_ms)
	if type(req) ~= "table" or type(req.service) ~= "string" or type(req.method) ~= "string" then
		return encode_error("ValueError", "malformed call request")
	end
	local service <const> = req.service
	local method <const> = req.method
	local pass_svc <const> = PASSTHROUGH[service]
	if pass_svc ~= nil and pass_svc[method] then
		return raw_ipc(service, method, req.args, req.kwargs, deadline_ms)
	end
	local svc <const> = HANDLERS[service]
	local spec <const> = svc and svc[method] or nil
	if spec == nil then
		return encode_error("LookupError", "unknown remote " .. service .. "." .. method)
	end
	local ok, out = pcall(run_handler, spec, req.args, req.kwargs, deadline_ms)
	if not ok then
		if type(out) == "table" and type(out.type) == "string" then
			return encode_error(out.type, tostring(out.message or ""))
		end
		return encode_error("RuntimeError", tostring(out))
	end
	return encode_result(out)
end

adapter.encode_error = encode_error

return adapter
