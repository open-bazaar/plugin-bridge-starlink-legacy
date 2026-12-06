"""Real end-to-end acceptance tests for plugin-bridge-starlink-legacy against a
real legacy Bazaar Compute Server stack and a real `bcn run` process."""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import re
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import zipfile
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from bazaar_contrib_http import HTTP
from bazaar_contrib_server import SERVER
from bazaar_contrib_server_agent.models import (
    Activity,
    AgentView,
    Directory,
    File,
    Inspection,
    Listing,
    Providers,
)
from bazaar_contrib_server_computer import COMPUTERS, REPORTED, Reported
from bazaar_contrib_server_conversation.models import (
    Detail,
    Found,
    History,
    Page,
    Reminder,
    Segment,
)
from bazaar_contrib_sidecar import RemoteError
from bazaar_core import Context, Contrib, ContribEntry, ContribHub, ContribSpec, load
from pydantic import TypeAdapter
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

PLUGIN_ROOT = Path(__file__).resolve().parent.parent

SERVER_ENTRIES = (
    ("timer-wheel", {}),
    ("server-database", {}),
    ("server-migrations", {}),
    ("server", {}),
    ("server-theme-night", {}),
    ("server-theme-day", {}),
    ("server-access", {}),
    ("server-overview", {}),
    ("server-relay-memory", {}),
    ("server-computer", {}),
    ("server-agent", {}),
    ("server-activity", {}),
    ("server-conversation", {}),
)

ACTIVITY_MAP = TypeAdapter(dict[str, Activity])
REMINDER_LIST = TypeAdapter(tuple[Reminder, ...])


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def resolve_bcn_bin() -> str:
    found = os.environ.get("BCN_BIN") or shutil.which("bcn")
    assert found, "BCN_BIN env var or `bcn` in PATH is required"
    return found


def package_starlink_plugin(dest: Path) -> Path:
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(PLUGIN_ROOT.iterdir()):
            if path.is_file() and (path.name == "plugin.toml" or path.suffix == ".lua"):
                zf.write(path, path.name)
        locales_dir = PLUGIN_ROOT / "locales"
        if locales_dir.is_dir():
            for path in sorted(locales_dir.iterdir()):
                if path.is_file() and path.suffix == ".json":
                    zf.write(path, f"locales/{path.name}")
    return dest


def write_zip_plugin(dest: Path, files: dict[str, str]) -> Path:
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel, content in sorted(files.items()):
            zf.writestr(rel, content)
    return dest


def package_test_channel(dest: Path) -> Path:
    return write_zip_plugin(
        dest,
        {
            "plugin.toml": """name = "testchan"
version = "0.1.0"
kind = "channel"
main = "main.lua"
description = "Test channel plugin."

[locales]
en = "locales/en.json"
zh-CN = "locales/zh-CN.json"

[permissions]
env = ["secret"]

[options.app_id]
type = "string"
required = true
description = "Test app identifier."

[options.secret]
type = "string"
write_only = true
description = "Test channel secret."

[options.region]
type = "string"
default = "feishu"
enum = ["feishu", "lark"]
description = "Test endpoint region."
""",
            "locales/en.json": json.dumps(
                {
                    "plugin.description": "Test channel plugin.",
                    "options.app_id.description": "Test app identifier.",
                    "options.secret.description": "Test channel secret.",
                    "options.region.description": "Test endpoint region.",
                }
            ),
            "locales/zh-CN.json": json.dumps(
                {
                    "plugin.description": "测试通道插件。",
                    "options.app_id.description": "测试应用 ID。",
                    "options.secret.description": "测试通道密钥。",
                    "options.region.description": "测试区域端点。",
                }
            ),
            "main.lua": """local bcn = require "bcn"
local identity = { id = "bot-test-1", name = "TestChan Bot" }

bcn.start({
	connect = function(input, options)
		if type(options) ~= "table" or type(options.secret) ~= "string" or options.secret == "" then
			bcn.error("INVALID_CONFIG", "testchan secret is missing")
		end
		bcn.audit.publish("channel.connection.connected", {}, { identity = identity })
		return identity
	end,
	identity = function()
		return identity
	end,
	conversation_key = function(target, configs)
		if type(target) == "table" and target.kind == "group" and type(target.thread_id) == "string" then
			return "testchan:" .. target.thread_id
		end
		return nil
	end,
	reviewed = function()
		return true
	end,
})
""",
        },
    )


def package_test_harness(dest: Path, *, emit_audit_suite: bool = False) -> Path:
    audit_block = ""
    if emit_audit_suite:
        audit_block = """
		bcn.fork(function()
			bcn.sleep(200)
			local aid = bcn.instance.agent or ""
			local sid = "sess-audit-1"
			local tid = "turn-audit-1"
			local thid = "thread-audit-1"
			local base_ctx = {
				agent_id = aid,
				harness = "testharness",
				connection = "testharness:0",
				channel = "testchan",
				target_kind = "dm",
				thread_id = thid,
				session_id = sid,
				turn_id = tid,
				extra_forbidden_key = "must-be-stripped",
			}
			bcn.audit.publish("harness.turn.requested", base_ctx, { id = tid, input_text = "hello" })
			bcn.audit.publish("harness.model.updated", base_ctx, {
				session_id = sid,
				turn_id = tid,
				payload = { type = "model.updated", model = "model-one" },
			})
			bcn.audit.publish("harness.content.delta", base_ctx, {
				session_id = sid,
				turn_id = tid,
				payload = { type = "content.delta", kind = "agent_message", text = "hi" },
			})
			-- Oversized delta (> 512 KiB): must remain a valid ContentDelta wrapper, never {omitted}.
			bcn.audit.publish("harness.content.delta", base_ctx, {
				session_id = sid,
				turn_id = tid,
				payload = { type = "content.delta", kind = "reasoning_text", text = string.rep("r", 600000) },
			})
			local tool_ctx = {
				agent_id = aid,
				harness = "testharness",
				connection = "testharness:0",
				thread_id = thid,
				session_id = sid,
				turn_id = tid,
				call_id = "call-1",
			}
			bcn.audit.publish("harness.tool.started", tool_ctx, {
				session_id = sid,
				turn_id = tid,
				payload = {
					type = "tool.started",
					call = {
						call_id = "call-1",
						name = "bash",
						detail = { kind = "command", command = "echo ok" },
					},
				},
			})
			bcn.audit.publish("harness.tool.completed", tool_ctx, {
				session_id = sid,
				turn_id = tid,
				payload = {
					type = "tool.completed",
					call = {
						call_id = "call-1",
						name = "bash",
						duration_ms = 12,
						detail = { kind = "command", command = "echo ok", exit_code = 0, output = "ok" },
					},
				},
			})
			bcn.audit.publish("harness.usage.updated", base_ctx, {
				session_id = sid,
				turn_id = tid,
				payload = {
					type = "usage.updated",
					total = { input_tokens = 120, output_tokens = 45, cached_input_tokens = 10 },
					cost_usd = 0.002,
				},
			})
			bcn.audit.publish("harness.context.compaction.started", base_ctx, {
				session_id = sid,
				turn_id = tid,
				payload = { type = "context.compaction.started", compaction_id = "cmp-1" },
			})
			bcn.audit.publish("harness.context.compaction.completed", base_ctx, {
				session_id = sid,
				turn_id = tid,
				payload = { type = "context.compaction.completed", compaction_id = "cmp-1" },
			})
			bcn.audit.publish("harness.pool.banned", base_ctx, {
				ban_until_ms = bcn.monotonic_ms() + 60000,
				terminal_state = "failed",
				fallback = "testharness:1",
			})
			bcn.audit.publish("channel.outbound.sent", {
				agent_id = aid,
				channel = "testchan",
				thread_id = thid,
			}, {
				state = "completed",
				correlation = {
					runtime_session_id = sid,
					turn_id = tid,
					outbound_message_id = "msg-out-1",
				},
				metadata = { text = "done" },
			})
			bcn.audit.publish("harness.completed", base_ctx, {
				session_id = sid,
				turn_id = tid,
				payload = { type = "completed", event_name = "done" },
			})
		end)
"""
    return write_zip_plugin(
        dest,
        {
            "plugin.toml": """name = "testharness"
version = "0.1.0"
kind = "harness"
main = "main.lua"
description = "Test harness plugin."

[locales]
en = "locales/en.json"
zh-CN = "locales/zh-CN.json"

[permissions]
env = ["api_key"]

[options.model]
type = "string"
description = "Model identifier."

[options.effort]
type = "string"
description = "Reasoning effort."

[options.api_key]
type = "string"
write_only = true
description = "Harness API key."
""",
            "locales/en.json": json.dumps(
                {
                    "plugin.description": "Test harness plugin.",
                    "options.model.description": "Model identifier.",
                    "options.effort.description": "Reasoning effort.",
                    "options.api_key.description": "Harness API key.",
                }
            ),
            "locales/zh-CN.json": json.dumps(
                {
                    "plugin.description": "测试运行时插件。",
                    "options.model.description": "模型标识。",
                    "options.effort.description": "推理强度。",
                    "options.api_key.description": "运行时 API 密钥。",
                }
            ),
            "main.lua": f"""local bcn = require "bcn"

bcn.start({{
	start = function(input, options)
		{audit_block}
		return {{ quota = true }}
	end,
	read_quota = function(timeout_ms)
		return {{
			observed_at_ms = bcn.now(),
			windows = bcn.json.array({{
				{{ name = "5h", duration_minutes = 300, remaining_pct = 87.5 }},
			}}),
		}}
	end,
	inspect = function(workspace, timeout_ms)
		return {{
			available = true,
			version = "1.2.3",
			models = bcn.json.array({{
				{{
					id = "model-one",
					name = "Model One",
					efforts = bcn.json.array({{ "low", "high" }}),
					default_effort = "high",
					default = true,
				}},
			}}),
			skills = bcn.json.array({{
				{{
					name = "demo-skill",
					description = "Workspace skill from " .. tostring(workspace or ""),
					source = "workspace",
				}},
			}}),
			mcp_servers = bcn.json.array({{
				{{
					name = "demo-mcp",
					connection = "connected",
					auth = "none",
					tools = bcn.json.array({{
						{{ name = "ping", description = "Ping tool" }},
					}}),
				}},
			}}),
		}}
	end,
}})
""",
        },
    )


@dataclass
class Served:
    url: str
    password: str
    reported: list[Reported] = field(default_factory=list)


@asynccontextmanager
async def serving(port: int = 0) -> AsyncIterator[Served]:
    found: dict[str, Any] = {}
    printed: list[str] = []

    class Printed(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            printed.append(record.getMessage())

    @asynccontextmanager
    async def look(ctx: Context) -> AsyncIterator[None]:
        found["url"] = ctx.accept(HTTP).url
        yield

    @asynccontextmanager
    async def caller(ctx: Context) -> AsyncIterator[None]:
        """Calls any remote service/method on a connected computer."""
        server = ctx.accept(SERVER)
        computers = ctx.accept(COMPUTERS)

        async def ask(request: Request) -> Response:
            ids = await server.refs.values([request.path_params["ref"]])
            assert ids is not None
            payload = json.loads(await request.body())
            args = payload.get("args", [])
            kwargs = payload.get("kwargs", {})
            try:
                value = await computers.call(
                    ids[0],
                    request.path_params["service"],
                    request.path_params["method"],
                    *args,
                    **kwargs,
                )
            except TimeoutError:
                return JSONResponse({"silent": True}, status_code=504)
            except RemoteError as error:
                return JSONResponse(
                    {"failed": error.type, "message": error.message}, status_code=502
                )
            return JSONResponse({"value": value})

        async with server.module(
            "caller",
            ui=Starlette(
                routes=[Route("/{ref}/{service}/{method}", ask, methods=["POST"])]
            ),
        ):
            yield

    reported: list[Reported] = []

    async def heard(ctx: Context, value: Reported) -> None:
        del ctx
        reported.append(value)

    composition = await asyncio.to_thread(
        load,
        [
            ContribSpec(contrib="http", config={"listen": f"127.0.0.1:{port}"}),
            *(
                ContribSpec(contrib=name, config=config)
                for name, config in SERVER_ENTRIES
            ),
        ],
    )
    composition = composition.model_copy(
        update={
            "entries": (
                *composition.entries,
                ContribEntry(
                    name="caller",
                    definition=Contrib(
                        accepts=[SERVER, COMPUTERS],
                        lifespan=caller,
                        listen={REPORTED: heard},
                    ),
                ),
                ContribEntry(
                    name="look", definition=Contrib(accepts=[HTTP], lifespan=look)
                ),
            )
        }
    )
    logger = logging.getLogger("bazaar_contrib_server_access")
    handler = Printed()
    logger.addHandler(handler)
    try:
        async with ContribHub() as hub, hub.enable(composition):
            password = next(
                (
                    created.group(1)
                    for message in printed
                    if (created := re.search(r"with password (\S+);", message))
                ),
                "",
            )
            yield Served(found["url"], password, reported)
    finally:
        logger.removeHandler(handler)


@asynccontextmanager
async def http_client() -> AsyncIterator[httpx.AsyncClient]:
    async with await asyncio.to_thread(httpx.AsyncClient, timeout=90) as session:
        yield session


async def admin_login(served: Served, session: httpx.AsyncClient) -> None:
    res = await session.post(
        f"{served.url}/login/", data={"name": "admin", "password": served.password}
    )
    assert res.status_code in (200, 204, 302, 303), (res.status_code, res.text[:500])


async def enrol(
    served: Served, session: httpx.AsyncClient, name: str
) -> tuple[str, str]:
    page = await session.post(f"{served.url}/ui/computers/", data={"name": name})
    assert page.status_code == 200, (page.status_code, page.text[:3000])
    token = re.search(r"--option token=([^\"&\s]+)\"", page.text)
    ref = re.search(r'hx-get="/ui/computers/(\d+)"', page.text)
    assert token is not None and ref is not None
    return ref.group(1), token.group(1)


async def call_node(
    served: Served,
    session: httpx.AsyncClient,
    ref: str,
    service: str,
    method: str,
    args: list[Any] | None = None,
    kwargs: dict[str, Any] | None = None,
) -> httpx.Response:
    return await session.post(
        f"{served.url}/ui/caller/{ref}/{service}/{method}",
        content=json.dumps({"args": args or [], "kwargs": kwargs or {}}),
    )


async def until(check: Callable[[], bool], seconds: float = 60) -> None:
    for _ in range(int(seconds * 10)):
        if check():
            return
        await asyncio.sleep(0.1)
    raise TimeoutError(f"condition not met within {seconds} seconds")


def reported_events(served: Served, name: str) -> list[Reported]:
    return [report for report in served.reported if report.event.event_name == name]


def reported_requests(served: Served, name: str) -> list[Any]:
    return [
        report.event.payload.get("request")
        for report in served.reported
        if report.event.event_name == name and isinstance(report.event.payload, dict)
    ]


@dataclass
class RunningNode:
    home: Path
    data_dir: Path
    proc: subprocess.Popen[str]
    log_path: Path

    def log_text(self) -> str:
        return self.log_path.read_text(encoding="utf-8", errors="replace")


@asynccontextmanager
async def bcn_node(
    tmp_path: Path,
    starlink_cfg: dict[str, Any],
    *,
    env: dict[str, str] | None = None,
    extra_plugins: list[Path] | None = None,
    extra_config: str = "",
) -> AsyncIterator[RunningNode]:
    bcn_bin = resolve_bcn_bin()
    with tempfile.TemporaryDirectory(prefix="bcn-") as home_dir:
        home = Path(home_dir)
        data_dir = home / ".bcn"
        data_dir.mkdir(parents=True, exist_ok=True)
        zip_path = package_starlink_plugin(tmp_path / f"starlink-legacy-{time.time_ns()}.zip")
        for pkg in [zip_path, *(extra_plugins or [])]:
            install = subprocess.run(
                [bcn_bin, "--home", str(home), "plugin", "install", "--approve", str(pkg)],
                check=False,
                capture_output=True,
                text=True,
            )
            assert install.returncode == 0, (install.stdout, install.stderr)

        lines = [
            'version = "6"',
            "",
            "[logging]",
            'level = "info"',
            "",
            "[[starlink]]",
            'kind = "starlink-legacy"',
        ]
        for k, v in starlink_cfg.items():
            lines.append(f"{k} = {json.dumps(v)}")
        if extra_config:
            lines.extend(["", extra_config.strip()])
        (data_dir / "config.toml").write_text("\n".join(lines) + "\n", encoding="utf-8")

        proc_env = os.environ.copy()
        if env:
            proc_env.update(env)
        log_path = home / "bcn.log"
        log_file = log_path.open("w+", encoding="utf-8")
        proc = subprocess.Popen(
            [bcn_bin, "--home", str(home), "run"],
            env=proc_env,
            stdout=log_file,
            stderr=subprocess.STDOUT,
            text=True,
        )
        running = RunningNode(home=home, data_dir=data_dir, proc=proc, log_path=log_path)
        try:
            deadline = time.monotonic() + 30
            while True:
                assert proc.poll() is None, f"bcn exited early:\n{running.log_text()}"
                sock_ready = sys.platform == "win32" or (data_dir / "bcn.sock").exists()
                if sock_ready:
                    probe = subprocess.run(
                        [bcn_bin, "--home", str(home), "agent", "list"],
                        check=False,
                        capture_output=True,
                        text=True,
                    )
                    if probe.returncode == 0:
                        break
                assert time.monotonic() < deadline, f"bcn did not become ready:\n{running.log_text()}"
                await asyncio.sleep(0.1)
            yield running
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    await asyncio.to_thread(proc.wait, 10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    await asyncio.to_thread(proc.wait, 5)
            log_file.close()


def seed_conversation_data(home: Path, agent_id: str) -> dict[str, Any]:
    db_path = home / "node.sqlite3"
    att_id = "01900000-0000-7000-8000-000000000001"
    att_bytes = b"BCN-STARLINK-LEGACY-E2E-" * 30_000
    att_dir = home / "workspaces" / agent_id / "attachments"
    att_dir.mkdir(parents=True, exist_ok=True)
    (att_dir / f"{att_id}.bin").write_bytes(att_bytes)

    con = sqlite3.connect(db_path)
    try:
        cur = con.cursor()
        # 1. Approved DM with attachment + reminder
        cur.execute(
            """INSERT INTO channel_sessions
            (id, agent_id, channel, provider_thread_id, target_kind, following,
             created_at_ms, updated_at_ms, last_inbound_at_ms, target_handle,
             target_handle_key, channel_identity, review)
            VALUES ('sess-dm', ?, 'testchan', 'chat-hanchin', 'dm', 1, 1000, 2000, 2000,
                    'hanchin', 'hanchin', 'bot-test-1', 'approved')""",
            (agent_id,),
        )
        cur.execute(
            """INSERT INTO threads
            (id, agent_id, channel_session_id, workspace_id, created_at_ms,
             updated_at_ms, last_activity_at_ms, metadata_json)
            VALUES ('thread-dm', ?, 'sess-dm', ?, 1000, 2000, 2000, '{}')""",
            (agent_id, agent_id),
        )
        cur.execute(
            """INSERT INTO messages
            (message_id, seq, direction, agent_id, thread_id, channel_session_id,
             channel, provider_thread_id, provider_message_id, provider_time_ms,
             received_at_ms, sender, sender_id, sender_display_name, message_type,
             target, target_kind, body, mentions_agent, notifies_runtime,
             metadata_json, edit_version)
            VALUES ('msg-1', 1, 'inbound', ?, 'thread-dm', 'sess-dm', 'testchan',
                    'chat-hanchin', 'pm-1', 1500, 1500, 'hanchin', 'u-1', 'Hanchin',
                    'text', 'dm:sess-dm', 'dm', '周五下午开评审会，记得带排期表。',
                    0, 0, '{"sender_kind":"human"}', '')""",
            (agent_id,),
        )
        cur.execute(
            """INSERT INTO inbound_attachments
            (attachment_id, message_id, ordinal, name, kind, state, media_type,
             relative_path, size_bytes)
            VALUES (?, 'msg-1', 0, 'checks.bin', 'file', 'ready',
                    'application/octet-stream', ?, ?)""",
            (att_id, f"attachments/{att_id}.bin", len(att_bytes)),
        )
        cur.execute(
            """INSERT INTO reminders
            (reminder_id, agent_id, owner_thread_id, anchor_message_id, title,
             state, next_fire_at_ms, repeat_rule, timezone, revision,
             created_at_ms, updated_at_ms)
            VALUES ('rem-1', ?, 'thread-dm', 'msg-1', '跟进评审会', 'scheduled',
                    9999999999999, NULL, 'UTC', 1, 1600, 1600)""",
            (agent_id,),
        )
        # 2. Approved group (hydrates conversation_key from testchan)
        cur.execute(
            """INSERT INTO channel_sessions
            (id, agent_id, channel, provider_thread_id, target_kind, following,
             created_at_ms, updated_at_ms, last_inbound_at_ms, target_display_name,
             channel_identity, review)
            VALUES ('sess-grp', ?, 'testchan', 'group-42', 'group', 1, 2500, 2500,
                    2500, 'Dev Room', 'bot-test-1', 'approved')""",
            (agent_id,),
        )
        cur.execute(
            """INSERT INTO threads
            (id, agent_id, channel_session_id, workspace_id, created_at_ms,
             updated_at_ms, last_activity_at_ms, metadata_json)
            VALUES ('thread-grp', ?, 'sess-grp', ?, 2500, 2500, 2500, '{}')""",
            (agent_id, agent_id),
        )
        cur.execute(
            """INSERT INTO messages
            (message_id, seq, direction, agent_id, thread_id, channel_session_id,
             channel, provider_thread_id, provider_message_id, provider_time_ms,
             received_at_ms, sender, sender_id, sender_display_name, message_type,
             target, target_kind, body, mentions_agent, notifies_runtime,
             metadata_json, edit_version)
            VALUES ('msg-grp-1', 1, 'inbound', ?, 'thread-grp', 'sess-grp', 'testchan',
                    'group-42', 'pm-grp-1', 2500, 2500, 'hanchin', 'u-1', 'Hanchin',
                    'text', 'group:sess-grp', 'group', '群里同步一下进度',
                    0, 0, '{"sender_kind":"human"}', '')""",
            (agent_id,),
        )
        # 3. Pending DM to verify collaboration.review_contact
        cur.execute(
            """INSERT INTO channel_sessions
            (id, agent_id, channel, provider_thread_id, target_kind, following,
             created_at_ms, updated_at_ms, last_inbound_at_ms, target_handle,
             target_handle_key, channel_identity, review)
            VALUES ('sess-pending', ?, 'testchan', 'chat-guest', 'dm', 1, 2800, 2800,
                    2800, 'guest', 'guest', 'bot-test-1', 'pending')""",
            (agent_id,),
        )
        cur.execute(
            """INSERT INTO threads
            (id, agent_id, channel_session_id, workspace_id, created_at_ms,
             updated_at_ms, last_activity_at_ms, metadata_json)
            VALUES ('thread-pending', ?, 'sess-pending', ?, 2800, 2800, 2800, '{}')""",
            (agent_id, agent_id),
        )
        cur.execute(
            """INSERT INTO messages
            (message_id, seq, direction, agent_id, thread_id, channel_session_id,
             channel, provider_thread_id, provider_message_id, provider_time_ms,
             received_at_ms, sender, sender_id, sender_display_name, message_type,
             target, target_kind, body, mentions_agent, notifies_runtime,
             metadata_json, edit_version)
            VALUES ('msg-pending-1', 1, 'inbound', ?, 'thread-pending', 'sess-pending',
                    'testchan', 'chat-guest', 'pm-p-1', 2800, 2800, 'guest', 'u-2',
                    'Guest', 'text', 'dm:sess-pending', 'dm', '你好，申请通过一下',
                    0, 0, '{"sender_kind":"human"}', '')""",
            (agent_id,),
        )
        # 4. Oversized > 1 MiB thread to verify ResultTooLarge
        cur.execute(
            """INSERT INTO channel_sessions
            (id, agent_id, channel, provider_thread_id, target_kind, following,
             created_at_ms, updated_at_ms, last_inbound_at_ms, target_display_name,
             channel_identity, review)
            VALUES ('sess-big', ?, 'testchan', 'chat-big', 'group', 1, 3000, 3000,
                    3000, 'Big Room', 'bot-test-1', 'approved')""",
            (agent_id,),
        )
        cur.execute(
            """INSERT INTO threads
            (id, agent_id, channel_session_id, workspace_id, created_at_ms,
             updated_at_ms, last_activity_at_ms, metadata_json)
            VALUES ('thread-big', ?, 'sess-big', ?, 3000, 3000, 3000, '{}')""",
            (agent_id, agent_id),
        )
        cur.execute(
            """INSERT INTO messages
            (message_id, seq, direction, agent_id, thread_id, channel_session_id,
             channel, provider_thread_id, provider_message_id, provider_time_ms,
             received_at_ms, sender, sender_id, sender_display_name, message_type,
             target, target_kind, body, mentions_agent, notifies_runtime,
             metadata_json, edit_version)
            VALUES ('msg-big', 1, 'inbound', ?, 'thread-big', 'sess-big', 'testchan',
                    'chat-big', 'pm-big', 3000, 3000, 'hanchin', 'u-1', 'Hanchin',
                    'text', 'group:sess-big', 'group', ?, 0, 0,
                    '{"sender_kind":"human"}', '')""",
            (agent_id, "x" * 1_200_000),
        )
        con.commit()
    finally:
        con.close()
    return {"attachment_id": att_id, "attachment_bytes": att_bytes}


async def test_agents_config_providers_activity_workspace_and_skills(tmp_path: Path):
    chan_zip = package_test_channel(tmp_path / "testchan.zip")
    harness_zip = package_test_harness(tmp_path / "testharness.zip")

    async with serving() as served, http_client() as boss:
        await admin_login(served, boss)
        ref, token = await enrol(served, boss, "legacy-node-1")

        async with bcn_node(
            tmp_path,
            {"server": served.url, "token": token},
            env={"TESTCHAN_SECRET": "env-chan-secret"},
            extra_plugins=[chan_zip, harness_zip],
        ) as running:
            # 1. Skipped node.info returns LookupError cleanly (non-fatal to server)
            info_res = await call_node(served, boss, ref, "node", "info")
            assert info_res.status_code == 502
            assert info_res.json()["failed"] == "LookupError"

            # 2. agent-configuration.providers validated by real legacy Providers model
            prov_res = await call_node(served, boss, ref, "agent-configuration", "providers")
            assert prov_res.status_code == 200, prov_res.text
            providers = Providers.model_validate(prov_res.json()["value"])
            chan_schema = next(s.json_schema for s in providers.channel if s.kind == "testchan")
            harness_schema = next(s.json_schema for s in providers.harness if s.kind == "testharness")
            assert chan_schema["required"] == ["app_id"]
            assert chan_schema["properties"]["secret"]["writeOnly"] is True
            assert chan_schema["properties"]["secret_env"]["type"] == "string"
            assert chan_schema["properties"]["region"]["enum"] == ["feishu", "lark"]
            assert chan_schema["properties"]["region"]["default"] == "feishu"
            assert chan_schema["x-locales"]["en"]["app_id.description"] == "Test app identifier."
            assert chan_schema["x-locales"]["zh-CN"]["app_id.description"] == "测试应用 ID。"
            assert harness_schema["properties"]["model"]["x-inspect"] == "models"
            assert harness_schema["properties"]["effort"]["x-inspect"] == "efforts"
            assert harness_schema["properties"]["api_key"]["writeOnly"] is True
            assert harness_schema["properties"]["api_key_env"]["type"] == "string"

            # 3. agent-configuration.list initially empty
            empty_list_res = await call_node(served, boss, ref, "agent-configuration", "list")
            assert empty_list_res.status_code == 200, empty_list_res.text
            empty_listing = Listing.model_validate(empty_list_res.json()["value"])
            assert empty_listing.agents == ()
            assert isinstance(empty_listing.revision, str) and empty_listing.revision

            # 4. agent-configuration.add in legacy format -> validates AgentView & secret masking
            add_payload = {
                "name": "kana-legacy",
                "idle_timeout": 120.0,
                "mode": "session",
                "session": {"config": {"sandbox": {"policy": "workspace-write"}}},
                "channel": [
                    {
                        "kind": "testchan",
                        "app_id": "app-123",
                        "secret": "literal-chan-secret",
                        "region": "lark",
                    }
                ],
                "harness": [
                    {
                        "kind": "testharness",
                        "model": "model-one",
                        "effort": "high",
                        "api_key": "literal-harness-secret",
                    }
                ],
            }
            add_res = await call_node(served, boss, ref, "agent-configuration", "add", [add_payload])
            assert add_res.status_code == 200, add_res.text
            created = AgentView.model_validate(add_res.json()["value"])
            assert created.name == "kana-legacy"
            assert created.mode == "session"
            assert created.session is not None
            assert created.session.config.sandbox.policy == "workspace-write"
            assert created.channel[0].connection == "testchan:0"
            assert created.channel[0].secrets == ("secret",)
            assert "secret" not in created.channel[0].values
            assert created.channel[0].values["app_id"] == "app-123"
            assert created.harness[0].connection == "testharness:0"
            assert created.harness[0].secrets == ("api_key",)
            assert "api_key" not in created.harness[0].values

            # 5. agent-configuration.list reflects created agent + revision
            list_res = await call_node(served, boss, ref, "agent-configuration", "list")
            assert list_res.status_code == 200, list_res.text
            listing = Listing.model_validate(list_res.json()["value"])
            assert len(listing.agents) == 1
            assert listing.agents[0].id == created.id
            assert listing.revision != empty_listing.revision

            # 6. agent-activity.agents validates all 11 required nullable keys + quota + channel identity
            act_res = await call_node(served, boss, ref, "agent-activity", "agents")
            assert act_res.status_code == 200, act_res.text
            activities = ACTIVITY_MAP.validate_python(act_res.json()["value"])
            assert created.id in activities
            act = activities[created.id]
            assert act.state == "running"
            assert act.channels[0].connection == "testchan:0"
            assert act.channels[0].identity is not None
            assert act.channels[0].identity.id == "bot-test-1"
            assert act.runtimes[0].connection == "testharness:0"
            assert act.runtimes[0].quota is not None
            assert act.runtimes[0].quota.windows[0].remaining_pct == 87.5

            # Real Legacy BCS /ui/agents/ page triggers Fleet poll & renders our agent
            rendered = ""
            for _ in range(50):
                ui_agents = await boss.get(f"{served.url}/ui/agents/")
                assert ui_agents.status_code == 200, ui_agents.text[:500]
                if "kana-legacy" in ui_agents.text:
                    rendered = ui_agents.text
                    break
                await asyncio.sleep(0.1)
            assert "kana-legacy" in rendered
            agent_ref_match = re.search(r'href="/ui/agents/(\d+)"', rendered)
            assert agent_ref_match is not None, rendered[:1000]
            agent_ref = agent_ref_match.group(1)

            # Missing physical workspace directory returns FileNotFoundError via err.code == "not_found"
            # and /ui/agents/<ref>?tab=workspace renders HTTP 200 empty state cleanly.
            ws = running.data_dir / "workspaces" / created.id
            if ws.exists():
                shutil.rmtree(ws)
            missing_ws = await call_node(
                served, boss, ref, "agent-configuration", "workspace", [created.id, "", 0]
            )
            assert missing_ws.status_code == 502
            assert missing_ws.json()["failed"] == "FileNotFoundError"
            ui_ws_empty = await boss.get(f"{served.url}/ui/agents/{agent_ref}?tab=workspace")
            assert ui_ws_empty.status_code == 200, ui_ws_empty.text[:500]

            # 7. agent-configuration.edit: stale expected_revision -> ConfigConflict
            stale_res = await call_node(
                served,
                boss,
                ref,
                "agent-configuration",
                "edit",
                [created.id, {**add_payload, "name": "stale-name"}],
                {"expected_revision": "0000-stale-rev"},
            )
            assert stale_res.status_code == 502
            assert stale_res.json()["failed"] == "ConfigConflict"

            # Valid edit omitting literal secrets preserves them via connection key
            edit_keep_payload = {
                "name": "kana-renamed",
                "idle_timeout": 300.0,
                "mode": "session",
                "session": {"config": {"sandbox": {"policy": "danger-full-access"}}},
                "channel": [
                    {
                        "kind": "testchan",
                        "connection": "testchan:0",
                        "app_id": "app-123",
                        "region": "feishu",
                    }
                ],
                "harness": [
                    {
                        "kind": "testharness",
                        "connection": "testharness:0",
                        "model": "model-one",
                        "effort": "low",
                    }
                ],
            }
            edit_res = await call_node(
                served,
                boss,
                ref,
                "agent-configuration",
                "edit",
                [created.id, edit_keep_payload],
                {"expected_revision": listing.revision},
            )
            assert edit_res.status_code == 200, edit_res.text
            edited_view = AgentView.model_validate(edit_res.json()["value"])
            assert edited_view.name == "kana-renamed"
            assert edited_view.session is not None
            assert edited_view.session.config.sandbox.policy == "danger-full-access"
            assert edited_view.channel[0].secrets == ("secret",)
            assert edited_view.harness[0].secrets == ("api_key",)

            # Edit switching from literal secret to secret_env does not collide with saved literal secret
            rev_after_edit = Listing.model_validate(
                (await call_node(served, boss, ref, "agent-configuration", "list")).json()["value"]
            ).revision
            edit_env_payload = {
                "name": "kana-renamed",
                "idle_timeout": 300.0,
                "mode": "dangerous_individual",
                "session": None,
                "channel": [
                    {
                        "kind": "testchan",
                        "connection": "testchan:0",
                        "app_id": "app-123",
                        "secret_env": "TESTCHAN_SECRET",
                        "region": "feishu",
                    }
                ],
                "harness": [
                    {
                        "kind": "testharness",
                        "connection": "testharness:0",
                        "model": "model-one",
                    }
                ],
            }
            edit_env_res = await call_node(
                served,
                boss,
                ref,
                "agent-configuration",
                "edit",
                [created.id, edit_env_payload],
                {"expected_revision": rev_after_edit},
            )
            assert edit_env_res.status_code == 200, edit_env_res.text
            env_view = AgentView.model_validate(edit_env_res.json()["value"])
            assert env_view.mode == "dangerous_individual"
            assert env_view.session is None
            assert env_view.channel[0].secrets == ()
            assert env_view.channel[0].values["secret_env"] == "TESTCHAN_SECRET"
            assert env_view.harness[0].secrets == ("api_key",)

            # 8. Workspace directory listing (sorting, pagination, symlink skipping) & file read
            ws = running.data_dir / "workspaces" / created.id
            ws.mkdir(parents=True, exist_ok=True)
            (ws / "alpha-dir").mkdir(exist_ok=True)
            (ws / "alpha-dir" / "nested.txt").write_text("nested hello\n", encoding="utf-8")
            (ws / "notes.md").write_text("中文内容 UTF-8\n", encoding="utf-8")
            (ws / "blob.bin").write_bytes(b"\xff\xfe\x00\x80")
            (ws / "huge.txt").write_bytes(b"a" * (1024 * 1024 + 16))
            for idx in range(52):
                (ws / f"item-{idx:02d}.txt").write_text(f"item {idx}", encoding="utf-8")
            os.symlink(ws / "notes.md", ws / "link-internal.md")
            os.symlink(running.data_dir / "config.toml", ws / "link-escape.toml")
            os.symlink(ws / "does-not-exist", ws / "link-broken")

            page0_res = await call_node(served, boss, ref, "agent-configuration", "workspace", [created.id, "", 0])
            assert page0_res.status_code == 200, page0_res.text
            page0 = Directory.model_validate(page0_res.json()["value"])
            assert page0.path == ""
            assert len(page0.entries) == 50
            assert page0.total >= 56
            dir_names = [e.name for e in page0.entries if e.directory]
            assert "alpha-dir" in dir_names
            assert all(page0.entries[i].directory for i in range(len(dir_names)))
            assert dir_names == sorted(dir_names)

            page1_res = await call_node(served, boss, ref, "agent-configuration", "workspace", [created.id, "", 50])
            assert page1_res.status_code == 200, page1_res.text
            page1 = Directory.model_validate(page1_res.json()["value"])
            all_names = [e.name for e in (*page0.entries, *page1.entries)]
            assert "link-internal.md" not in all_names
            assert "link-escape.toml" not in all_names
            assert "link-broken" not in all_names

            sub_res = await call_node(served, boss, ref, "agent-configuration", "workspace", [created.id, "alpha-dir", 0])
            assert sub_res.status_code == 200, sub_res.text
            sub = Directory.model_validate(sub_res.json()["value"])
            assert sub.path == "alpha-dir"
            assert [e.name for e in sub.entries] == ["nested.txt"]

            trav_res = await call_node(served, boss, ref, "agent-configuration", "workspace", [created.id, "..", 0])
            assert trav_res.status_code == 502

            read_utf8 = File.model_validate(
                (await call_node(served, boss, ref, "agent-configuration", "read", [created.id, "notes.md"])).json()["value"]
            )
            assert read_utf8.path == "notes.md"
            assert read_utf8.content == "中文内容 UTF-8\n"

            read_nested = File.model_validate(
                (await call_node(served, boss, ref, "agent-configuration", "read", [created.id, "alpha-dir/nested.txt"])).json()["value"]
            )
            assert read_nested.path == "alpha-dir/nested.txt"
            assert read_nested.content == "nested hello\n"

            read_bin = File.model_validate(
                (await call_node(served, boss, ref, "agent-configuration", "read", [created.id, "blob.bin"])).json()["value"]
            )
            assert read_bin.content is None

            read_huge = File.model_validate(
                (await call_node(served, boss, ref, "agent-configuration", "read", [created.id, "huge.txt"])).json()["value"]
            )
            assert read_huge.content is None

            for forbidden in ("link-internal.md", "link-escape.toml", "../config.toml", "alpha-dir"):
                bad = await call_node(served, boss, ref, "agent-configuration", "read", [created.id, forbidden])
                assert bad.status_code == 502, (forbidden, bad.text)

            # 9. Skills & harness inspect (with agent_id and without agent_id)
            insp_agent_res = await call_node(
                served, boss, ref, "agent-configuration", "inspect", ["testharness", created.id]
            )
            assert insp_agent_res.status_code == 200, insp_agent_res.text
            insp_agent = Inspection.model_validate(insp_agent_res.json()["value"])
            assert insp_agent.available is True
            assert insp_agent.version == "1.2.3"
            assert insp_agent.models[0].id == "model-one"
            assert insp_agent.skills[0].name == "demo-skill"
            assert created.id in insp_agent.skills[0].description
            assert insp_agent.mcp_servers[0].name == "demo-mcp"

            insp_empty_res = await call_node(
                served, boss, ref, "agent-configuration", "inspect", ["testharness", None]
            )
            assert insp_empty_res.status_code == 200, insp_empty_res.text
            insp_empty = Inspection.model_validate(insp_empty_res.json()["value"])
            assert insp_empty.available is True
            assert insp_empty.models[0].efforts == ("low", "high")

            # 10. agent-configuration.remove -> returns AgentView and empties list
            rem_res = await call_node(served, boss, ref, "agent-configuration", "remove", [created.id])
            assert rem_res.status_code == 200, rem_res.text
            removed = AgentView.model_validate(rem_res.json()["value"])
            assert removed.id == created.id
            after_remove = Listing.model_validate(
                (await call_node(served, boss, ref, "agent-configuration", "list")).json()["value"]
            )
            assert after_remove.agents == ()


async def test_conversations_conversation_key_and_collaboration_approval(tmp_path: Path):
    chan_zip = package_test_channel(tmp_path / "testchan.zip")
    harness_zip = package_test_harness(tmp_path / "testharness.zip")
    agent_id = "agent-conv-e2e"
    agent_cfg = f"""[[agents]]
id = "{agent_id}"
name = "conv-agent"
mode = "session"
sandbox = "workspace-write"
idle_timeout = 0

[[agents.channel]]
kind = "testchan"
app_id = "app-conv"
secret = "conv-secret"

[[agents.harness]]
kind = "testharness"
model = "model-one"
"""

    async with serving() as served, http_client() as boss:
        await admin_login(served, boss)
        ref, token = await enrol(served, boss, "legacy-conv")

        async with bcn_node(
            tmp_path,
            {"server": served.url, "token": token},
            extra_plugins=[chan_zip, harness_zip],
            extra_config=agent_cfg,
        ) as running:
            seeded = seed_conversation_data(running.data_dir, agent_id)

            # 1. All 7 conversation.* endpoints validated by real legacy conversation models
            approved_page = Page.model_validate(
                (
                    await call_node(
                        served, boss, ref, "conversation", "conversations", [agent_id, "approved", 0, 50]
                    )
                ).json()["value"]
            )
            assert approved_page.total == 3
            assert approved_page.pending_review == 1
            by_tid = {c.thread_id: c for c in approved_page.conversations}
            assert by_tid["thread-dm"].conversation_key is None
            assert by_tid["thread-grp"].conversation_key == "testchan:group-42"

            pending_page = Page.model_validate(
                (
                    await call_node(
                        served, boss, ref, "conversation", "conversations", [agent_id, "pending", 0, 50]
                    )
                ).json()["value"]
            )
            assert pending_page.total == 1
            assert pending_page.conversations[0].thread_id == "thread-pending"

            detail = Detail.model_validate(
                (
                    await call_node(
                        served, boss, ref, "conversation", "conversation", [agent_id, "thread-grp"]
                    )
                ).json()["value"]
            )
            assert detail.conversation.conversation_key == "testchan:group-42"
            assert detail.message_count == 1

            hist = History.model_validate(
                (
                    await call_node(
                        served, boss, ref, "conversation", "history", [agent_id, "thread-dm"], {"limit": 50}
                    )
                ).json()["value"]
            )
            assert len(hist.messages) == 1 and hist.messages[0].message_id == "msg-1"

            timeline = History.model_validate(
                (
                    await call_node(
                        served, boss, ref, "conversation", "timeline", [agent_id, "thread-grp"], {"limit": 10}
                    )
                ).json()["value"]
            )
            assert len(timeline.messages) == 1 and timeline.messages[0].message_id == "msg-grp-1"

            found = Found.model_validate(
                (
                    await call_node(
                        served, boss, ref, "conversation", "search", [agent_id, "排期表", "relevance"]
                    )
                ).json()["value"]
            )
            assert found.total == 1
            assert any(matched for _, matched in found.messages[0].parts)

            assembled = bytearray()
            while True:
                seg = Segment.model_validate(
                    (
                        await call_node(
                            served,
                            boss,
                            ref,
                            "conversation",
                            "attachment",
                            [agent_id, seeded["attachment_id"], len(assembled)],
                        )
                    ).json()["value"]
                )
                assembled.extend(base64.b64decode(seg.data))
                if len(assembled) >= seg.size_bytes:
                    break
            assert bytes(assembled) == seeded["attachment_bytes"]

            rems = REMINDER_LIST.validate_python(
                (await call_node(served, boss, ref, "conversation", "reminders", [agent_id])).json()["value"]
            )
            assert len(rems) == 1 and rems[0].title == "跟进评审会"

            oversized = await call_node(
                served, boss, ref, "conversation", "history", [agent_id, "thread-big"]
            )
            assert oversized.status_code == 502
            assert oversized.json()["failed"] == "ResultTooLarge"

            # 2. collaboration.setting / set_setting + review_contact
            init_reply = (
                await call_node(served, boss, ref, "collaboration", "setting", [agent_id, "review.reply"])
            ).json()["value"]
            assert init_reply is None

            set_res = await call_node(
                served, boss, ref, "collaboration", "set_setting", [agent_id, "review.reply", "稍后通过"]
            )
            assert set_res.status_code == 200, set_res.text
            saved_reply = (
                await call_node(served, boss, ref, "collaboration", "setting", [agent_id, "review.reply"])
            ).json()["value"]
            assert saved_reply == "稍后通过"

            rev_res = await call_node(
                served, boss, ref, "collaboration", "review_contact", ["thread-pending", "approved"]
            )
            assert rev_res.status_code == 200, rev_res.text

            after_review = Page.model_validate(
                (
                    await call_node(
                        served, boss, ref, "conversation", "conversations", [agent_id, "pending", 0, 50]
                    )
                ).json()["value"]
            )
            assert after_review.total == 0

            # Real Legacy BCS /ui/chats/ page renders cleanly
            ui_chats = await boss.get(f"{served.url}/ui/chats/")
            assert ui_chats.status_code == 200, ui_chats.text[:500]


async def test_audit_event_adaptation_activity_ledger_and_422_poison_pill(
    tmp_path: Path, isolated_home: Path
):
    chan_zip = package_test_channel(tmp_path / "testchan.zip")
    harness_zip = package_test_harness(tmp_path / "testharness.zip", emit_audit_suite=True)
    agent_id = "agent-audit-e2e"
    agent_cfg = f"""[[agents]]
id = "{agent_id}"
name = "audit-agent"
mode = "session"
sandbox = "workspace-write"
idle_timeout = 0

[[agents.channel]]
kind = "testchan"
app_id = "app-audit"
secret = "audit-secret"

[[agents.harness]]
kind = "testharness"
model = "model-one"
"""

    async with serving() as served, http_client() as boss:
        await admin_login(served, boss)
        ref, token = await enrol(served, boss, "legacy-audit")

        # Part A: Real audit stream directly into full legacy server + server-activity Ledger
        async with bcn_node(
            tmp_path,
            {"server": served.url, "token": token},
            extra_plugins=[chan_zip, harness_zip],
            extra_config=agent_cfg,
        ):
            await until(lambda: len(reported_events(served, "harness.completed")) >= 1)

            # Compaction events renamed from harness.context.compaction.* -> harness.compaction.*
            started = reported_events(served, "harness.compaction.started")
            completed = reported_events(served, "harness.compaction.completed")
            assert len(started) == 1
            assert started[0].event.payload["payload"]["type"] == "compaction.started"
            assert len(completed) == 1
            assert completed[0].event.payload["payload"]["type"] == "compaction.completed"
            assert reported_events(served, "harness.context.compaction.started") == []

            # harness.pool.banned ban_until_ms converted from monotonic ms to Unix epoch ms
            banned = reported_events(served, "harness.pool.banned")
            assert len(banned) == 1
            assert banned[0].event.payload["ban_until_ms"] > 1_700_000_000_000

            # channel.outbound.sent context fallback populated from payload.correlation
            outbound = reported_events(served, "channel.outbound.sent")
            assert len(outbound) == 1
            assert outbound[0].event.context.session_id == "sess-audit-1"
            assert outbound[0].event.context.turn_id == "turn-audit-1"
            assert outbound[0].event.context.message_id == "msg-out-1"

            # Real legacy server-activity SQLite ledger persisted turns, usage, and events
            bcs_db = next(isolated_home.rglob("*.sqlite3"))

            def ledger_committed() -> bool:
                con = sqlite3.connect(bcs_db)
                try:
                    turn_row = con.execute(
                        "SELECT outcome, model, commands FROM turns WHERE turn_id = ?",
                        ("turn-audit-1",),
                    ).fetchone()
                    usage_row = con.execute(
                        "SELECT input_tokens, output_tokens FROM usage WHERE session_id = ?",
                        ("sess-audit-1",),
                    ).fetchone()
                    return (
                        turn_row == ("completed", "model-one", 1)
                        and usage_row == (120, 45)
                    )
                finally:
                    con.close()

            await until(ledger_committed)

            ui_activity = await boss.get(f"{served.url}/ui/activity/feed")
            assert ui_activity.status_code == 200, ui_activity.text[:500]

        # Part B: HTTP 422 poison-pill isolation does not wedge subsequent events
        rejected_422 = 0
        proxy_port = free_port()

        async def proxy_handler(request: Request) -> Response:
            nonlocal rejected_422
            body = await request.body()
            if request.url.path.endswith("/report") and request.method == "POST":
                parsed = json.loads(body)
                if any(ev.get("event_name") == "harness.model.updated" for ev in parsed.get("events", [])):
                    rejected_422 += 1
                    return Response(status_code=422)
            headers = {
                k: v for k, v in request.headers.items() if k.lower() not in ("host", "content-length")
            }
            target_url = f"{served.url}{request.url.path}"
            if request.url.query:
                target_url = f"{target_url}?{request.url.query}"
            resp = await boss.request(request.method, target_url, headers=headers, content=body)
            return Response(content=resp.content, status_code=resp.status_code)

        proxy_app = Starlette(
            routes=[
                Route(
                    "/{path:path}",
                    proxy_handler,
                    methods=["GET", "POST", "PUT", "DELETE"],
                )
            ]
        )
        config = uvicorn.Config(proxy_app, host="127.0.0.1", port=proxy_port, log_level="error")
        uv_server = uvicorn.Server(config)
        server_task = asyncio.create_task(uv_server.serve())
        try:
            await until(lambda: uv_server.started)
            before_completed = len(reported_events(served, "harness.completed"))
            async with bcn_node(
                tmp_path,
                {"server": f"http://127.0.0.1:{proxy_port}", "token": token},
                extra_plugins=[chan_zip, harness_zip],
                extra_config=agent_cfg,
            ) as running:
                await until(
                    lambda: len(reported_events(served, "harness.completed")) > before_completed
                )
                assert rejected_422 >= 1
                assert "HTTP 422" in running.log_text()
        finally:
            uv_server.should_exit = True
            await server_task


async def test_outage_recovery_queues_and_delivers_once(tmp_path: Path):
    port = free_port()
    async with http_client() as boss, serving(port) as served:
        await admin_login(served, boss)
        _, token = await enrol(served, boss, "legacy-away")
        server_url = served.url

    # Server outage queueing and single delivery on recovery
    async with bcn_node(tmp_path, {"server": server_url, "token": token}) as running:
        await until(lambda: '"starlink.failed"' in running.log_text())
        async with serving(port) as back:
            await until(
                lambda: "listen" in reported_requests(back, "starlink.failed")
                and "listen" in reported_requests(back, "starlink.recovered")
            )
            assert reported_requests(back, "starlink.failed").count("listen") == 1
            assert reported_requests(back, "starlink.recovered").count("listen") == 1


async def test_token_env_401_and_prompt_shutdown(tmp_path: Path):
    # token_env resolution, prompt shutdown during 25s long-poll, and 401 rejection
    async with serving() as served, http_client() as boss:
        await admin_login(served, boss)
        ref, token = await enrol(served, boss, "legacy-env")

        t0 = 0.0
        async with bcn_node(
            tmp_path,
            {"server": served.url, "token_env": "STARLINK_LEGACY_E2E_TOKEN"},
            env={"STARLINK_LEGACY_E2E_TOKEN": token},
        ):
            listed = await call_node(served, boss, ref, "agent-configuration", "list")
            assert listed.status_code == 200
            assert Listing.model_validate(listed.json()["value"]).agents == ()
            await asyncio.sleep(0.3)
            t0 = time.monotonic()
        elapsed = time.monotonic() - t0
        assert elapsed < 5.0, f"bcn shutdown blocked on long-poll ({elapsed:.2f}s)"

        async with bcn_node(tmp_path, {"server": served.url, "token": "bad:token"}) as running:
            await until(lambda: '"starlink.rejected"' in running.log_text())
            probe = subprocess.run(
                [resolve_bcn_bin(), "--home", str(running.home), "agent", "list"],
                check=False,
                capture_output=True,
                text=True,
            )
            assert probe.returncode == 0, (probe.stdout, probe.stderr)
