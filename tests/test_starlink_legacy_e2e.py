"""Real end-to-end acceptance tests for plugin-bridge-starlink-legacy against a
real legacy Bazaar Compute Server stack and a real `bcn run` process."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import signal
import socket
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
from bazaar_contrib_http import HTTP
from bazaar_contrib_server import SERVER
from bazaar_contrib_server_agent.models import Activity, Listing, Providers
from bazaar_contrib_server_computer import COMPUTERS, REPORTED, Reported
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
) -> AsyncIterator[RunningNode]:
    bcn_bin = resolve_bcn_bin()
    with tempfile.TemporaryDirectory(prefix="bcn-") as home_dir:
        home = Path(home_dir)
        data_dir = home / ".bcn"
        data_dir.mkdir(parents=True, exist_ok=True)
        zip_path = package_starlink_plugin(tmp_path / f"starlink-legacy-{time.time_ns()}.zip")
        install = subprocess.run(
            [bcn_bin, "--home", str(home), "plugin", "install", "--approve", str(zip_path)],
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


async def test_real_link_baseline_rpc_and_ui(tmp_path: Path):
    async with serving() as served, http_client() as boss:
        await admin_login(served, boss)
        ref, token = await enrol(served, boss, "legacy-node-1")

        async with bcn_node(tmp_path, {"server": served.url, "token": token}):
            # 1. Unimplemented node.info returns LookupError cleanly (non-fatal to server)
            info_res = await call_node(served, boss, ref, "node", "info")
            assert info_res.status_code == 502
            assert info_res.json()["failed"] == "LookupError"

            # 2. agent-configuration.providers validates against real legacy Providers model
            prov_res = await call_node(served, boss, ref, "agent-configuration", "providers")
            assert prov_res.status_code == 200, prov_res.text
            providers = Providers.model_validate(prov_res.json()["value"])
            assert providers.channel == ()
            assert providers.harness == ()

            # 3. agent-configuration.list validates against real legacy Listing model
            list_res = await call_node(served, boss, ref, "agent-configuration", "list")
            assert list_res.status_code == 200, list_res.text
            listing = Listing.model_validate(list_res.json()["value"])
            assert listing.agents == ()
            assert isinstance(listing.revision, str) and listing.revision

            # 4. agent-activity.agents validates against real legacy Activity map
            act_res = await call_node(served, boss, ref, "agent-activity", "agents")
            assert act_res.status_code == 200, act_res.text
            assert ACTIVITY_MAP.validate_python(act_res.json()["value"]) == {}

            # 5. Real Legacy BCS UI pages render cleanly against the connected node
            for path in ("/ui/agents/", "/ui/chats/", "/ui/activity/feed"):
                page = await boss.get(f"{served.url}{path}")
                assert page.status_code == 200, (path, page.text[:500])


async def test_outage_recovery_queues_and_delivers_once(tmp_path: Path):
    port = free_port()
    async with http_client() as boss, serving(port) as served:
        await admin_login(served, boss)
        _, token = await enrol(served, boss, "legacy-away")
        server_url = served.url

    # Server outage queueing and single delivery on recovery
    async with bcn_node(tmp_path, {"server": server_url, "token": token}):
        # Give starlink-legacy time to fail connecting while the server is down and enqueue starlink.failed.
        await asyncio.sleep(2.0)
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
            await until(lambda: "does not take the token" in running.log_text())
            probe = subprocess.run(
                [resolve_bcn_bin(), "--home", str(running.home), "agent", "list"],
                check=False,
                capture_output=True,
                text=True,
            )
            assert probe.returncode == 0, (probe.stdout, probe.stderr)
