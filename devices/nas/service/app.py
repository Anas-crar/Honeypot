"""Bounded FTP (21/tcp) and HTTP (80/tcp) storage appliance handler for nas."""

from __future__ import annotations

import asyncio
import html
import os
import signal
import sys
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEVICE_DIR = Path(__file__).resolve().parent.parent
for _cand in (DEVICE_DIR, DEVICE_DIR.parent):
    if (_cand / "_shared").is_dir() and str(_cand) not in sys.path:
        sys.path.insert(0, str(_cand))
        break

from _shared.action_policy import ActionPolicyStore  # noqa: E402
from _shared.device_base import (  # noqa: E402
    BaseAttackerState,
    EventLogger,
    http_response,
    sanitize_text,
    service_port,
)
from _shared.protocols import serve_ftp_client  # noqa: E402
from _shared.web_device import SharedHttpDevice  # noqa: E402

DEFAULT_SETTINGS_PATH = DEVICE_DIR / "device.yaml"
WEB_DIR = DEVICE_DIR / "web"
DEFAULT_LOG_PATH = Path("/var/log/trapsig/events.jsonl")


@dataclass
class NasState(BaseAttackerState):
    hostname: str = "iv420-nas"
    shares: dict[str, str] = field(
        default_factory=lambda: {
            "engineering": "Read/Write (FTP, Web)",
            "backups": "Archive Mirror",
            "finance": "Restricted",
        }
    )
    virtual_dirs: dict[str, list[tuple[str, int]]] = field(
        default_factory=lambda: {
            "/volume1": [("engineering", 4096), ("backups", 4096)],
            "/volume1/engineering": [("bom_rev4.csv", 18420), ("panel_layout.pdf", 240120)],
            "/volume1/backups": [("nightly_cfg.tar", 65536)],
        }
    )


def _state_factory(settings: dict[str, Any], boot: float) -> NasState:
    return NasState(
        boot_monotonic=boot,
        hostname=str(settings.get("hostname", "iv420-nas")),
    )


def _sync_state(state: NasState, settings: dict[str, Any]) -> None:
    state.hostname = str(settings.get("hostname", state.hostname))


class NasDevice(SharedHttpDevice):
    """Async FTP (21/tcp) + HTTP (80/tcp) NAS appliance with per-IP shares/files."""

    cookie_name = "NAS_SID"
    http_server_header = "Ironvault-DSM/5.3"

    def __init__(
        self,
        settings: dict[str, Any] | None,
        logger: EventLogger,
        web_dir: Path = WEB_DIR,
        http_port_override: int | None = None,
        ftp_port_override: int | None = None,
        settings_path: Path | None = None,
        action_policy: ActionPolicyStore | None = None,
    ) -> None:
        super().__init__(
            default_settings_path=DEFAULT_SETTINGS_PATH,
            web_dir=web_dir,
            settings=settings,
            logger=logger,
            state_factory=_state_factory,
            sync_fn=_sync_state,
            http_port_override=http_port_override,
            settings_path=settings_path,
            action_policy=action_policy,
        )
        self.ftp_port_target = ftp_port_override if ftp_port_override is not None else service_port(self.settings, "ftp", 21)
        self.ftp_port = self.ftp_port_target

    def _extra_render_values(self, state: NasState) -> dict[str, str]:
        nas_cfg = self.settings.get("nas", {})
        share_rows = "".join(
            f"<tr><td>/{html.escape(k)}</td><td>{html.escape(v)}</td></tr>"
            for k, v in sorted(state.shares.items())
        )
        file_rows = "".join(
            f"<tr><td>{html.escape(folder)}/{html.escape(fname)}</td><td>{sz} B</td></tr>"
            for folder, items in sorted(state.virtual_dirs.items())
            for fname, sz in items
        )
        return {
            "RAID_LEVEL": str(nas_cfg.get("raid_level", "RAID-5")),
            "CAPACITY_TB": str(nas_cfg.get("capacity_tb", 16)),
            "USED_TB": str(nas_cfg.get("used_tb", 6.4)),
            "SHARE_ROWS": share_rows,
            "FILE_ROWS": file_rows,
        }

    def _handle_extra_http(
        self,
        *,
        src_ip: str,
        src_port: int,
        cid: str,
        method: str,
        path: str,
        raw_path: str,
        ua: str | None,
        body: bytes,
        state: NasState,
    ) -> bytes | None:
        if method == "GET" and path == "/shares":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("shares.html", state), server_header=self.http_server_header)
        if method == "POST" and path == "/shares":
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
            name = sanitize_text((form.get("share_name") or [""])[0], 24).strip("/ ")
            mode = sanitize_text((form.get("mode") or ["Read/Write"])[0], 24)
            if name and len(state.shares) < 16:
                state.shares[name] = mode or "Read/Write"
                state.virtual_dirs.setdefault(f"/volume1/{name}", [])
            self._emit_http(src_ip, src_port, cid, "write", "success", method, raw_path, ua, details=f"share={name};mode={mode}")
            notice = '<div class="ok">Share volume updated.</div>'
            return http_response(200, "OK", self._render("shares.html", state, {"NOTICE_BLOCK": notice}), server_header=self.http_server_header)
        if method == "GET" and path == "/files":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("files.html", state), server_header=self.http_server_header)
        if method == "POST" and path == "/files":
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
            fname = sanitize_text((form.get("filename") or [""])[0], 48).replace("/", "")
            if fname:
                folder = "/volume1/engineering"
                entries = state.virtual_dirs.setdefault(folder, [])
                if len(entries) < 20 and not any(x[0] == fname for x in entries):
                    entries.append((fname, 1024))
            self._emit_http(src_ip, src_port, cid, "write", "success", method, raw_path, ua, details=f"touch={fname}")
            notice = '<div class="ok">File entry recorded on virtual share.</div>'
            return http_response(200, "OK", self._render("files.html", state, {"NOTICE_BLOCK": notice}), server_header=self.http_server_header)
        return None

    async def _handle_ftp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        s = self._refresh_settings()

        def _get_state(ip: str) -> tuple[dict[str, Any], NasState]:
            cur = self._refresh_settings()
            self.policy.sync_reset(self.states, self._sessions.clear)
            return cur, self.states.get(ip, cur, self._boot_monotonic)

        def _on_ftp_write(st: NasState, cmd: str, arg: str) -> None:
            if cmd == "MKD" and arg and len(st.virtual_dirs) < 16:
                st.virtual_dirs.setdefault(f"/volume1/{arg.strip('/')}", [])

        await serve_ftp_client(
            reader=reader,
            writer=writer,
            dst_port=self.ftp_port,
            banner_model=str(s.get("model", "IV-420R")),
            cwd_default="/volume1",
            virtual_dirs=self.states.get("0.0.0.0", s, self._boot_monotonic).virtual_dirs,
            logger=self.logger,
            limiter=self.limiter,
            policy=self.policy,
            state_getter=_get_state,
            creds_getter=lambda _st: self._effective_credentials(),
            max_header_bytes=self.max_header_bytes,
            timeout_s=self.timeout_s,
            on_write_action=_on_ftp_write,
        )

    async def _start_extra_services(self, bind_host: str) -> None:
        ftp_srv = await asyncio.start_server(self._handle_ftp, bind_host, self.ftp_port_target)
        self.ftp_port = int(ftp_srv.sockets[0].getsockname()[1])
        self._extra_servers.append(ftp_srv)


async def _run_forever() -> None:
    logger = EventLogger(
        Path(os.environ.get("TRAPSIG_LOG_FILE", str(DEFAULT_LOG_PATH))),
        sensor_id=os.environ.get("TRAPSIG_SENSOR_ID", "unknown"),
        device_id="nas",
        device_ip=os.environ.get("TRAPSIG_DEVICE_IP", "0.0.0.0"),
    )
    dev = NasDevice(settings=None, logger=logger)
    await dev.start("0.0.0.0")
    stop_ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_ev.set)
    await stop_ev.wait()
    await dev.stop()


if __name__ == "__main__":
    asyncio.run(_run_forever())
