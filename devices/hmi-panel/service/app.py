"""Bounded VNC auth-capture (5900/tcp) and HTTP (80/tcp) handler for hmi-panel."""

from __future__ import annotations

import asyncio
import os
import secrets
import signal
import struct
import sys
import time
import urllib.parse
import uuid
from dataclasses import dataclass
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
from _shared.web_device import SharedHttpDevice  # noqa: E402

DEFAULT_SETTINGS_PATH = DEVICE_DIR / "device.yaml"
WEB_DIR = DEVICE_DIR / "web"
DEFAULT_LOG_PATH = Path("/var/log/trapsig/events.jsonl")


@dataclass
class HmiState(BaseAttackerState):
    hostname: str = "hmi-floor-01"
    active_screen: str = "MAIN_MIXER"
    batch_target_kg: int = 500
    alarm_ack: bool = False
    interlock_bypass: bool = False


def _state_factory(settings: dict[str, Any], boot: float) -> HmiState:
    hmi = settings.get("hmi", {})
    return HmiState(
        boot_monotonic=boot,
        hostname=str(settings.get("hostname", "hmi-floor-01")),
        active_screen=str(hmi.get("active_screen", "MAIN_MIXER")),
        batch_target_kg=int(hmi.get("batch_target_kg", 500)),
        alarm_ack=bool(hmi.get("alarm_ack", False)),
        interlock_bypass=bool(hmi.get("interlock_bypass", False)),
    )


def _sync_state(state: HmiState, settings: dict[str, Any]) -> None:
    state.hostname = str(settings.get("hostname", state.hostname))


class HmiPanelDevice(SharedHttpDevice):
    """Async VNC auth-capture (5900/tcp) + interactive HTTP HMI (80/tcp)."""

    cookie_name = "HMI_SID"
    http_server_header = "Alder-HMIWeb/2.1"

    def __init__(
        self,
        settings: dict[str, Any] | None,
        logger: EventLogger,
        web_dir: Path = WEB_DIR,
        http_port_override: int | None = None,
        vnc_port_override: int | None = None,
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
        self.vnc_port_target = vnc_port_override if vnc_port_override is not None else service_port(self.settings, "vnc", 5900)
        self.vnc_port = self.vnc_port_target

    def _extra_render_values(self, state: HmiState) -> dict[str, str]:
        return {
            "ACTIVE_SCREEN": state.active_screen,
            "SCR_MAIN": "selected" if state.active_screen == "MAIN_MIXER" else "",
            "SCR_FEED": "selected" if state.active_screen == "TANK_FEED" else "",
            "SCR_MAINT": "selected" if state.active_screen == "MAINTENANCE" else "",
            "BATCH_TARGET": str(state.batch_target_kg),
            "ALARM_ACK": "Yes" if state.alarm_ack else "No",
            "INTERLOCK_BYPASS": "Bypassed" if state.interlock_bypass else "Normal",
            "ACK_YES": "selected" if state.alarm_ack else "",
            "ACK_NO": "selected" if not state.alarm_ack else "",
            "BYP_YES": "selected" if state.interlock_bypass else "",
            "BYP_NO": "selected" if not state.interlock_bypass else "",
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
        state: HmiState,
    ) -> bytes | None:
        if method == "GET" and path == "/control":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("control.html", state), server_header=self.http_server_header)
        if method == "POST" and path == "/control":
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
            scr = (form.get("active_screen") or [state.active_screen])[0].strip().upper()
            if scr in ("MAIN_MIXER", "TANK_FEED", "MAINTENANCE"):
                state.active_screen = scr
            bt = (form.get("batch_target_kg") or [""])[0].strip()
            if bt.isdigit():
                state.batch_target_kg = max(10, min(5000, int(bt)))
            ack = (form.get("alarm_ack") or [""])[0].strip()
            if ack in ("0", "1"):
                state.alarm_ack = ack == "1"
            byp = (form.get("interlock_bypass") or [""])[0].strip()
            if byp in ("0", "1"):
                state.interlock_bypass = byp == "1"
            self._emit_http(
                src_ip, src_port, cid, "write", "success", method, raw_path, ua,
                details=f"screen={state.active_screen};batch={state.batch_target_kg};bypass={state.interlock_bypass}",
            )
            notice = '<div class="ok">HMI operator panel settings updated.</div>'
            return http_response(
                200, "OK", self._render("control.html", state, {"NOTICE_BLOCK": notice}),
                server_header=self.http_server_header,
            )
        return None

    async def _handle_vnc(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """RFB 003.008 auth capture only (never serves a remote desktop)."""
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        cid = uuid.uuid4().hex[:12]
        if not self.limiter.acquire(src_ip):
            writer.close()
            await writer.wait_closed()
            return
        try:
            await self.policy.maybe_tarpit(src_ip)
            s = self._refresh_settings()
            self.policy.sync_reset(self.states, self._sessions.clear)
            state = self.states.get(src_ip, s, self._boot_monotonic)
            act = self.policy.current_action(src_ip)

            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.vnc_port,
                transport="tcp", protocol="vnc", connection_id=cid,
                event_type="connect", outcome="success",
            )
            writer.write(b"RFB 003.008\n")
            await writer.drain()

            client_ver = await asyncio.wait_for(reader.read(64), timeout=self.timeout_s)
            if not client_ver.startswith(b"RFB "):
                return

            if time.monotonic() < state.reboot_until or act == "quarantine":
                msg = b"Service temporarily restricted"
                writer.write(b"\x00" + struct.pack(">I", len(msg)) + msg)
                await writer.drain()
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.vnc_port,
                    transport="tcp", protocol="vnc", connection_id=cid,
                    event_type="auth_attempt", outcome="failure",
                    details="policy=quarantine" if act == "quarantine" else "rebooting",
                )
                return

            # Advertise only Security Type 2 (VNC Authentication).
            writer.write(b"\x01\x02")
            await writer.drain()
            sec_choice = await asyncio.wait_for(reader.readexactly(1), timeout=self.timeout_s)
            if sec_choice[0] != 2:
                return

            if act == "deny_auth":
                err = b"Authentication locked by panel policy"
                writer.write(struct.pack(">I", 1) + struct.pack(">I", len(err)) + err)
                await writer.drain()
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.vnc_port,
                    transport="tcp", protocol="vnc", connection_id=cid,
                    event_type="auth_attempt", outcome="failure", details="policy=deny_auth",
                )
                return

            challenge = secrets.token_bytes(16)
            writer.write(challenge)
            await writer.drain()
            response = await asyncio.wait_for(reader.readexactly(16), timeout=self.timeout_s)

            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.vnc_port,
                transport="tcp", protocol="vnc", connection_id=cid,
                event_type="auth_attempt", outcome="failure",
                details=f"vnc_response_hex={response.hex()}",
            )
            fail_msg = b"Authentication failed"
            writer.write(struct.pack(">I", 1) + struct.pack(">I", len(fail_msg)) + fail_msg)
            await writer.drain()
        except (asyncio.IncompleteReadError, asyncio.TimeoutError):
            pass
        except Exception as exc:
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.vnc_port,
                transport="tcp", protocol="vnc", connection_id=cid,
                event_type="error", outcome="failure", details=sanitize_text(str(exc), 180),
            )
        finally:
            self.limiter.release(src_ip)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _start_extra_services(self, bind_host: str) -> None:
        srv = await asyncio.start_server(self._handle_vnc, bind_host, self.vnc_port_target)
        self.vnc_port = int(srv.sockets[0].getsockname()[1])
        self._extra_servers.append(srv)


async def _run_forever() -> None:
    logger = EventLogger(
        Path(os.environ.get("TRAPSIG_LOG_FILE", str(DEFAULT_LOG_PATH))),
        sensor_id=os.environ.get("TRAPSIG_SENSOR_ID", "unknown"),
        device_id="hmi-panel",
        device_ip=os.environ.get("TRAPSIG_DEVICE_IP", "0.0.0.0"),
    )
    dev = HmiPanelDevice(settings=None, logger=logger)
    await dev.start("0.0.0.0")
    stop_ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_ev.set)
    await stop_ev.wait()
    await dev.stop()


if __name__ == "__main__":
    asyncio.run(_run_forever())
