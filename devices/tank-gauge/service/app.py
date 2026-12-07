"""Bounded ATG (10001/tcp) and HTTP (80/tcp) handler for tank-gauge."""

from __future__ import annotations

import asyncio
import html
import os
import signal
import sys
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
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
    sanitize_form_value,
    sanitize_text,
    service_port,
)
from _shared.web_device import SharedHttpDevice  # noqa: E402

DEFAULT_SETTINGS_PATH = DEVICE_DIR / "device.yaml"
WEB_DIR = DEVICE_DIR / "web"
DEFAULT_LOG_PATH = Path("/var/log/trapsig/events.jsonl")


@dataclass
class TankState(BaseAttackerState):
    hostname: str = "atg-forecourt-01"
    tanks: list[dict[str, Any]] = field(default_factory=list)


def _state_factory(settings: dict[str, Any], boot: float) -> TankState:
    tanks = [dict(t) for t in (settings.get("tanks") or [])]
    if not tanks:
        tanks = [
            {"id": 1, "product": "UNLEADED 87", "volume_gal": 6420, "ullage_gal": 3580, "water_in": 0.1, "temp_f": 61.4, "high_alarm_pct": 90},
        ]
    return TankState(boot_monotonic=boot, hostname=str(settings.get("hostname", "atg-forecourt-01")), tanks=tanks)


def _sync_state(state: TankState, settings: dict[str, Any]) -> None:
    state.hostname = str(settings.get("hostname", state.hostname))


class TankGaugeDevice(SharedHttpDevice):
    """Async ATG (10001/tcp) + HTTP (80/tcp) fuel tank monitor with per-IP state."""

    cookie_name = "ATG_SID"
    http_server_header = "Brimstone-ATG/2.8"

    def __init__(
        self,
        settings: dict[str, Any] | None,
        logger: EventLogger,
        web_dir: Path = WEB_DIR,
        http_port_override: int | None = None,
        atg_port_override: int | None = None,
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
        self.atg_port_target = atg_port_override if atg_port_override is not None else service_port(self.settings, "atg", 10001)
        self.atg_port = self.atg_port_target

    def _extra_render_values(self, state: TankState) -> dict[str, str]:
        rows = []
        for t in state.tanks:
            rows.append(
                "<tr>"
                f"<td>T{int(t['id'])}</td>"
                f"<td>{html.escape(str(t['product']))}</td>"
                f"<td>{int(t['volume_gal'])}</td>"
                f"<td>{int(t['ullage_gal'])}</td>"
                f"<td>{float(t['water_in']):.1f}</td>"
                f"<td>{float(t['temp_f']):.1f}</td>"
                f"<td>{int(t['high_alarm_pct'])}%</td>"
                "</tr>"
            )
        t1 = state.tanks[0] if len(state.tanks) > 0 else {"product": "-", "high_alarm_pct": 90}
        t2 = state.tanks[1] if len(state.tanks) > 1 else t1
        t3 = state.tanks[2] if len(state.tanks) > 2 else t1
        return {
            "TANK_ROWS": "".join(rows),
            "T1_NAME": str(t1["product"]),
            "T2_NAME": str(t2["product"]),
            "T3_NAME": str(t3["product"]),
            "T1_ALARM": str(t1["high_alarm_pct"]),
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
        state: TankState,
    ) -> bytes | None:
        if method == "GET" and path == "/control":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("control.html", state), server_header=self.http_server_header)
        if method == "POST" and path == "/control":
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
            tid_raw = (form.get("tank_id") or ["1"])[0].strip()
            tid = int(tid_raw) if tid_raw.isdigit() else 1
            target = next((t for t in state.tanks if int(t["id"]) == tid), state.tanks[0])
            prod_raw = (form.get("product") or [""])[0]
            target["product"] = sanitize_form_value(prod_raw, str(target["product"]), 24)
            alarm_raw = (form.get("high_alarm_pct") or [""])[0].strip()
            if alarm_raw.isdigit():
                target["high_alarm_pct"] = max(50, min(99, int(alarm_raw)))
            self._emit_http(
                src_ip, src_port, cid, "write", "success", method, raw_path, ua,
                details=f"tank={target['id']};product={target['product']};alarm={target['high_alarm_pct']}",
            )
            notice = f'<div class="ok">Saved Tank {int(target["id"])} ({html.escape(str(target["product"]))}).</div>'
            return http_response(
                200, "OK", self._render("control.html", state, {"NOTICE_BLOCK": notice}),
                server_header=self.http_server_header,
            )
        return None

    def _process_atg_command(self, src_ip: str, src_port: int, cid: str, raw_cmd: str) -> str:
        s = self._refresh_settings()
        self.policy.sync_reset(self.states, self._sessions.clear)
        state = self.states.get(src_ip, s, self._boot_monotonic)
        act = self.policy.current_action(src_ip)
        cmd = raw_cmd.lstrip("\x01").strip()

        if time.monotonic() < state.reboot_until or act == "quarantine":
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.atg_port,
                transport="tcp", protocol="atg", connection_id=cid,
                event_type="command", outcome="failure", command=cmd,
                details="policy=quarantine" if act == "quarantine" else "rebooting",
            )
            return "\x019999FF1B\r\n"

        now_str = datetime.now(timezone.utc).strftime("%b %d, %Y %I:%M %p")
        hdr = f"{s.get('vendor')} {s.get('model')} ({state.hostname}) SN:{s.get('serial')}\r\n{now_str}\r\n"

        if cmd.startswith(("I201", "i201")):
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.atg_port,
                transport="tcp", protocol="atg", connection_id=cid,
                event_type="read", outcome="success", command=cmd,
            )
            lines = [hdr, "IN-TANK INVENTORY", "TANK  PRODUCT              VOLUME   ULLAGE  WATER   TEMP"]
            for t in state.tanks:
                lines.append(
                    f" {int(t['id']):<4} {str(t['product'])[:18]:<20} {int(t['volume_gal']):>6}   {int(t['ullage_gal']):>6}   {float(t['water_in']):>4.1f}   {float(t['temp_f']):>4.1f}"
                )
            return "\x01" + "\r\n".join(lines) + "\r\n\x03"

        if cmd.startswith(("I202", "i202", "I203", "i203")):
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.atg_port,
                transport="tcp", protocol="atg", connection_id=cid,
                event_type="read", outcome="success", command=cmd,
            )
            lines = [hdr, "ALARM & DELIVERY STATUS"]
            for t in state.tanks:
                lines.append(f"T{int(t['id'])} {t['product']}: HIGH_ALARM={int(t['high_alarm_pct'])}% NO ACTIVE ALARMS")
            return "\x01" + "\r\n".join(lines) + "\r\n\x03"

        if cmd.startswith(("S601", "s601", "S602", "s602")) and len(cmd) >= 6:
            if act == "read_only":
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.atg_port,
                    transport="tcp", protocol="atg", connection_id=cid,
                    event_type="write", outcome="failure", command=cmd, details="policy=read_only",
                )
                return "\x019999FF1B\r\n"
            tid_txt = cmd[4:6]
            tid = int(tid_txt) if tid_txt.isdigit() else 1
            target = next((t for t in state.tanks if int(t["id"]) == tid), state.tanks[0])
            val = cmd[6:].strip()
            if cmd[:4].upper() == "S601" and val:
                target["product"] = sanitize_form_value(val, str(target["product"]), 24)
            elif cmd[:4].upper() == "S602" and val.isdigit():
                target["high_alarm_pct"] = max(50, min(99, int(val)))
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.atg_port,
                transport="tcp", protocol="atg", connection_id=cid,
                event_type="write", outcome="success", command=cmd,
            )
            return f"\x01{cmd[:6]} OK TANK {int(target['id'])}={target['product']} ALARM={int(target['high_alarm_pct'])}%\r\n\x03"

        self.logger.emit(
            src_ip=src_ip, src_port=src_port, dst_port=self.atg_port,
            transport="tcp", protocol="atg", connection_id=cid,
            event_type="command", outcome="failure", command=cmd,
        )
        return "\x019999FF1B\r\n"

    async def _handle_atg(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        cid = uuid.uuid4().hex[:12]
        if not self.limiter.acquire(src_ip):
            writer.close()
            await writer.wait_closed()
            return
        self.logger.emit(
            src_ip=src_ip, src_port=src_port, dst_port=self.atg_port,
            transport="tcp", protocol="atg", connection_id=cid,
            event_type="connect", outcome="success",
        )
        try:
            while True:
                await self.policy.maybe_tarpit(src_ip)
                try:
                    raw = await asyncio.wait_for(reader.read(512), timeout=self.timeout_s)
                except asyncio.TimeoutError:
                    break
                if not raw:
                    break
                text = sanitize_text(raw.decode("ascii", errors="replace"), 256) or ""
                if not text.strip():
                    continue
                reply = self._process_atg_command(src_ip, src_port, cid, text)
                writer.write(reply.encode("ascii", errors="replace"))
                await writer.drain()
                if self.policy.current_action(src_ip) == "quarantine":
                    break
        except Exception as exc:
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.atg_port,
                transport="tcp", protocol="atg", connection_id=cid,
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
        srv = await asyncio.start_server(self._handle_atg, bind_host, self.atg_port_target)
        self.atg_port = int(srv.sockets[0].getsockname()[1])
        self._extra_servers.append(srv)


async def _run_forever() -> None:
    logger = EventLogger(
        Path(os.environ.get("TRAPSIG_LOG_FILE", str(DEFAULT_LOG_PATH))),
        sensor_id=os.environ.get("TRAPSIG_SENSOR_ID", "unknown"),
        device_id="tank-gauge",
        device_ip=os.environ.get("TRAPSIG_DEVICE_IP", "0.0.0.0"),
    )
    dev = TankGaugeDevice(settings=None, logger=logger)
    await dev.start("0.0.0.0")
    stop_ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_ev.set)
    await stop_ev.wait()
    await dev.stop()


if __name__ == "__main__":
    asyncio.run(_run_forever())
