"""Bounded SNMP (161/udp), HTTP (80/tcp), FTP (21/tcp), and JetDirect/PJL (9100/tcp) handler for office-printer."""

from __future__ import annotations

import asyncio
import html
import os
import re
import signal
import sys
import time
import urllib.parse
import uuid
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
    UdpRateLimiter,
    http_response,
    sanitize_text,
    service_port,
)
from _shared.protocols import (  # noqa: E402
    ber_int,
    ber_oid,
    ber_tlv,
    build_snmp_response,
    parse_snmp,
    serve_ftp_client,
)
from _shared.web_device import SharedHttpDevice  # noqa: E402

DEFAULT_SETTINGS_PATH = DEVICE_DIR / "device.yaml"
WEB_DIR = DEVICE_DIR / "web"
DEFAULT_LOG_PATH = Path("/var/log/trapsig/events.jsonl")


@dataclass
class PrinterState(BaseAttackerState):
    hostname: str = "qm550-prt"
    display_message: str = "Ready"
    toner_pct: int = 78
    page_count: int = 14820
    snmp_location: str = "Floor-2 Print Bay"
    jobs: list[str] = field(default_factory=lambda: ["job-104: Q4_Schedule.pdf (4 pages)"])
    virtual_dirs: dict[str, list[tuple[str, int]]] = field(
        default_factory=lambda: {
            "/spool": [("job_104.pcl", 12288)],
            "/firmware": [("qm550_4.1.7.fw", 524288)],
        }
    )


def _state_factory(settings: dict[str, Any], boot: float) -> PrinterState:
    pr = settings.get("printer", {})
    return PrinterState(
        boot_monotonic=boot,
        hostname=str(settings.get("hostname", "qm550-prt")),
        display_message=str(pr.get("display_message", "Ready")),
        toner_pct=int(pr.get("toner_pct", 78)),
        page_count=int(pr.get("page_count", 14820)),
    )


def _sync_state(state: PrinterState, settings: dict[str, Any]) -> None:
    state.hostname = str(settings.get("hostname", state.hostname))


class _SnmpUdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, device: "OfficePrinterDevice") -> None:
        self.device = device
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self.transport is None:
            return
        reply = self.device._process_snmp_datagram(addr[0], addr[1], data)
        if reply:
            self.transport.sendto(reply, addr)


class OfficePrinterDevice(SharedHttpDevice):
    """Async SNMP + HTTP + FTP + Raw 9100 network printer."""

    cookie_name = "PRT_SID"
    http_server_header = "Quillmark-JetWeb/4.1"

    def __init__(
        self,
        settings: dict[str, Any] | None,
        logger: EventLogger,
        web_dir: Path = WEB_DIR,
        http_port_override: int | None = None,
        snmp_port_override: int | None = None,
        ftp_port_override: int | None = None,
        raw_port_override: int | None = None,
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
        self.snmp_port_target = snmp_port_override if snmp_port_override is not None else service_port(self.settings, "snmp", 161)
        self.ftp_port_target = ftp_port_override if ftp_port_override is not None else service_port(self.settings, "ftp", 21)
        self.raw_port_target = raw_port_override if raw_port_override is not None else service_port(self.settings, "printer", 9100)
        self.snmp_port = self.snmp_port_target
        self.ftp_port = self.ftp_port_target
        self.raw_port = self.raw_port_target
        limits = self.settings.get("limits", {})
        self.udp_limiter = UdpRateLimiter(
            max_pps_per_ip=int(limits.get("udp_max_pps", 15)),
            max_reply_bytes=int(limits.get("udp_max_reply_bytes", 1024)),
        )

    def _extra_render_values(self, state: PrinterState) -> dict[str, str]:
        job_rows = "".join(f"<li>{html.escape(j)}</li>" for j in state.jobs[-10:])
        return {
            "DISPLAY_MSG": state.display_message,
            "TONER_PCT": str(state.toner_pct),
            "PAGE_COUNT": str(state.page_count),
            "TRAY1_PAPER": str(self.settings.get("printer", {}).get("tray1_paper", "A4-Plain")),
            "SNMP_LOCATION": state.snmp_location,
            "JOB_ROWS": job_rows,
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
        state: PrinterState,
    ) -> bytes | None:
        if method == "GET" and path == "/jobs":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("jobs.html", state), server_header=self.http_server_header)
        if method == "POST" and path == "/jobs":
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
            msg = sanitize_text((form.get("display_message") or [""])[0], 48)
            if msg:
                state.display_message = msg
            if (form.get("action") or [""])[0] == "clear":
                state.jobs.clear()
            self._emit_http(src_ip, src_port, cid, "write", "success", method, raw_path, ua, details=f"display={state.display_message};jobs={len(state.jobs)}")
            notice = '<div class="ok">Printer display and spool queue updated.</div>'
            return http_response(200, "OK", self._render("jobs.html", state, {"NOTICE_BLOCK": notice}), server_header=self.http_server_header)
        return None

    # --- SNMP (161/udp) ---
    def _snmp_mib(self, s: dict[str, Any], state: PrinterState) -> list[tuple[str, bytes]]:
        uptime_cs = int((time.monotonic() - state.boot_monotonic) * 100)
        return [
            ("1.3.6.1.2.1.1.1.0", ber_tlv(0x04, f"{s.get('vendor')} {s.get('model')} Firmware {s.get('firmware')}".encode("utf-8"))),
            ("1.3.6.1.2.1.1.2.0", ber_oid("1.3.6.1.4.1.59802.1.550")),
            ("1.3.6.1.2.1.1.3.0", ber_int(uptime_cs, tag=0x43)),
            ("1.3.6.1.2.1.1.4.0", ber_tlv(0x04, b"print-ops@quillmark.local")),
            ("1.3.6.1.2.1.1.5.0", ber_tlv(0x04, state.hostname.encode("utf-8"))),
            ("1.3.6.1.2.1.1.6.0", ber_tlv(0x04, state.snmp_location.encode("utf-8"))),
            ("1.3.6.1.2.1.43.5.1.1.16.1.1", ber_tlv(0x04, state.display_message.encode("utf-8"))),
            ("1.3.6.1.2.1.43.10.2.1.4.1.1", ber_int(state.page_count)),
            ("1.3.6.1.2.1.43.11.1.1.9.1.1", ber_int(state.toner_pct)),
        ]

    def _process_snmp_datagram(self, src_ip: str, src_port: int, data: bytes) -> bytes | None:
        if len(data) > 2048 or not self.udp_limiter.allow(src_ip):
            return None
        s = self._refresh_settings()
        self.policy.sync_reset(self.states, self._sessions.clear)
        state = self.states.get(src_ip, s, self._boot_monotonic)
        act = self.policy.current_action(src_ip)
        cid = uuid.uuid4().hex[:12]
        if time.monotonic() < state.reboot_until or act == "quarantine":
            return None
        try:
            ver, community, pdu_tag, req_id, vbs = parse_snmp(data)
        except Exception:
            return None

        mib = self._snmp_mib(s, state)
        mib_map = dict(mib)
        oid_list = [o for o, _ in mib]

        if pdu_tag == 0xA3:
            if act == "read_only":
                self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.snmp_port, transport="udp", protocol="snmp", connection_id=cid, event_type="write", outcome="failure", command="snmp_set", details="policy=read_only")
                return self.udp_limiter.cap_reply(build_snmp_response(ver, community, req_id, 17, 1, [(vbs[0][0], ber_tlv(0x05, b""))]))
            for oid, vtag, vval in vbs[:4]:
                if oid == "1.3.6.1.2.1.43.5.1.1.16.1.1" and vtag == 0x04:
                    state.display_message = sanitize_text(vval.decode("utf-8", errors="replace"), 48) or state.display_message
                elif oid == "1.3.6.1.2.1.1.6.0" and vtag == 0x04:
                    state.snmp_location = sanitize_text(vval.decode("utf-8", errors="replace"), 64) or state.snmp_location
            self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.snmp_port, transport="udp", protocol="snmp", connection_id=cid, event_type="write", outcome="success", command=f"snmp_set {vbs[0][0] if vbs else ''}")
            new_map = dict(self._snmp_mib(s, state))
            return self.udp_limiter.cap_reply(build_snmp_response(ver, community, req_id, 0, 0, [(o, new_map.get(o, ber_tlv(0x05, b""))) for o, _, _ in vbs[:4]]))

        out_vbs: list[tuple[str, bytes]] = []
        for oid, _, _ in vbs[:6]:
            if pdu_tag == 0xA1:
                nxt = next((m for m in oid_list if tuple(int(x) for x in m.split(".")) > tuple(int(x) for x in oid.split("."))), None)
                out_vbs.append((nxt, mib_map[nxt]) if nxt else (oid, ber_tlv(0x82, b"")))
            else:
                out_vbs.append((oid, mib_map.get(oid, ber_tlv(0x80, b""))))
        self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.snmp_port, transport="udp", protocol="snmp", connection_id=cid, event_type="read", outcome="success", command=f"snmp_{'getnext' if pdu_tag == 0xA1 else 'get'} {vbs[0][0] if vbs else ''}", details=f"community={community}")
        return self.udp_limiter.cap_reply(build_snmp_response(ver, community, req_id, 0, 0, out_vbs))

    # --- FTP (21/tcp) ---
    async def _handle_ftp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        s = self._refresh_settings()

        def _get_state(ip: str) -> tuple[dict[str, Any], PrinterState]:
            cur = self._refresh_settings()
            self.policy.sync_reset(self.states, self._sessions.clear)
            return cur, self.states.get(ip, cur, self._boot_monotonic)

        await serve_ftp_client(
            reader=reader,
            writer=writer,
            dst_port=self.ftp_port,
            banner_model=str(s.get("model", "QM-M550dn")),
            cwd_default="/spool",
            virtual_dirs=self.states.get("0.0.0.0", s, self._boot_monotonic).virtual_dirs,
            logger=self.logger,
            limiter=self.limiter,
            policy=self.policy,
            state_getter=_get_state,
            creds_getter=lambda _st: self._effective_credentials(),
            max_header_bytes=self.max_header_bytes,
            timeout_s=self.timeout_s,
        )

    # --- Raw Print / JetDirect PJL (9100/tcp) ---
    async def _handle_raw_print(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        cid = f"prt-{uuid.uuid4().hex[:12]}"
        if not self.limiter.acquire(src_ip):
            writer.close()
            await writer.wait_closed()
            return
        self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.raw_port, transport="tcp", protocol="printer", connection_id=cid, event_type="connect", outcome="success")
        try:
            data = await asyncio.wait_for(reader.read(self.max_body_bytes + 1), timeout=self.timeout_s)
            if not data:
                return
            s = self._refresh_settings()
            self.policy.sync_reset(self.states, self._sessions.clear)
            state = self.states.get(src_ip, s, self._boot_monotonic)
            act = await self.policy.maybe_tarpit(src_ip)
            if time.monotonic() < state.reboot_until or act == "quarantine":
                return
            text = data[: self.max_body_bytes].decode("latin-1", errors="replace")
            if "@PJL INFO ID" in text:
                self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.raw_port, transport="tcp", protocol="printer", connection_id=cid, event_type="read", outcome="success", command="PJL INFO ID")
                writer.write(f"@PJL INFO ID\r\n\"{s.get('vendor')} {s.get('model')}\"\r\n\x0c".encode("ascii"))
                await writer.drain()
            elif "@PJL INFO STATUS" in text:
                self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.raw_port, transport="tcp", protocol="printer", connection_id=cid, event_type="read", outcome="success", command="PJL INFO STATUS")
                writer.write(f"@PJL INFO STATUS\r\nCODE=10001\r\nDISPLAY=\"{state.display_message}\"\r\nONLINE=TRUE\r\n\x0c".encode("ascii"))
                await writer.drain()
            elif "@PJL INFO PAGECOUNT" in text:
                self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.raw_port, transport="tcp", protocol="printer", connection_id=cid, event_type="read", outcome="success", command="PJL INFO PAGECOUNT")
                writer.write(f"@PJL INFO PAGECOUNT\r\nPAGECOUNT={state.page_count}\r\n\x0c".encode("ascii"))
                await writer.drain()
            elif act == "read_only":
                self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.raw_port, transport="tcp", protocol="printer", connection_id=cid, event_type="write", outcome="failure", command="RAW_PRINT_JOB", details="policy=read_only")
                writer.write(b"@PJL USTATUS TIMED\r\nCODE=30016\r\nDISPLAY=\"Media Write Protected\"\r\n")
                await writer.drain()
            else:
                m = re.search(r'@PJL JOB NAME\s*=\s*"([^"]+)"', text)
                jname = sanitize_text(m.group(1), 40) if m else f"raw-job-{len(state.jobs) + 1}"
                if len(state.jobs) < 20:
                    state.jobs.append(f"{jname} ({len(data)} bytes)")
                state.page_count += 1
                self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.raw_port, transport="tcp", protocol="printer", connection_id=cid, event_type="write", outcome="success", command="RAW_PRINT_JOB", details=f"job={jname};bytes={len(data)}")
        except Exception:
            pass
        finally:
            self.limiter.release(src_ip)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _start_extra_services(self, bind_host: str) -> None:
        ftp_srv = await asyncio.start_server(self._handle_ftp, bind_host, self.ftp_port_target)
        self.ftp_port = int(ftp_srv.sockets[0].getsockname()[1])
        self._extra_servers.append(ftp_srv)

        raw_srv = await asyncio.start_server(self._handle_raw_print, bind_host, self.raw_port_target)
        self.raw_port = int(raw_srv.sockets[0].getsockname()[1])
        self._extra_servers.append(raw_srv)

        loop = asyncio.get_running_loop()
        snmp_udp, _ = await loop.create_datagram_endpoint(lambda: _SnmpUdpProtocol(self), local_addr=(bind_host, self.snmp_port_target))
        self.snmp_port = int(snmp_udp.get_extra_info("sockname")[1])
        self._udp_transports.append(snmp_udp)  # type: ignore[arg-type]


async def _run_forever() -> None:
    logger = EventLogger(
        Path(os.environ.get("TRAPSIG_LOG_FILE", str(DEFAULT_LOG_PATH))),
        sensor_id=os.environ.get("TRAPSIG_SENSOR_ID", "unknown"),
        device_id="office-printer",
        device_ip=os.environ.get("TRAPSIG_DEVICE_IP", "0.0.0.0"),
    )
    dev = OfficePrinterDevice(settings=None, logger=logger)
    await dev.start("0.0.0.0")
    stop_ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_ev.set)
    await stop_ev.wait()
    await dev.stop()


if __name__ == "__main__":
    asyncio.run(_run_forever())
