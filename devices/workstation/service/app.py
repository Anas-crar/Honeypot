"""Bounded SSH (Cowrie 22/tcp), RDP auth-capture (3389/tcp), and VNC auth-capture (5900/tcp) for workstation."""

from __future__ import annotations

import asyncio
import os
import re
import signal
import struct
import subprocess
import sys
import time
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
from _shared.cowrie_bridge import (  # noqa: E402
    DEFAULT_RUNTIME_DIR,
    start_cowrie_process,
    tail_cowrie_json_file,
    write_cowrie_config,
)
from _shared.device_base import (  # noqa: E402
    BaseAttackerState,
    ConnectionLimiter,
    EventLogger,
    TTLStateStore,
    load_settings,
    sanitize_text,
    service_port,
)
from _shared.protocols import serve_vnc_auth_client  # noqa: E402

DEFAULT_SETTINGS_PATH = DEVICE_DIR / "device.yaml"
DEFAULT_LOG_PATH = Path("/var/log/trapsig/events.jsonl")


@dataclass
class WorkstationState(BaseAttackerState):
    hostname: str = "eng-ws-01"


def _state_factory(settings: dict[str, Any], boot: float) -> WorkstationState:
    return WorkstationState(
        boot_monotonic=boot,
        hostname=str(settings.get("hostname", "eng-ws-01")),
    )


def _sync_state(state: WorkstationState, settings: dict[str, Any]) -> None:
    state.hostname = str(settings.get("hostname", state.hostname))


class WorkstationDevice:
    """Async Cowrie SSH (22) + RDP auth-capture (3389) + VNC auth-capture (5900) workstation."""

    def __init__(
        self,
        settings: dict[str, Any] | None,
        logger: EventLogger,
        ssh_port_override: int | None = None,
        rdp_port_override: int | None = None,
        vnc_port_override: int | None = None,
        settings_path: Path | None = None,
        cowrie_runtime_dir: Path = DEFAULT_RUNTIME_DIR,
        action_policy: ActionPolicyStore | None = None,
    ) -> None:
        self.default_settings_path = DEFAULT_SETTINGS_PATH
        self.settings_path = settings_path
        self._settings_mtime = -1.0
        self.settings = settings if settings is not None else load_settings(self.default_settings_path, settings_path)
        self._record_mtime()
        self.logger = logger
        self.ssh_port_target = ssh_port_override if ssh_port_override is not None else service_port(self.settings, "ssh", 22)
        self.rdp_port_target = rdp_port_override if rdp_port_override is not None else service_port(self.settings, "rdp", 3389)
        self.vnc_port_target = vnc_port_override if vnc_port_override is not None else service_port(self.settings, "vnc", 5900)
        self.rdp_port = self.rdp_port_target
        self.vnc_port = self.vnc_port_target

        limits = self.settings.get("limits", {})
        self.timeout_s = float(limits.get("connection_timeout_s", 10))
        self.limiter = ConnectionLimiter(int(limits.get("max_conns_per_ip", 20)))
        self.states: TTLStateStore[WorkstationState] = TTLStateStore(
            factory=_state_factory,
            ttl_s=float(limits.get("state_ttl_s", 3600)),
            max_ips=int(limits.get("max_tracked_ips", 256)),
            sync_fn=_sync_state,
        )
        self._boot_monotonic = time.monotonic()
        self.policy = action_policy or ActionPolicyStore()
        self.cowrie_runtime_dir = cowrie_runtime_dir
        self._cowrie_proc: subprocess.Popen[bytes] | None = None
        self._cowrie_tail_task: asyncio.Task[None] | None = None
        self._cowrie_json_path: Path | None = None
        self._rdp_srv: asyncio.AbstractServer | None = None
        self._vnc_srv: asyncio.AbstractServer | None = None

    def _record_mtime(self) -> None:
        if self.settings_path and self.settings_path.exists():
            try:
                self._settings_mtime = self.settings_path.stat().st_mtime
            except OSError:
                pass

    def _refresh_settings(self) -> dict[str, Any]:
        if self.settings_path and self.settings_path.exists():
            try:
                mtime = self.settings_path.stat().st_mtime
                if mtime != self._settings_mtime:
                    self.settings = load_settings(self.default_settings_path, self.settings_path)
                    self._settings_mtime = mtime
                    self._configure_cowrie(restart=True)
            except Exception:
                pass
        return self.settings

    def _configure_cowrie(self, restart: bool = False) -> None:
        cfg_path, _, json_path = write_cowrie_config(
            self.settings, self.logger.device_ip, runtime_dir=self.cowrie_runtime_dir
        )
        self._cowrie_json_path = json_path
        if restart and self._cowrie_proc is not None:
            self._cowrie_proc.terminate()
            try:
                self._cowrie_proc.wait(timeout=3)
            except Exception:
                self._cowrie_proc.kill()
            self._cowrie_proc = start_cowrie_process(cfg_path)

    async def _handle_rdp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Bounded X.224 RDP handshake & auth-probe capture only (no desktop session)."""
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        cid = f"rdp-{uuid.uuid4().hex[:12]}"
        if not self.limiter.acquire(src_ip):
            writer.close()
            await writer.wait_closed()
            return
        try:
            s = self._refresh_settings()
            self.policy.sync_reset(self.states, lambda: None)
            state = self.states.get(src_ip, s, self._boot_monotonic)
            act = await self.policy.maybe_tarpit(src_ip)

            tpkt = await asyncio.wait_for(reader.readexactly(4), timeout=self.timeout_s)
            if tpkt[0] != 3:
                return
            pkt_len = struct.unpack(">H", tpkt[2:4])[0]
            if pkt_len < 11 or pkt_len > 2048:
                return
            payload = await asyncio.wait_for(reader.readexactly(pkt_len - 4), timeout=self.timeout_s)
            if len(payload) < 7 or payload[1] != 0xE0:  # X.224 Connection Request
                return

            cookie_user: str | None = None
            text = payload.decode("latin-1", errors="replace")
            m = re.search(r"Cookie:\s*mstshash=([^\r\n]+)", text, re.IGNORECASE)
            if m:
                cookie_user = sanitize_text(m.group(1).strip(), 64)

            if time.monotonic() < state.reboot_until or act == "quarantine":
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.rdp_port,
                    transport="tcp", protocol="rdp", connection_id=cid,
                    event_type="auth_attempt", outcome="failure", username=cookie_user,
                    details="policy=quarantine" if act == "quarantine" else "rebooting",
                )
                return

            if act == "deny_auth":
                self.logger.emit(
                    src_ip=src_ip, src_port=src_port, dst_port=self.rdp_port,
                    transport="tcp", protocol="rdp", connection_id=cid,
                    event_type="auth_attempt", outcome="failure", username=cookie_user,
                    details="policy=deny_auth",
                )
                # RDP Negotiation Failure (TYPE_RDP_NEG_FAILURE = 0x03, HYBRID_REQUIRED/LOCKED = 0x05)
                neg_fail = struct.pack(">BBH", 0x03, 0x00, 8) + struct.pack("<I", 0x00000005)
                cotp_cc = struct.pack(">BBHHB", 6 + len(neg_fail), 0xD0, 0, 0x1234, 0) + neg_fail
                writer.write(struct.pack(">BBH", 3, 0, 4 + len(cotp_cc)) + cotp_cc)
                await writer.drain()
                return

            # Normal X.224 Connection Confirm with Standard RDP Security (0x00000000) so Nmap/clients log cleanly without TLS cert mismatch.
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.rdp_port,
                transport="tcp", protocol="rdp", connection_id=cid,
                event_type="connect", outcome="success", username=cookie_user,
                command="RDP_X224_CR",
                details=f"mstshash={cookie_user}" if cookie_user else None,
            )
            neg_rsp = struct.pack(">BBHI", 0x02, 0x00, 8, 0)
            cotp_cc = struct.pack(">BBHHB", 6 + len(neg_rsp), 0xD0, 0, 0x1234, 0) + neg_rsp
            writer.write(struct.pack(">BBH", 3, 0, 4 + len(cotp_cc)) + cotp_cc)
            await writer.drain()

            # Capture any follow-up MCS/auth initiation frame as a failed auth probe.
            try:
                follow = await asyncio.wait_for(reader.read(512), timeout=2.0)
                if follow:
                    self.logger.emit(
                        src_ip=src_ip, src_port=src_port, dst_port=self.rdp_port,
                        transport="tcp", protocol="rdp", connection_id=cid,
                        event_type="auth_attempt", outcome="failure", username=cookie_user,
                        details=f"rdp_pdu_bytes={len(follow)}",
                    )
            except asyncio.TimeoutError:
                pass
        except (asyncio.IncompleteReadError, asyncio.TimeoutError):
            pass
        except Exception as exc:
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.rdp_port,
                transport="tcp", protocol="rdp", connection_id=cid,
                event_type="error", outcome="failure", details=sanitize_text(str(exc), 180),
            )
        finally:
            self.limiter.release(src_ip)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _handle_vnc(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        s = self._refresh_settings()
        self.policy.sync_reset(self.states, lambda: None)

        def _is_restricted(ip: str) -> bool:
            st = self.states.get(ip, s, self._boot_monotonic)
            return time.monotonic() < st.reboot_until

        await serve_vnc_auth_client(
            reader=reader,
            writer=writer,
            dst_port=self.vnc_port,
            logger=self.logger,
            limiter=self.limiter,
            policy=self.policy,
            is_restricted=_is_restricted,
            timeout_s=self.timeout_s,
        )

    async def _tail_cowrie_logs(self) -> None:
        offset = 0
        while True:
            self._refresh_settings()
            if self._cowrie_json_path:
                offset = tail_cowrie_json_file(
                    self._cowrie_json_path,
                    offset,
                    logger=self.logger,
                    default_dst_port=self.ssh_port_target,
                    default_protocol="ssh",
                )
            await asyncio.sleep(0.5)

    async def start(self, host: str = "0.0.0.0", start_cowrie: bool = True) -> None:
        self._rdp_srv = await asyncio.start_server(self._handle_rdp, host, self.rdp_port_target)
        self._vnc_srv = await asyncio.start_server(self._handle_vnc, host, self.vnc_port_target)
        self.rdp_port = int(self._rdp_srv.sockets[0].getsockname()[1])
        self.vnc_port = int(self._vnc_srv.sockets[0].getsockname()[1])
        if start_cowrie:
            self._configure_cowrie(restart=False)
            cfg_path = self.cowrie_runtime_dir / "etc" / "cowrie.cfg"
            self._cowrie_proc = start_cowrie_process(cfg_path)
            self._cowrie_tail_task = asyncio.create_task(self._tail_cowrie_logs())

    async def stop(self) -> None:
        if self._cowrie_tail_task:
            self._cowrie_tail_task.cancel()
        if self._cowrie_proc:
            self._cowrie_proc.terminate()
            try:
                self._cowrie_proc.wait(timeout=3)
            except Exception:
                self._cowrie_proc.kill()
        for srv in (self._rdp_srv, self._vnc_srv):
            if srv is not None:
                srv.close()
                await srv.wait_closed()


async def _run_forever() -> None:
    logger = EventLogger(
        Path(os.environ.get("TRAPSIG_LOG_FILE", str(DEFAULT_LOG_PATH))),
        sensor_id=os.environ.get("TRAPSIG_SENSOR_ID", "unknown"),
        device_id="workstation",
        device_ip=os.environ.get("TRAPSIG_DEVICE_IP", "0.0.0.0"),
    )
    dev = WorkstationDevice(settings=None, logger=logger)
    await dev.start("0.0.0.0", start_cowrie=True)
    stop_ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_ev.set)
    await stop_ev.wait()
    await dev.stop()


if __name__ == "__main__":
    asyncio.run(_run_forever())
