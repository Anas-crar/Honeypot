"""Bounded HTTP (80), DNS (53 TCP/UDP), SSDP (1900 UDP), and UPnP (49152 TCP) handler for home-router."""

from __future__ import annotations

import asyncio
import html
import ipaddress
import os
import signal
import struct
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
    read_http_request,
    sanitize_text,
    service_port,
)
from _shared.web_device import SharedHttpDevice  # noqa: E402

DEFAULT_SETTINGS_PATH = DEVICE_DIR / "device.yaml"
WEB_DIR = DEVICE_DIR / "web"
DEFAULT_LOG_PATH = Path("/var/log/trapsig/events.jsonl")


@dataclass
class RouterState(BaseAttackerState):
    hostname: str = "vr840-gw"
    ssid: str = "VantaLink-Guest"
    channel: int = 36
    wan_ip: str = "100.64.18.42"
    dns_upstream: str = "192.168.10.1"
    upnp_enabled: bool = True
    port_mappings: list[str] = field(default_factory=lambda: ["8443/TCP -> 192.168.10.22:8443"])


def _state_factory(settings: dict[str, Any], boot: float) -> RouterState:
    rt = settings.get("router", {})
    return RouterState(
        boot_monotonic=boot,
        hostname=str(settings.get("hostname", "vr840-gw")),
        ssid=str(rt.get("ssid", "VantaLink-Guest")),
        channel=int(rt.get("channel", 36)),
        wan_ip=str(rt.get("wan_ip", "100.64.18.42")),
        dns_upstream=str(rt.get("dns_upstream", "192.168.10.1")),
    )


def _sync_state(state: RouterState, settings: dict[str, Any]) -> None:
    state.hostname = str(settings.get("hostname", state.hostname))


def _decode_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    pos = offset
    for _ in range(32):
        if pos >= len(packet):
            break
        ln = packet[pos]
        pos += 1
        if ln == 0:
            break
        if ln > 63 or pos + ln > len(packet):
            raise ValueError("Invalid DNS label")
        labels.append(packet[pos : pos + ln].decode("ascii", errors="replace"))
        pos += ln
    return ".".join(labels), pos


class _DnsUdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, device: "HomeRouterDevice") -> None:
        self.device = device
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self.transport is None:
            return
        reply = self.device._process_dns_query(addr[0], addr[1], data, transport="udp")
        if reply:
            self.transport.sendto(reply, addr)


class _SsdpUdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, device: "HomeRouterDevice") -> None:
        self.device = device
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self.transport is None:
            return
        reply = self.device._process_ssdp_datagram(addr[0], addr[1], data)
        if reply:
            self.transport.sendto(reply, addr)


class HomeRouterDevice(SharedHttpDevice):
    """Async HTTP + DNS (TCP/UDP) + SSDP + UPnP wireless router."""

    cookie_name = "RTR_SID"
    http_server_header = "VantaLink-Web/3.4"

    def __init__(
        self,
        settings: dict[str, Any] | None,
        logger: EventLogger,
        web_dir: Path = WEB_DIR,
        http_port_override: int | None = None,
        dns_port_override: int | None = None,
        ssdp_port_override: int | None = None,
        upnp_port_override: int | None = None,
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
        self.dns_port_target = dns_port_override if dns_port_override is not None else service_port(self.settings, "dns", 53)
        self.ssdp_port_target = ssdp_port_override if ssdp_port_override is not None else service_port(self.settings, "ssdp", 1900)
        self.upnp_port_target = upnp_port_override if upnp_port_override is not None else service_port(self.settings, "upnp", 49152)
        self.dns_udp_port = self.dns_port_target
        self.dns_tcp_port = self.dns_port_target
        self.ssdp_port = self.ssdp_port_target
        self.upnp_port = self.upnp_port_target
        limits = self.settings.get("limits", {})
        self.udp_limiter = UdpRateLimiter(
            max_pps_per_ip=int(limits.get("udp_max_pps", 15)),
            max_reply_bytes=int(limits.get("udp_max_reply_bytes", 1024)),
        )

    def _extra_render_values(self, state: RouterState) -> dict[str, str]:
        return {
            "SSID": state.ssid,
            "CHANNEL": str(state.channel),
            "WAN_IP": state.wan_ip,
            "DNS_UPSTREAM": state.dns_upstream,
            "UPNP_STATUS": "Enabled" if state.upnp_enabled else "Disabled",
            "UPNP_ON": "selected" if state.upnp_enabled else "",
            "UPNP_OFF": "selected" if not state.upnp_enabled else "",
            "DHCP_SUBNET": str(self.settings.get("router", {}).get("dhcp_subnet", "192.168.10.0/24")),
            "MAPPINGS": "; ".join(state.port_mappings) or "None",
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
        state: RouterState,
    ) -> bytes | None:
        if method == "GET" and path == "/wireless":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("wireless.html", state), server_header=self.http_server_header)
        if method == "POST" and path == "/wireless":
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
            ssid = sanitize_text((form.get("ssid") or [state.ssid])[0], 32)
            if ssid:
                state.ssid = ssid
            ch = (form.get("channel") or [""])[0].strip()
            if ch.isdigit() and 1 <= int(ch) <= 165:
                state.channel = int(ch)
            self._emit_http(
                src_ip, src_port, cid, "write", "success", method, raw_path, ua,
                details=f"ssid={state.ssid};channel={state.channel}",
            )
            notice = '<div class="ok">Wireless LAN parameters saved.</div>'
            return http_response(200, "OK", self._render("wireless.html", state, {"NOTICE_BLOCK": notice}), server_header=self.http_server_header)
        if method == "GET" and path == "/dns":
            self._emit_http(src_ip, src_port, cid, "http_request", "success", method, raw_path, ua)
            return http_response(200, "OK", self._render("dns.html", state), server_header=self.http_server_header)
        if method == "POST" and path == "/dns":
            form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
            upstream = sanitize_text((form.get("dns_upstream") or [state.dns_upstream])[0], 45)
            if upstream:
                state.dns_upstream = upstream
            upnp = (form.get("upnp_enabled") or [""])[0].strip()
            if upnp in ("0", "1"):
                state.upnp_enabled = upnp == "1"
            self._emit_http(
                src_ip, src_port, cid, "write", "success", method, raw_path, ua,
                details=f"dns={state.dns_upstream};upnp={state.upnp_enabled}",
            )
            notice = '<div class="ok">DNS and UPnP forwarding updated.</div>'
            return http_response(200, "OK", self._render("dns.html", state, {"NOTICE_BLOCK": notice}), server_header=self.http_server_header)
        return None

    # --- DNS (53 UDP & TCP) ---
    def _process_dns_query(self, src_ip: str, src_port: int, data: bytes, *, transport: str) -> bytes | None:
        if len(data) < 12 or len(data) > 512:
            return None
        if transport == "udp" and not self.udp_limiter.allow(src_ip):
            return None
        s = self._refresh_settings()
        self.policy.sync_reset(self.states, self._sessions.clear)
        state = self.states.get(src_ip, s, self._boot_monotonic)
        act = self.policy.current_action(src_ip)
        cid = uuid.uuid4().hex[:12]

        txid, flags, qdcount = struct.unpack(">HHH", data[:6])
        if time.monotonic() < state.reboot_until or act == "quarantine":
            self.logger.emit(
                src_ip=src_ip, src_port=src_port, dst_port=self.dns_udp_port if transport == "udp" else self.dns_tcp_port,
                transport=transport, protocol="dns", connection_id=cid,
                event_type="read", outcome="failure", details="policy=quarantine" if act == "quarantine" else "rebooting",
            )
            resp = struct.pack(">HHHHHH", txid, 0x8185, 0, 0, 0, 0)  # REFUSED
            return self.udp_limiter.cap_reply(resp) if transport == "udp" else resp

        if qdcount < 1:
            return None
        try:
            qname, end_off = _decode_dns_name(data, 12)
            if end_off + 4 > len(data):
                return None
            qtype, qclass = struct.unpack(">HH", data[end_off : end_off + 4])
        except Exception:
            return None

        question = data[12 : end_off + 4]
        lower_q = qname.lower()
        local_names = {f"{state.hostname.lower()}.local", "router.local", "gateway.local", "time.vantalink.local"}
        self.logger.emit(
            src_ip=src_ip, src_port=src_port,
            dst_port=self.dns_udp_port if transport == "udp" else self.dns_tcp_port,
            transport=transport, protocol="dns", connection_id=cid,
            event_type="read", outcome="success", command=f"dns_qtype{qtype} {sanitize_text(lower_q, 96)}",
        )
        if qtype == 1 and qclass == 1 and lower_q in local_names:
            try:
                ip_raw = ipaddress.IPv4Address(self.logger.device_ip if self.logger.device_ip != "0.0.0.0" else "192.168.10.1").packed
            except ValueError:
                ip_raw = ipaddress.IPv4Address("192.168.10.1").packed
            ans = struct.pack(">HHHIH", 0xC00C, 1, 1, 120, 4) + ip_raw
            resp = struct.pack(">HHHHHH", txid, 0x8180, 1, 1, 0, 0) + question + ans
        elif qtype == 16 and lower_q == f"{state.hostname.lower()}.local":
            txt = f"model={s.get('model')} fw={s.get('firmware')}".encode("ascii", "replace")
            rdata = bytes([min(len(txt), 255)]) + txt[:255]
            ans = struct.pack(">HHHIH", 0xC00C, 16, 1, 120, len(rdata)) + rdata
            resp = struct.pack(">HHHHHH", txid, 0x8180, 1, 1, 0, 0) + question + ans
        else:
            resp = struct.pack(">HHHHHH", txid, 0x8183, 1, 0, 0, 0) + question  # NXDOMAIN (never queries internet)
        return self.udp_limiter.cap_reply(resp) if transport == "udp" else resp

    async def _handle_dns_tcp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        if not self.limiter.acquire(src_ip):
            writer.close()
            await writer.wait_closed()
            return
        try:
            await self.policy.maybe_tarpit(src_ip)
            hdr = await asyncio.wait_for(reader.readexactly(2), timeout=self.timeout_s)
            qlen = struct.unpack(">H", hdr)[0]
            if qlen < 12 or qlen > 512:
                return
            payload = await asyncio.wait_for(reader.readexactly(qlen), timeout=self.timeout_s)
            reply = self._process_dns_query(src_ip, src_port, payload, transport="tcp")
            if reply:
                writer.write(struct.pack(">H", len(reply)) + reply)
                await writer.drain()
        except Exception:
            pass
        finally:
            self.limiter.release(src_ip)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    # --- SSDP (1900 UDP) ---
    def _process_ssdp_datagram(self, src_ip: str, src_port: int, data: bytes) -> bytes | None:
        if len(data) > 1500 or not self.udp_limiter.allow(src_ip):
            return None
        s = self._refresh_settings()
        self.policy.sync_reset(self.states, self._sessions.clear)
        state = self.states.get(src_ip, s, self._boot_monotonic)
        act = self.policy.current_action(src_ip)
        cid = uuid.uuid4().hex[:12]
        if time.monotonic() < state.reboot_until or act == "quarantine":
            return None
        text = data.decode("latin-1", errors="replace")
        if not text.startswith("M-SEARCH"):
            return None
        st = "upnp:rootdevice"
        for line in text.splitlines():
            if line.upper().startswith("ST:"):
                st = sanitize_text(line.split(":", 1)[1].strip(), 64) or st
                break
        self.logger.emit(
            src_ip=src_ip, src_port=src_port, dst_port=self.ssdp_port,
            transport="udp", protocol="ssdp", connection_id=cid,
            event_type="read", outcome="success", command=f"M-SEARCH {st}",
        )
        host_ip = self.logger.device_ip if self.logger.device_ip != "0.0.0.0" else "192.168.10.1"
        serial = str(s.get("serial", "VL840-91532"))
        reply = (
            "HTTP/1.1 200 OK\r\n"
            "CACHE-CONTROL: max-age=1800\r\n"
            "EXT:\r\n"
            f"LOCATION: http://{host_ip}:{self.upnp_port}/rootDesc.xml\r\n"
            f"SERVER: Linux/5.4 UPnP/1.0 VantaLink-IGD/{s.get('firmware')}\r\n"
            f"ST: {st}\r\n"
            f"USN: uuid:vantalink-{serial}::{st}\r\n\r\n"
        ).encode("ascii", errors="replace")
        return self.udp_limiter.cap_reply(reply)

    # --- UPnP Description & SOAP (49152 TCP) ---
    async def _handle_upnp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        cid = f"upnp-{uuid.uuid4().hex[:12]}"
        if not self.limiter.acquire(src_ip):
            writer.close()
            await writer.wait_closed()
            return
        try:
            req = await read_http_request(reader, self.max_header_bytes, self.max_body_bytes, self.timeout_s)
            if req is None:
                return
            method, raw_path, headers, body = req
            path = urllib.parse.urlsplit(raw_path).path
            s = self._refresh_settings()
            self.policy.sync_reset(self.states, self._sessions.clear)
            state = self.states.get(src_ip, s, self._boot_monotonic)
            act = await self.policy.maybe_tarpit(src_ip)
            if time.monotonic() < state.reboot_until or act == "quarantine":
                writer.write(http_response(503, "Service Unavailable", b"UPnP unavailable", server_header="Linux/5.4 UPnP/1.0 VantaLink-IGD/3.4"))
                await writer.drain()
                return

            if method == "POST" and "AddPortMapping" in body.decode("utf-8", errors="replace"):
                if act == "read_only":
                    self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.upnp_port, transport="tcp", protocol="upnp", connection_id=cid, event_type="write", outcome="failure", method=method, path=raw_path, command="AddPortMapping", details="policy=read_only")
                    fault = b'<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError 606 Action not authorized</faultstring></s:Fault></s:Body></s:Envelope>'
                    writer.write(http_response(500, "Internal Server Error", fault, content_type="text/xml; charset=utf-8", server_header="Linux/5.4 UPnP/1.0 VantaLink-IGD/3.4"))
                else:
                    state.port_mappings.append(f"SOAP-{len(state.port_mappings) + 1}")
                    self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.upnp_port, transport="tcp", protocol="upnp", connection_id=cid, event_type="write", outcome="success", method=method, path=raw_path, command="AddPortMapping")
                    ok_xml = b'<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:AddPortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"/></s:Body></s:Envelope>'
                    writer.write(http_response(200, "OK", ok_xml, content_type="text/xml; charset=utf-8", server_header="Linux/5.4 UPnP/1.0 VantaLink-IGD/3.4"))
                await writer.drain()
                return

            self.logger.emit(src_ip=src_ip, src_port=src_port, dst_port=self.upnp_port, transport="tcp", protocol="upnp", connection_id=cid, event_type="read", outcome="success", method=method, path=raw_path)
            host_ip = self.logger.device_ip if self.logger.device_ip != "0.0.0.0" else "192.168.10.1"
            xml = (
                '<?xml version="1.0"?>'
                '<root xmlns="urn:schemas-upnp-org:device-1-0">'
                "<specVersion><major>1</major><minor>0</minor></specVersion>"
                "<device>"
                "<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>"
                f"<friendlyName>{html.escape(str(s.get('vendor')))} {html.escape(str(s.get('model')))}</friendlyName>"
                f"<manufacturer>{html.escape(str(s.get('vendor')))}</manufacturer>"
                f"<modelName>{html.escape(str(s.get('model')))}</modelName>"
                f"<serialNumber>{html.escape(str(s.get('serial')))}</serialNumber>"
                f"<UDN>uuid:vantalink-{html.escape(str(s.get('serial')))}</UDN>"
                f"<presentationURL>http://{html.escape(host_ip)}/</presentationURL>"
                "</device></root>"
            ).encode("utf-8")
            writer.write(http_response(200, "OK", xml, content_type="text/xml; charset=utf-8", server_header="Linux/5.4 UPnP/1.0 VantaLink-IGD/3.4"))
            await writer.drain()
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
        dns_srv = await asyncio.start_server(self._handle_dns_tcp, bind_host, self.dns_port_target)
        self.dns_tcp_port = int(dns_srv.sockets[0].getsockname()[1])
        self._extra_servers.append(dns_srv)

        upnp_srv = await asyncio.start_server(self._handle_upnp, bind_host, self.upnp_port_target)
        self.upnp_port = int(upnp_srv.sockets[0].getsockname()[1])
        self._extra_servers.append(upnp_srv)

        loop = asyncio.get_running_loop()
        dns_udp, _ = await loop.create_datagram_endpoint(lambda: _DnsUdpProtocol(self), local_addr=(bind_host, self.dns_port_target))
        self.dns_udp_port = int(dns_udp.get_extra_info("sockname")[1])
        self._udp_transports.append(dns_udp)  # type: ignore[arg-type]

        ssdp_udp, _ = await loop.create_datagram_endpoint(lambda: _SsdpUdpProtocol(self), local_addr=(bind_host, self.ssdp_port_target))
        self.ssdp_port = int(ssdp_udp.get_extra_info("sockname")[1])
        self._udp_transports.append(ssdp_udp)  # type: ignore[arg-type]


async def _run_forever() -> None:
    logger = EventLogger(
        Path(os.environ.get("TRAPSIG_LOG_FILE", str(DEFAULT_LOG_PATH))),
        sensor_id=os.environ.get("TRAPSIG_SENSOR_ID", "unknown"),
        device_id="home-router",
        device_ip=os.environ.get("TRAPSIG_DEVICE_IP", "0.0.0.0"),
    )
    dev = HomeRouterDevice(settings=None, logger=logger)
    await dev.start("0.0.0.0")
    stop_ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_ev.set)
    await stop_ev.wait()
    await dev.stop()


if __name__ == "__main__":
    asyncio.run(_run_forever())
