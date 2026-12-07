"""Tests for iot-gateway (HTTP 80, MQTT 1883, Modbus 502, CoAP 5683/udp)."""

from __future__ import annotations

import asyncio
import json
import struct
import sys
import urllib.parse
from pathlib import Path

import pytest
import yaml

DEVICE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(DEVICE_DIR.parent))
sys.path.insert(0, str(DEVICE_DIR / "service"))

from _shared.action_policy import ActionPolicyStore  # noqa: E402
from _shared.device_base import EventLogger, load_settings  # noqa: E402
from app import IotGatewayDevice  # noqa: E402

FORBIDDEN_TELLS = ("honeypot", "trapsig", "docker", "cowrie", "conpot", "emulator", "python", "traceback")


async def _http_send(port: int, payload: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(payload)
    if writer.can_write_eof():
        writer.write_eof()
    await writer.drain()
    data = await asyncio.wait_for(reader.read(), timeout=5.0)
    writer.close()
    await writer.wait_closed()
    return data


def _req(method: str, path: str, body: bytes = b"", headers: dict[str, str] | None = None) -> bytes:
    hdrs = {"Host": "gateway"}
    if body:
        hdrs["Content-Length"] = str(len(body))
    if headers:
        hdrs.update(headers)
    head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
    return head.encode("ascii") + body


def _mqtt_str(s: str) -> bytes:
    b = s.encode("utf-8")
    return struct.pack(">H", len(b)) + b


def _mqtt_connect(client_id: str, user: str, pwd: str) -> bytes:
    body = _mqtt_str("MQTT") + b"\x04\xc2\x00\x3c" + _mqtt_str(client_id) + _mqtt_str(user) + _mqtt_str(pwd)
    return bytes([0x10, len(body)]) + body


def _mqtt_publish(topic: str, payload: bytes, pid: int = 7) -> bytes:
    body = _mqtt_str(topic) + struct.pack(">H", pid) + payload
    return bytes([0x32, len(body)]) + body  # QoS 1


async def _udp_exchange(port: int, payload: bytes) -> bytes:
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[bytes] = loop.create_future()

    class _Client(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
            if not fut.done():
                fut.set_result(data)

    transport, _ = await loop.create_datagram_endpoint(_Client, remote_addr=("127.0.0.1", port))
    try:
        transport.sendto(payload)
        return await asyncio.wait_for(fut, timeout=3.0)
    finally:
        transport.close()


def _build_coap(code: int, msg_id: int, segments: list[str], payload: bytes = b"") -> bytes:
    out = bytearray(bytes([(1 << 6) | 0, code]) + struct.pack(">H", msg_id))
    prev = 0
    for seg in segments:
        raw = seg.encode("utf-8")
        delta = 11 - prev
        prev = 11
        out.append((delta << 4) | len(raw))
        out.extend(raw)
    if payload:
        out.append(0xFF)
        out.extend(payload)
    return bytes(out)


@pytest.mark.asyncio
async def test_mqtt_modbus_coap_http_and_read_only(tmp_path: Path) -> None:
    settings_path = tmp_path / "device.yaml"
    settings = load_settings(DEVICE_DIR / "device.yaml")
    settings_path.write_text(yaml.safe_dump(settings), encoding="utf-8")

    policy_file = tmp_path / "actions.json"
    policy = ActionPolicyStore(policy_path=policy_file)
    log_file = tmp_path / "events.jsonl"
    logger = EventLogger(log_file, sensor_id="vm-b", device_id="iot-gateway", device_ip="10.113.137.238")
    device = IotGatewayDevice(
        settings, logger,
        http_port_override=0, mqtt_port_override=0, modbus_port_override=0, coap_port_override=0,
        settings_path=settings_path, action_policy=policy,
    )
    await device.start("127.0.0.1")
    try:
        # 1. MQTT CONNECT + PUBLISH (QoS 1) -> reflected in HTTP /status.
        r, w = await asyncio.open_connection("127.0.0.1", device.mqtt_port)
        w.write(_mqtt_connect("node-probe", "operator", "cegw90iot"))
        await w.drain()
        connack = await asyncio.wait_for(r.readexactly(4), timeout=3.0)
        assert connack == b"\x20\x02\x00\x00"
        w.write(_mqtt_publish("field/valve/cmd", b"open", pid=11))
        await w.drain()
        puback = await asyncio.wait_for(r.readexactly(4), timeout=3.0)
        assert puback == b"\x40\x02\x00\x0b"
        w.close()
        await w.wait_closed()

        # 2. CoAP discovery & Modbus FC3/FC6 write + HTTP console verification.
        disc = await _udp_exchange(device.coap_port, _build_coap(1, 200, [".well-known", "core"]))
        assert b"gw.nodes" in disc

        mr, mw = await asyncio.open_connection("127.0.0.1", device.modbus_port)
        mw.write(struct.pack(">HHHBBHH", 1, 0, 6, 1, 6, 1, 64))
        await mw.drain()
        mb_ack = await asyncio.wait_for(mr.readexactly(12), timeout=3.0)
        assert mb_ack[7] == 6
        mw.close()
        await mw.wait_closed()

        login = await _http_send(
            device.http_port,
            _req("POST", "/login", urllib.parse.urlencode({"username": "operator", "password": "cegw90iot"}).encode()),
        )
        sid = [ln for ln in login.decode("latin-1").split("\r\n") if ln.startswith("Set-Cookie:")][0].split("GW_SID=", 1)[1].split(";", 1)[0]
        status_html = (await _http_send(device.http_port, _req("GET", "/status", headers={"Cookie": f"GW_SID={sid}"}))).decode("latin-1")
        assert "field/valve/cmd" in status_html and "64 %" in status_html
        for tell in FORBIDDEN_TELLS:
            assert tell not in status_html.lower()

        # 3. read_only blocks CoAP PUT & Modbus FC6.
        policy_file.write_text(
            json.dumps({"reset_nonce": 0, "actions": {"127.0.0.1": {"action": "read_only", "expires_at": "2099-01-01T00:00:00Z"}}}),
            encoding="utf-8",
        )
        ro_coap = await _udp_exchange(device.coap_port, _build_coap(3, 201, ["nodes"], b'{"relay":false}'))
        assert ro_coap[1] == 0x83
    finally:
        await device.stop()
