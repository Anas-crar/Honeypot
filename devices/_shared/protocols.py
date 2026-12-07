"""Shared protocol codecs and bounded TCP handlers used by multiple TRAPSIG devices."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import struct
import time
from typing import Any, Awaitable, Callable

from .action_policy import ActionPolicyStore
from .device_base import ConnectionLimiter, EventLogger, sanitize_text


# --- Modbus TCP helper ---
def modbus_exception(tx: int, uid: int, fc: int, code: int) -> bytes:
    """Build a Modbus TCP Exception ADU."""
    pdu = struct.pack(">BB", fc | 0x80, code)
    return struct.pack(">HHHB", tx, 0, len(pdu) + 1, uid) + pdu


# --- Minimal CoAP RFC 7252 codec ---
def parse_coap(data: bytes) -> tuple[int, int, bytes, int, str, bytes]:
    """Decode a CoAP packet into (type, code, token, msg_id, path, payload)."""
    if len(data) < 4:
        raise ValueError("CoAP frame too short")
    ver = (data[0] >> 6) & 0x03
    mtype = (data[0] >> 4) & 0x03
    tkl = data[0] & 0x0F
    if ver != 1 or tkl > 8 or 4 + tkl > len(data):
        raise ValueError("Invalid CoAP header")
    code = data[1]
    msg_id = struct.unpack(">H", data[2:4])[0]
    token = data[4 : 4 + tkl]
    idx = 4 + tkl
    opt_num = 0
    uri_parts: list[str] = []
    payload = b""
    while idx < len(data):
        if data[idx] == 0xFF:
            payload = data[idx + 1 :]
            break
        delta = (data[idx] >> 4) & 0x0F
        olen = data[idx] & 0x0F
        idx += 1
        if delta == 13:
            delta = data[idx] + 13
            idx += 1
        elif delta == 14:
            delta = struct.unpack(">H", data[idx : idx + 2])[0] + 269
            idx += 2
        if olen == 13:
            olen = data[idx] + 13
            idx += 1
        elif olen == 14:
            olen = struct.unpack(">H", data[idx : idx + 2])[0] + 269
            idx += 2
        opt_num += delta
        val = data[idx : idx + olen]
        idx += olen
        if opt_num == 11:
            uri_parts.append(val.decode("utf-8", errors="replace"))
    return mtype, code, token, msg_id, "/" + "/".join(uri_parts), payload


def build_coap(mtype: int, code: int, token: bytes, msg_id: int, payload: bytes = b"") -> bytes:
    """Encode a minimal CoAP response packet."""
    hdr = bytes([((1 & 0x03) << 6) | ((mtype & 0x03) << 4) | (len(token) & 0x0F), code]) + struct.pack(">H", msg_id)
    if not payload:
        return hdr + token
    return hdr + token + b"\xFF" + payload


# --- Minimal BER SNMPv1/v2c codec ---
def ber_len(n: int) -> bytes:
    """Encode BER definite length."""
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def ber_tlv(tag: int, body: bytes) -> bytes:
    """Encode BER TLV."""
    return bytes([tag]) + ber_len(len(body)) + body


def ber_int(val: int, tag: int = 0x02) -> bytes:
    """Encode BER signed integer / gauge / timeticks."""
    if val == 0:
        return ber_tlv(tag, b"\x00")
    raw = val.to_bytes((val.bit_length() + 8) // 8, "big", signed=True)
    return ber_tlv(tag, raw)


def ber_oid(oid: str) -> bytes:
    """Encode dotted OID into BER OBJECT IDENTIFIER."""
    parts = [int(p) for p in oid.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for num in parts[2:]:
        if num == 0:
            out.append(0)
            continue
        enc: list[int] = []
        while num > 0:
            enc.append(num & 0x7F)
            num >>= 7
        enc.reverse()
        for i in range(len(enc) - 1):
            enc[i] |= 0x80
        out.extend(enc)
    return ber_tlv(0x06, bytes(out))


def _read_tlv(buf: bytes, idx: int) -> tuple[int, bytes, int]:
    tag = buf[idx]
    idx += 1
    first = buf[idx]
    idx += 1
    if first & 0x80:
        nbytes = first & 0x7F
        ln = int.from_bytes(buf[idx : idx + nbytes], "big")
        idx += nbytes
    else:
        ln = first
    return tag, buf[idx : idx + ln], idx + ln


def _decode_oid(raw: bytes) -> str:
    if not raw:
        return "0.0"
    parts = [raw[0] // 40, raw[0] % 40]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(val)
            val = 0
    return ".".join(str(p) for p in parts)


def parse_snmp(data: bytes) -> tuple[int, str, int, int, list[tuple[str, int, bytes]]]:
    """Parse an SNMPv1/v2c message into (version, community, pdu_tag, req_id, varbinds)."""
    tag, msg, _ = _read_tlv(data, 0)
    if tag != 0x30:
        raise ValueError("Invalid SNMP sequence")
    _, vbytes, pos = _read_tlv(msg, 0)
    ver = int.from_bytes(vbytes, "big")
    _, cbytes, pos = _read_tlv(msg, pos)
    community = cbytes.decode("latin-1", errors="replace")
    pdu_tag, pdu, _ = _read_tlv(msg, pos)
    _, rbytes, ppos = _read_tlv(pdu, 0)
    req_id = int.from_bytes(rbytes, "big", signed=True)
    _, _, ppos = _read_tlv(pdu, ppos)
    _, _, ppos = _read_tlv(pdu, ppos)
    _, vbl_raw, _ = _read_tlv(pdu, ppos)
    vbs: list[tuple[str, int, bytes]] = []
    vpos = 0
    while vpos < len(vbl_raw) and len(vbs) < 8:
        _, vb, vpos = _read_tlv(vbl_raw, vpos)
        _, ob, bpos = _read_tlv(vb, 0)
        vtag, vval, _ = _read_tlv(vb, bpos)
        vbs.append((_decode_oid(ob), vtag, vval))
    return ver, community, pdu_tag, req_id, vbs


def build_snmp_response(
    ver: int,
    community: str,
    req_id: int,
    err_status: int,
    err_idx: int,
    varbinds: list[tuple[str, bytes]],
) -> bytes:
    """Build an SNMP GetResponse packet."""
    vb_encoded = b"".join(ber_tlv(0x30, ber_oid(o) + val_tlv) for o, val_tlv in varbinds)
    pdu_body = (
        ber_int(req_id)
        + ber_int(err_status)
        + ber_int(err_idx)
        + ber_tlv(0x30, vb_encoded)
    )
    msg = ber_int(ver) + ber_tlv(0x04, community.encode("latin-1")) + ber_tlv(0xA2, pdu_body)
    return ber_tlv(0x30, msg)


# --- Bounded FTP control-channel handler (nas, office-printer) ---
async def serve_ftp_client(
    *,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    dst_port: int,
    banner_model: str,
    cwd_default: str,
    virtual_dirs: dict[str, list[tuple[str, int]]],
    logger: EventLogger,
    limiter: ConnectionLimiter,
    policy: ActionPolicyStore,
    state_getter: Callable[[str], tuple[dict[str, Any], Any]],
    creds_getter: Callable[[Any], tuple[str, str]],
    max_header_bytes: int,
    timeout_s: float,
    on_write_action: Callable[[Any, str, str], None] | None = None,
) -> None:
    """Handle a single bounded FTP control session with per-IP policy and credentials."""
    import uuid

    peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
    src_ip, src_port = str(peer[0]), int(peer[1])
    if not limiter.acquire(src_ip):
        writer.close()
        await writer.wait_closed()
        return
    cid = f"ftp-{uuid.uuid4().hex[:12]}"
    logger.emit(
        src_ip=src_ip,
        src_port=src_port,
        dst_port=dst_port,
        transport="tcp",
        protocol="ftp",
        connection_id=cid,
        event_type="connect",
        outcome="success",
    )
    pending_user = ""
    authed = False
    cwd = cwd_default
    try:
        writer.write(f"220 {banner_model} FTP Service Ready\r\n".encode("ascii", errors="replace"))
        await writer.drain()
        for _ in range(32):
            line = await asyncio.wait_for(reader.readline(), timeout=timeout_s)
            if not line or len(line) > max_header_bytes:
                break
            text = line.decode("latin-1", errors="replace").strip()
            if not text:
                continue
            verb, _, arg = text.partition(" ")
            cmd = verb.upper()
            clean_arg = sanitize_text(arg.strip(), 128)
            _, state = state_getter(src_ip)
            act = await policy.maybe_tarpit(src_ip)

            if act == "quarantine" or time.monotonic() < getattr(state, "reboot_until", 0.0):
                logger.emit(
                    src_ip=src_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    transport="tcp",
                    protocol="ftp",
                    connection_id=cid,
                    event_type="command",
                    outcome="failure",
                    command=text,
                    details="policy=quarantine" if act == "quarantine" else "rebooting",
                )
                writer.write(b"421 Service temporarily restricted.\r\n")
                await writer.drain()
                break

            if cmd == "USER":
                pending_user = clean_arg
                reply = "331 Password required.\r\n"
            elif cmd == "PASS":
                pwd = clean_arg
                eu, ep = creds_getter(state)
                ok = (act != "deny_auth") and hmac.compare_digest(pending_user, eu) and hmac.compare_digest(pwd, ep)
                logger.emit(
                    src_ip=src_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    transport="tcp",
                    protocol="ftp",
                    connection_id=cid,
                    event_type="auth_attempt",
                    outcome="success" if ok else "failure",
                    username=pending_user,
                    password=pwd,
                    details="policy=deny_auth" if act == "deny_auth" else None,
                )
                authed = ok
                reply = "230 User logged in.\r\n" if ok else ("530 Account locked.\r\n" if act == "deny_auth" else "530 Login incorrect.\r\n")
            elif cmd == "SYST":
                reply = "215 UNIX Type: L8\r\n"
            elif cmd == "FEAT":
                reply = "211-Features:\r\n SIZE\r\n UTF8\r\n211 End\r\n"
            elif cmd == "QUIT":
                writer.write(b"221 Goodbye.\r\n")
                await writer.drain()
                break
            elif not authed:
                reply = "530 Not logged in.\r\n"
            elif cmd in ("PWD", "XPWD"):
                logger.emit(src_ip=src_ip, src_port=src_port, dst_port=dst_port, transport="tcp", protocol="ftp", connection_id=cid, event_type="command", outcome="success", command=text)
                reply = f'257 "{cwd}" is current directory.\r\n'
            elif cmd in ("CWD", "XCWD"):
                target = "/" + clean_arg.lstrip("/") if clean_arg.startswith("/") else (f"{cwd.rstrip('/')}/{clean_arg}" if clean_arg else cwd_default)
                if clean_arg in ("..", "../"):
                    target = cwd_default
                if target in virtual_dirs:
                    cwd = target
                    logger.emit(src_ip=src_ip, src_port=src_port, dst_port=dst_port, transport="tcp", protocol="ftp", connection_id=cid, event_type="command", outcome="success", command=text)
                    reply = f'250 Directory changed to "{cwd}".\r\n'
                else:
                    logger.emit(src_ip=src_ip, src_port=src_port, dst_port=dst_port, transport="tcp", protocol="ftp", connection_id=cid, event_type="command", outcome="failure", command=text)
                    reply = "550 Directory not found.\r\n"
            elif cmd in ("TYPE", "NOOP"):
                reply = "200 Command okay.\r\n"
            elif cmd == "SIZE":
                fname = clean_arg.rsplit("/", 1)[-1]
                entries = dict(virtual_dirs.get(cwd, []))
                if fname in entries:
                    logger.emit(src_ip=src_ip, src_port=src_port, dst_port=dst_port, transport="tcp", protocol="ftp", connection_id=cid, event_type="read", outcome="success", command=text, path=fname)
                    reply = f"213 {entries[fname]}\r\n"
                else:
                    reply = "550 File not found.\r\n"
            elif cmd in ("STOR", "DELE", "MKD", "RMD"):
                ev_t = "upload_attempt" if cmd == "STOR" else "write"
                if act == "read_only":
                    logger.emit(src_ip=src_ip, src_port=src_port, dst_port=dst_port, transport="tcp", protocol="ftp", connection_id=cid, event_type=ev_t, outcome="failure", command=text, path=clean_arg or None, details="policy=read_only")
                    reply = "550 Filesystem is read-only.\r\n"
                elif cmd == "STOR":
                    fake_sha = hashlib.sha256((clean_arg or "empty").encode("utf-8")).hexdigest()[:16]
                    logger.emit(src_ip=src_ip, src_port=src_port, dst_port=dst_port, transport="tcp", protocol="ftp", connection_id=cid, event_type="upload_attempt", outcome="failure", command=text, path=clean_arg or None, details=f"pasv_required;name_sha={fake_sha}")
                    reply = "425 Use passive data connection or web upload.\r\n"
                else:
                    if on_write_action:
                        on_write_action(state, cmd, clean_arg)
                    logger.emit(src_ip=src_ip, src_port=src_port, dst_port=dst_port, transport="tcp", protocol="ftp", connection_id=cid, event_type="write", outcome="success", command=text, path=clean_arg or None)
                    reply = "250 Requested file action completed.\r\n"
            elif cmd in ("RETR", "LIST", "NLST"):
                logger.emit(src_ip=src_ip, src_port=src_port, dst_port=dst_port, transport="tcp", protocol="ftp", connection_id=cid, event_type="read", outcome="failure", command=text, path=clean_arg or None)
                reply = "425 Use passive data port or web interface.\r\n"
            else:
                reply = "502 Command not implemented.\r\n"

            writer.write(reply.encode("ascii", errors="replace"))
            await writer.drain()
    except Exception:
        pass
    finally:
        logger.emit(src_ip=src_ip, src_port=src_port, dst_port=dst_port, transport="tcp", protocol="ftp", connection_id=cid, event_type="disconnect", outcome="unknown")
        limiter.release(src_ip)
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


# --- Bounded VNC RFB 003.008 auth-capture handler (hmi-panel, workstation) ---
async def serve_vnc_auth_client(
    *,
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    dst_port: int,
    logger: EventLogger,
    limiter: ConnectionLimiter,
    policy: ActionPolicyStore,
    is_restricted: Callable[[str], bool],
    timeout_s: float,
) -> None:
    """Handle RFB 003.008 VNC Authentication (type 2) capture only (no desktop)."""
    import secrets
    import uuid

    peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
    src_ip, src_port = str(peer[0]), int(peer[1])
    cid = uuid.uuid4().hex[:12]
    if not limiter.acquire(src_ip):
        writer.close()
        await writer.wait_closed()
        return
    try:
        act = await policy.maybe_tarpit(src_ip)
        restricted = is_restricted(src_ip)
        logger.emit(
            src_ip=src_ip,
            src_port=src_port,
            dst_port=dst_port,
            transport="tcp",
            protocol="vnc",
            connection_id=cid,
            event_type="connect",
            outcome="success",
        )
        writer.write(b"RFB 003.008\n")
        await writer.drain()

        client_ver = await asyncio.wait_for(reader.read(64), timeout=timeout_s)
        if not client_ver.startswith(b"RFB "):
            return

        if restricted or act == "quarantine":
            msg = b"Service temporarily restricted"
            writer.write(b"\x00" + struct.pack(">I", len(msg)) + msg)
            await writer.drain()
            logger.emit(
                src_ip=src_ip,
                src_port=src_port,
                dst_port=dst_port,
                transport="tcp",
                protocol="vnc",
                connection_id=cid,
                event_type="auth_attempt",
                outcome="failure",
                details="policy=quarantine" if act == "quarantine" else "rebooting",
            )
            return

        writer.write(b"\x01\x02")
        await writer.drain()
        sec_choice = await asyncio.wait_for(reader.readexactly(1), timeout=timeout_s)
        if sec_choice[0] != 2:
            return

        if act == "deny_auth":
            err = b"Authentication locked by host policy"
            writer.write(struct.pack(">I", 1) + struct.pack(">I", len(err)) + err)
            await writer.drain()
            logger.emit(
                src_ip=src_ip,
                src_port=src_port,
                dst_port=dst_port,
                transport="tcp",
                protocol="vnc",
                connection_id=cid,
                event_type="auth_attempt",
                outcome="failure",
                details="policy=deny_auth",
            )
            return

        challenge = secrets.token_bytes(16)
        writer.write(challenge)
        await writer.drain()
        response = await asyncio.wait_for(reader.readexactly(16), timeout=timeout_s)

        logger.emit(
            src_ip=src_ip,
            src_port=src_port,
            dst_port=dst_port,
            transport="tcp",
            protocol="vnc",
            connection_id=cid,
            event_type="auth_attempt",
            outcome="failure",
            details=f"vnc_response_hex={response.hex()}",
        )
        fail_msg = b"Authentication failed"
        writer.write(struct.pack(">I", 1) + struct.pack(">I", len(fail_msg)) + fail_msg)
        await writer.drain()
    except (asyncio.IncompleteReadError, asyncio.TimeoutError):
        pass
    except Exception as exc:
        logger.emit(
            src_ip=src_ip,
            src_port=src_port,
            dst_port=dst_port,
            transport="tcp",
            protocol="vnc",
            connection_id=cid,
            event_type="error",
            outcome="failure",
            details=sanitize_text(str(exc), 180),
        )
    finally:
        limiter.release(src_ip)
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
