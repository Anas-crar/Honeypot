"""Shared per-IP adaptive defence policy reader & enforcement helpers for TRAPSIG devices."""

from __future__ import annotations

import asyncio
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

DEFAULT_ACTIONS_FILE = Path("/app/actions.json")
TARPIT_DELAY_S = 1.2

HTTP_WRITE_PATHS = frozenset({
    "/settings",
    "/network",
    "/storage",
    "/registers",
    "/datastore",
    "/control",
    "/config",
    "/wireless",
    "/dns",
    "/nodes",
    "/shares",
    "/files",
    "/jobs",
    "/sip",
    "/directory",
    "/system",
    "/system/upload",
    "/system/reboot",
})


def _parse_iso_utc(raw: Any) -> float:
    if not isinstance(raw, str) or not raw.strip():
        return 0.0
    txt = raw.strip()
    if txt.endswith("Z"):
        txt = txt[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(txt)
    except ValueError:
        return 0.0
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


class ActionPolicyStore:
    """Reads sensor-pushed active per-IP policies with local TTL expiry and reset support."""

    def __init__(
        self,
        policy_path: Path | None = None,
        *,
        protected_ips: set[str] | None = None,
        tarpit_delay_s: float = TARPIT_DELAY_S,
    ) -> None:
        env_path = os.environ.get("TRAPSIG_ACTIONS_FILE")
        self.policy_path = policy_path or (Path(env_path) if env_path else DEFAULT_ACTIONS_FILE)
        if protected_ips is not None:
            self.protected_ips = set(protected_ips)
        else:
            raw_prot = os.environ.get("TRAPSIG_PROTECTED_IPS", "")
            self.protected_ips = {ip.strip() for ip in raw_prot.split(",") if ip.strip()}
        self.tarpit_delay_s = max(0.0, float(tarpit_delay_s))
        self._last_mtime: float = -1.0
        self._reset_nonce: int = 0
        self._last_applied_reset: int = 0
        self._actions: dict[str, dict[str, Any]] = {}

    def _reload(self) -> None:
        if not self.policy_path.exists():
            self._actions = {}
            return
        try:
            st = self.policy_path.stat()
            if st.st_mtime == self._last_mtime:
                return
            data = json.loads(self.policy_path.read_text(encoding="utf-8"))
            self._last_mtime = st.st_mtime
            self._reset_nonce = int(data.get("reset_nonce", 0))
            self._actions = dict(data.get("actions") or {})
        except Exception:
            return

    def sync_reset(self, state_store: Any, extra_clear_fn: Callable[[], None] | None = None) -> bool:
        """Clear per-attacker fake device state when Central issues a reset nonce."""
        self._reload()
        if self._reset_nonce > self._last_applied_reset:
            self._last_applied_reset = self._reset_nonce
            if hasattr(state_store, "clear"):
                state_store.clear()
            if extra_clear_fn is not None:
                extra_clear_fn()
            return True
        return False

    def current_action(self, src_ip: str) -> str:
        """Return active policy ('observe', 'tarpit', 'deny_auth', 'read_only', 'quarantine')."""
        ip = str(src_ip or "").strip()
        if not ip or ip in self.protected_ips:
            return "observe"
        self._reload()
        entry = self._actions.get(ip)
        if not isinstance(entry, dict):
            return "observe"
        exp_ts = _parse_iso_utc(entry.get("expires_at"))
        if exp_ts <= 0.0 or datetime.now(timezone.utc).timestamp() > exp_ts:
            return "observe"
        act = str(entry.get("action", "observe")).strip().lower()
        return act if act in ("observe", "tarpit", "deny_auth", "read_only", "quarantine") else "observe"

    async def maybe_tarpit(self, src_ip: str) -> str:
        act = self.current_action(src_ip)
        if act == "tarpit" and self.tarpit_delay_s > 0:
            await asyncio.sleep(self.tarpit_delay_s)
        return act

    def check_http_policy(
        self,
        src_ip: str,
        method: str,
        path: str,
        *,
        emit_fn: Callable[..., Any],
        error_fn: Callable[[int, str, str], bytes],
        authed: bool = True,
    ) -> bytes | None:
        """Enforce active HTTP policy ('quarantine', 'deny_auth', 'read_only'); returns response bytes or None."""
        action = self.current_action(src_ip)
        if action == "quarantine":
            emit_fn("http_request", "failure", details="policy=quarantine")
            return error_fn(503, "Service Unavailable", "Service temporarily restricted.")
        if action == "deny_auth" and method == "POST" and path == "/login":
            emit_fn("auth_attempt", "failure", details="policy=deny_auth")
            return error_fn(423, "Locked", "Account temporarily locked due to failed attempts.")
        if action == "read_only" and authed and method == "POST" and path in HTTP_WRITE_PATHS:
            if path == "/system/upload":
                emit_fn("upload_attempt", "failure", details="policy=read_only")
            elif path == "/system/reboot":
                emit_fn("command", "failure", command="reboot", details="policy=read_only")
            else:
                emit_fn("write", "failure", details="policy=read_only")
            return error_fn(403, "Forbidden", "Write rejected: device is in read-only maintenance mode.")
        return None
