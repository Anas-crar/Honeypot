"""Storage abstraction backed by Elasticsearch (with in-memory store for tests)."""

from __future__ import annotations

import hashlib
import os
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import yaml
from elasticsearch import Elasticsearch

from adaptation import (
    OUTCOME_WINDOW_DEMO_S,
    OUTCOME_WINDOW_NORMAL_S,
    BanditState,
    apply_reward_update,
    compute_reward,
    reset_live_scores,
    scores_snapshot,
    select_action,
)
from detection import DetectionRule, evaluate_all_sessions, load_rules, parse_iso_ts

_DEFAULT_DEV_DIR = Path("/opt/trapsig/devices")
if not _DEFAULT_DEV_DIR.exists() and len(Path(__file__).resolve().parents) > 2:
    _DEFAULT_DEV_DIR = Path(__file__).resolve().parents[2] / "devices"
DEVICES_DIR = Path(os.environ.get("TRAPSIG_DEVICES_DIR", str(_DEFAULT_DEV_DIR)))
EVENTS_INDEX_PATTERN = "trapsig-events-*"
DEAD_LETTER_PREFIX = "trapsig-dead-letter"
DETECTIONS_INDEX_PREFIX = "trapsig-detections"
DETECTIONS_INDEX_PATTERN = "trapsig-detections-*"
SENSORS_INDEX = "trapsig-sensors"
JOIN_CODES_INDEX = "trapsig-join-codes"
SIMULATOR_TOKENS_INDEX = "trapsig-sim-tokens"
CONFIG_INDEX = "trapsig-config"
ADAPT_STATE_INDEX = "trapsig-adapt-state"
DECISIONS_INDEX = "trapsig-decisions"
ACTIVE_ACTIONS_INDEX = "trapsig-actions"
SYSTEM_INDEX_PREFIX = "trapsig-system"

STAGE_RANK = {"recon": 1, "credentials": 2, "intrusion": 3, "manipulation": 4}
DEFAULT_ACTION_TTL_S = 300

VALID_EVENT_TYPES = frozenset({
    "connect", "disconnect", "auth_attempt", "command", "http_request",
    "read", "write", "upload_attempt", "download_attempt", "setting_change", "reboot", "error",
})
REQUIRED_EVENT_FIELDS = ("schema_version", "event_id", "event_time", "sensor_id", "device_id", "event_type")
FILEBEAT_NOISE_FIELDS = ("agent", "ecs", "host", "input", "log", "@version")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_iso(dt: datetime | None = None) -> str:
    return (dt or utc_now()).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def load_device_yaml(device_id: str, devices_dir: Path = DEVICES_DIR) -> dict[str, Any] | None:
    cfg = devices_dir / device_id / "device.yaml"
    if not cfg.exists():
        return None
    data = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else None


def merge_settings(base: dict[str, Any], overrides: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, val in overrides.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = {**merged[key], **val}
        else:
            merged[key] = val
    return merged


def apply_settings_patch(existing_overrides: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    """Merge dashboard form edits (hostname, serial, username, password) into sensor overrides."""
    merged = {k: (dict(v) if isinstance(v, dict) else v) for k, v in existing_overrides.items()}
    for key in ("hostname", "serial"):
        val = (patch.get(key) or "").strip()
        if val:
            merged[key] = val
    creds = dict(merged.get("credentials") or {})
    for ckey in ("username", "password"):
        val = (patch.get(ckey) or "").strip()
        if val:
            creds[ckey] = val
    if creds:
        merged["credentials"] = creds
    return merged


DEMO_SET: dict[str, str] = {
    "pi": "ip-camera",
    "vm-a": "dvr-recorder",
    "vm-b": "industrial-plc",
    "vm-c": "edge-server",
}


def check_device_compatibility(sensor: dict[str, Any], device: dict[str, Any]) -> str | None:
    """Return a plain reason if a device cannot run on a sensor, else None."""
    reqs = device.get("requirements") or {}
    arches = [str(a) for a in (reqs.get("arches") or [])]
    sensor_arch = str(sensor.get("arch", "unknown"))
    if arches and sensor_arch != "unknown" and sensor_arch not in arches:
        return f"Requires {'/'.join(arches)}; sensor {sensor.get('sensor_id')} is {sensor_arch}."
    min_mem = int(reqs.get("min_memory_mb") or 0)
    total_mem = int(sensor.get("memory_total_mb") or 0)
    if min_mem > 0 and total_mem > 0 and total_mem < min_mem:
        return f"Needs {min_mem} MB RAM; sensor {sensor.get('sensor_id')} has {total_mem} MB."
    return None


class BaseStore:
    """Common operations for join codes, sensors, system logs, and events."""

    devices_dir: Path = DEVICES_DIR
    models_dir: Path | None = None

    def is_ready(self) -> bool:
        return True

    def ensure_ready(self) -> None:
        raise NotImplementedError

    def create_join_code(self, sensor_id: str, ttl_seconds: int = 900) -> dict[str, Any]:
        raise NotImplementedError

    def consume_join_code(self, code: str) -> str | None:
        raise NotImplementedError

    def register_sensor(self, sensor_id: str, token: str, arch: str, lab_ip: str) -> dict[str, Any]:
        raise NotImplementedError

    def authenticate_sensor(self, sensor_id: str, token: str) -> dict[str, Any] | None:
        raise NotImplementedError

    def update_heartbeat(self, sensor_id: str, payload: dict[str, Any]) -> dict[str, Any] | None:
        raise NotImplementedError

    def assign_device(self, sensor_id: str, device_id: str | None, overrides: dict[str, Any]) -> dict[str, Any] | None:
        raise NotImplementedError

    def update_settings(self, sensor_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        raise NotImplementedError

    def list_sensors(self) -> list[dict[str, Any]]:
        raise NotImplementedError

    def list_devices(self) -> list[dict[str, Any]]:
        devices: list[dict[str, Any]] = []
        if not self.devices_dir.exists():
            return devices
        for child in sorted(self.devices_dir.iterdir()):
            if not child.is_dir() or child.name.startswith("_"):
                continue
            cfg = load_device_yaml(child.name, self.devices_dir)
            if not cfg:
                continue
            devices.append({
                "id": str(cfg.get("id", child.name)),
                "name": str(cfg.get("name", child.name)),
                "vendor": str(cfg.get("vendor", "")),
                "model": str(cfg.get("model", "")),
                "area": str(cfg.get("area", "it")),
                "supported_actions": list(cfg.get("supported_actions") or ["observe"]),
                "services": cfg.get("services", []),
                "requirements": cfg.get("requirements", {}),
            })
        return devices

    def record_system_event(self, kind: str, sensor_id: str, message: str, details: dict[str, Any] | None = None) -> None:
        raise NotImplementedError

    def ingest_event_batch(self, sensor_id: str, docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        raise NotImplementedError

    @staticmethod
    def prepare_event_doc(sensor_id: str, raw: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
        cleaned = {k: v for k, v in raw.items() if k not in FILEBEAT_NOISE_FIELDS}
        cleaned.setdefault("sensor_id", sensor_id)
        invalid = (
            bool(cleaned.get("error"))
            or any(not cleaned.get(f) for f in REQUIRED_EVENT_FIELDS)
            or cleaned.get("event_type") not in VALID_EVENT_TYPES
        )
        now_iso = utc_iso()
        cleaned["received_time"] = now_iso
        cleaned.setdefault("@timestamp", cleaned.get("event_time") or now_iso)
        return (not invalid), cleaned

    def list_events(
        self,
        *,
        limit: int = 100,
        sensor_id: str | None = None,
        device_id: str | None = None,
        src_ip: str | None = None,
        protocol: str | None = None,
        event_type: str | None = None,
    ) -> list[dict[str, Any]]:
        raise NotImplementedError

    def effective_settings(self, sensor_doc: dict[str, Any]) -> dict[str, Any] | None:
        device_id = sensor_doc.get("desired_device")
        if not device_id:
            return None
        base = load_device_yaml(str(device_id), self.devices_dir)
        if base is None:
            return None
        eff = merge_settings(base, sensor_doc.get("overrides") or {})
        lab_mac = str(sensor_doc.get("lab_mac", "")).strip()
        if lab_mac:
            eff["device_mac"] = lab_mac
        return eff

    def get_rules(self) -> list[DetectionRule]:
        rules = getattr(self, "_rules", None)
        if rules is None:
            rules = load_rules()
            self._rules = rules
        return rules

    def get_config(self) -> dict[str, Any]:
        return {"session_quiet_seconds": 60}

    def update_config(self, patch: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def persist_detections(self, detections: list[dict[str, Any]]) -> None:
        raise NotImplementedError

    def list_detections(self, limit: int = 200) -> list[dict[str, Any]]:
        raise NotImplementedError

    def create_simulator_token(self) -> str:
        raise NotImplementedError

    def authenticate_simulator_token(self, token: str) -> bool:
        raise NotImplementedError

    def clear_telemetry_data(self) -> dict[str, Any]:
        raise NotImplementedError

    def evaluate_detections(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        events = self.list_events(limit=500)
        quiet = int(self.get_config().get("session_quiet_seconds", 60))
        sessions, detections = evaluate_all_sessions(
            events,
            self.get_rules(),
            quiet_seconds=quiet,
            models_dir=self.models_dir,
        )
        if detections:
            self.persist_detections(detections)
        return sessions, detections

    def list_sessions(self) -> list[dict[str, Any]]:
        sessions, _ = self.evaluate_detections()
        return sessions

    def get_session_detail(self, session_id: str) -> dict[str, Any] | None:
        sessions, _ = self.evaluate_detections()
        target = next((s for s in sessions if s["session_id"] == session_id), None)
        if target is None:
            return None
        wanted_ids = set(target.get("event_ids") or [])
        events = [
            ev
            for ev in self.list_events(limit=500, src_ip=str(target["src_ip"]))
            if ev.get("event_id") in wanted_ids
        ]
        events.sort(key=lambda ev: str(ev.get("event_time", "")))
        decisions = [
            d
            for d in self.list_decisions(limit=100)
            if d.get("session_id") == session_id or d.get("src_ip") == target["src_ip"]
        ]
        return {"session": target, "events": events, "detections": target.get("detections", []), "decisions": decisions}

    # --- Stage 5 Adaptation persistence primitives & shared orchestrator ---
    def get_bandit_meta(self) -> dict[str, Any]:
        raise NotImplementedError

    def save_bandit_meta(self, meta: dict[str, Any]) -> None:
        raise NotImplementedError

    def list_decisions(self, limit: int = 100) -> list[dict[str, Any]]:
        raise NotImplementedError

    def save_decision(self, doc: dict[str, Any]) -> None:
        raise NotImplementedError

    def list_active_actions(self) -> list[dict[str, Any]]:
        raise NotImplementedError

    def save_active_actions(self, actions: list[dict[str, Any]]) -> None:
        raise NotImplementedError

    def clear_actions_for_sensor(self, sensor_id: str) -> None:
        actions = [a for a in self.list_active_actions() if a.get("sensor_id") != sensor_id]
        self.save_active_actions(actions)

    def _bandit_state(self) -> BanditState:
        meta = self.get_bandit_meta()
        return BanditState.from_dict(meta.get("bandit") or {})

    def _save_bandit(self, state: BanditState, extra_meta: dict[str, Any] | None = None) -> dict[str, Any]:
        meta = self.get_bandit_meta()
        meta["bandit"] = state.to_dict()
        if extra_meta:
            meta.update(extra_meta)
        self.save_bandit_meta(meta)
        return meta

    def set_demo_mode(self, enabled: bool) -> dict[str, Any]:
        state = self._bandit_state()
        state.demo_mode = bool(enabled)
        self._save_bandit(state)
        return self.get_adaptation_overview()

    def reset_adaptation_scores(self) -> dict[str, Any]:
        state = reset_live_scores(self._bandit_state())
        meta = self.get_bandit_meta()
        new_nonce = int(meta.get("reset_nonce", 0)) + 1
        meta["bandit"] = state.to_dict()
        meta["reset_nonce"] = new_nonce
        meta["reset_acks"] = {}
        meta["last_reset_at"] = utc_iso()
        self.save_bandit_meta(meta)
        self.save_active_actions([])
        self.record_system_event("adaptation_reset", "central", f"Reset live scores (nonce={new_nonce})")
        return self.get_adaptation_overview()

    def active_actions_for_sensor(self, sensor_id: str) -> tuple[list[dict[str, Any]], int]:
        now_iso = utc_iso()
        actions = [
            a
            for a in self.list_active_actions()
            if a.get("sensor_id") == sensor_id and str(a.get("expires_at", "")) > now_iso
        ]
        meta = self.get_bandit_meta()
        return actions, int(meta.get("reset_nonce", 0))

    def record_sensor_confirmations(
        self,
        sensor_id: str,
        applied_ids: list[str],
        unsupported_ids: list[str],
        confirmed_reset_nonce: int = 0,
    ) -> None:
        now_iso = utc_iso()
        if confirmed_reset_nonce > 0:
            meta = self.get_bandit_meta()
            acks = dict(meta.get("reset_acks") or {})
            if acks.get(sensor_id) != confirmed_reset_nonce:
                acks[sensor_id] = confirmed_reset_nonce
                meta["reset_acks"] = acks
                self.save_bandit_meta(meta)

        applied_set = set(applied_ids)
        unsup_set = set(unsupported_ids)
        if not applied_set and not unsup_set:
            return

        actions = self.list_active_actions()
        changed_actions = False
        decision_confirms: dict[str, dict[str, str]] = {}
        decision_unsup: dict[str, dict[str, str]] = {}
        for act in actions:
            aid = str(act.get("action_id", ""))
            did = str(act.get("decision_id", ""))
            if act.get("sensor_id") != sensor_id:
                continue
            if aid in applied_set:
                if not act.get("confirmed_at"):
                    act["confirmed_at"] = now_iso
                    act["status"] = "confirmed"
                    changed_actions = True
                decision_confirms.setdefault(did, {})[sensor_id] = act["confirmed_at"]
            elif aid in unsup_set:
                if act.get("status") != "unsupported":
                    act["status"] = "unsupported"
                    changed_actions = True
                decision_unsup.setdefault(did, {})[sensor_id] = "unsupported_by_device"
        if changed_actions:
            self.save_active_actions(actions)

        if decision_confirms or decision_unsup:
            for dec in self.list_decisions(limit=100):
                did = str(dec.get("decision_id", ""))
                if did not in decision_confirms and did not in decision_unsup:
                    continue
                conf = dict(dec.get("confirmed_sensors") or {})
                conf.update(decision_confirms.get(did, {}))
                dec["confirmed_sensors"] = conf
                unsup = dict(dec.get("unsupported_sensors") or {})
                unsup.update(decision_unsup.get(did, {}))
                dec["unsupported_sensors"] = unsup
                if conf and not dec.get("first_confirmed_at"):
                    dec["first_confirmed_at"] = min(conf.values())
                self.save_decision(dec)

    def evaluate_adaptations(self) -> list[dict[str, Any]]:
        now_dt = utc_now()
        now_iso = utc_iso(now_dt)
        now_ts = now_dt.timestamp()

        # 1. Prune expired active actions cleanly.
        existing_actions = self.list_active_actions()
        active_actions = [a for a in existing_actions if str(a.get("expires_at", "")) > now_iso]
        if len(active_actions) != len(existing_actions):
            self.save_active_actions(active_actions)

        bandit = self._bandit_state()
        meta = self.get_bandit_meta()
        last_reset_at = str(meta.get("last_reset_at") or "")
        decisions = self.list_decisions(limit=150)

        # 2. Rate pending decisions whose outcome window has elapsed since sensor confirmation.
        bandit_dirty = False
        for dec in decisions:
            if dec.get("outcome") != "pending" or not dec.get("first_confirmed_at"):
                continue
            conf_ts = parse_iso_ts(dec["first_confirmed_at"])
            win_s = int(dec.get("outcome_window_s") or (OUTCOME_WINDOW_DEMO_S if dec.get("demo_mode") else OUTCOME_WINDOW_NORMAL_S))
            if conf_ts <= 0.0 or (now_ts - conf_ts) < win_s:
                continue
            target_devs = set(dec.get("target_devices") or [])
            src_ip = str(dec.get("src_ip", ""))
            follow_up = [
                ev
                for ev in self.list_events(limit=500, src_ip=src_ip)
                if (not target_devs or ev.get("device_id") in target_devs)
                and conf_ts <= parse_iso_ts(ev.get("event_time")) <= (conf_ts + win_s)
            ]
            out_info = compute_reward(str(dec.get("stage", "recon")), follow_up)
            upd = apply_reward_update(
                bandit,
                src_ip=src_ip,
                stage=str(dec.get("stage", "recon")),
                area=str(dec.get("area", "it")),
                action=str(dec.get("chosen_action", "observe")),
                outcome_info=out_info,
            )
            dec["outcome"] = out_info["outcome"]
            dec["reward"] = out_info["reward"]
            dec["outcome_details"] = out_info
            dec["score_after"] = upd["score_after"]
            dec["score_updated"] = upd["score_updated"]
            dec["outcome_note"] = upd["note"]
            dec["rated_at"] = now_iso
            self.save_decision(dec)
            bandit_dirty = True

        # 3. Select new adaptations for detected active attacker sessions without duplicating active policies.
        already_decided = {
            (str(d.get("session_id", "")), str(d.get("stage", "")))
            for d in decisions
            if not last_reset_at or str(d.get("created_at", "")) > last_reset_at
        }
        sessions, _ = self.evaluate_detections()
        sensors = self.list_sensors()
        protected_ips = {str(s.get("lab_ip", "")).strip() for s in sensors if s.get("lab_ip")}
        devices_meta = {d["id"]: d for d in self.list_devices()}

        running_sensors = [s for s in sensors if s.get("running_device") and s.get("device_status") == "running"]
        if not running_sensors:
            running_sensors = [s for s in sensors if s.get("desired_device")]

        for sess in sessions:
            if sess.get("detection_count", 0) <= 0:
                continue
            if last_reset_at and str(sess.get("last_seen", "")) <= last_reset_at:
                continue
            if sess.get("status") != "open":
                last_ts = parse_iso_ts(sess.get("last_seen"))
                if last_ts > 0.0 and (now_ts - last_ts) > 300.0:
                    continue
            src_ip = str(sess.get("src_ip", "")).strip()
            if not src_ip or src_ip in protected_ips:
                continue
            stage = str(sess.get("attack_stage", "recon"))
            if stage not in STAGE_RANK:
                continue
            if (str(sess.get("session_id", "")), stage) in already_decided:
                continue

            cur_for_ip = [a for a in active_actions if a.get("src_ip") == src_ip]
            cur_max_rank = max((STAGE_RANK.get(str(a.get("stage", "")), 0) for a in cur_for_ip), default=0)
            if cur_for_ip and STAGE_RANK[stage] <= cur_max_rank:
                continue

            sess_devs = list(sess.get("devices") or [])
            area = "ot" if any(devices_meta.get(d, {}).get("area") == "ot" for d in sess_devs) else "it"

            supported_union: set[str] = {"observe"}
            for rs in running_sensors:
                dev_id = str(rs.get("running_device") or rs.get("desired_device") or "")
                supported_union.update(devices_meta.get(dev_id, {}).get("supported_actions") or ["observe"])

            pick = select_action(bandit, stage=stage, area=area, supported_actions=supported_union)
            chosen = str(pick["chosen_action"])
            dec_id = f"dec-{sess['session_id']}-{stage}-{int(now_ts)}"
            ttl_iso = utc_iso(now_dt + timedelta(seconds=DEFAULT_ACTION_TTL_S))
            win_s = OUTCOME_WINDOW_DEMO_S if bandit.demo_mode else OUTCOME_WINDOW_NORMAL_S

            target_sensors: list[str] = []
            target_devices: list[str] = []
            unsupported_sensors: dict[str, str] = {}
            new_actions: list[dict[str, Any]] = []

            for rs in running_sensors:
                sid = str(rs["sensor_id"])
                dev_id = str(rs.get("running_device") or rs.get("desired_device") or "")
                dev_sup = set(devices_meta.get(dev_id, {}).get("supported_actions") or ["observe"]) | {"observe"}
                if chosen in dev_sup:
                    target_sensors.append(sid)
                    target_devices.append(dev_id)
                    new_actions.append({
                        "action_id": f"act-{sid}-{secrets.token_hex(4)}",
                        "decision_id": dec_id,
                        "sensor_id": sid,
                        "device_id": dev_id,
                        "src_ip": src_ip,
                        "action": chosen,
                        "stage": stage,
                        "area": area,
                        "created_at": now_iso,
                        "expires_at": ttl_iso,
                        "status": "pending",
                        "confirmed_at": None,
                    })
                else:
                    unsupported_sensors[sid] = f"{dev_id} does not support {chosen}"

            # Replace any superseded lower-stage active actions for this attacker IP.
            active_actions = [a for a in active_actions if a.get("src_ip") != src_ip] + new_actions
            self.save_active_actions(active_actions)

            mode_label = "greedy (Demo Mode)" if bandit.demo_mode else ("exploring" if pick["exploring"] else "exploiting")
            dec_doc = {
                "decision_id": dec_id,
                "created_at": now_iso,
                "session_id": sess["session_id"],
                "src_ip": src_ip,
                "context": pick["context"],
                "stage": stage,
                "area": area,
                "choices": pick["choices"],
                "chosen_action": chosen,
                "exploring": pick["exploring"],
                "demo_mode": bandit.demo_mode,
                "target_sensors": target_sensors,
                "target_devices": sorted(set(target_devices)),
                "confirmed_sensors": {},
                "first_confirmed_at": None,
                "unsupported_sensors": unsupported_sensors,
                "outcome": "pending",
                "outcome_window_s": win_s,
                "reward": None,
                "score_before": pick["score_before"],
                "score_after": None,
                "score_updated": False,
                "outcome_note": f"Waiting for sensor confirmation and {win_s}s outcome window",
                "reason": f"Detected {stage} ({area.upper()}); {mode_label} chose {chosen} (est. {pick['score_before']:.2f}).",
            }
            self.save_decision(dec_doc)
            decisions.insert(0, dec_doc)

        if bandit_dirty:
            self._save_bandit(bandit)
        return decisions

    def get_adaptation_overview(self) -> dict[str, Any]:
        meta = self.get_bandit_meta()
        bandit = BanditState.from_dict(meta.get("bandit") or {})
        now_iso = utc_iso()
        active_actions = [a for a in self.list_active_actions() if str(a.get("expires_at", "")) > now_iso]
        sensors = self.list_sensors()
        reset_nonce = int(meta.get("reset_nonce", 0))
        acks = dict(meta.get("reset_acks") or {})
        reset_status = [
            {
                "sensor_id": s["sensor_id"],
                "online": bool(s.get("online")),
                "confirmed": reset_nonce == 0 or int(acks.get(s["sensor_id"], 0)) >= reset_nonce,
                "confirmed_nonce": int(acks.get(s["sensor_id"], 0)),
            }
            for s in sensors
        ]
        return {
            "demo_mode": bandit.demo_mode,
            "outcome_window_seconds": OUTCOME_WINDOW_DEMO_S if bandit.demo_mode else OUTCOME_WINDOW_NORMAL_S,
            "reset_nonce": reset_nonce,
            "last_reset_at": meta.get("last_reset_at"),
            "reset_status": reset_status,
            "active_actions": active_actions,
            "decisions": self.list_decisions(limit=50),
            "scores": scores_snapshot(bandit),
        }

    def build_simulator_targets(self) -> list[dict[str, Any]]:
        sensors = self.list_sensors()
        devices_map = {d["id"]: d for d in self.list_devices()}
        targets: list[dict[str, Any]] = []
        for sensor in sensors:
            dev_id = sensor.get("running_device") or sensor.get("desired_device")
            if not dev_id:
                continue
            meta = devices_map.get(str(dev_id), {})
            targets.append({
                "sensor_id": sensor["sensor_id"],
                "device_id": dev_id,
                "lab_ip": sensor.get("lab_ip", ""),
                "online": bool(sensor.get("online")),
                "device_status": sensor.get("device_status", "unknown"),
                "running": bool(sensor.get("running_device") == dev_id and sensor.get("device_status") == "running"),
                "model": meta.get("model", ""),
                "vendor": meta.get("vendor", ""),
                "role": meta.get("role", ""),
                "area": meta.get("area", ""),
                "ports": meta.get("services", []),
            })
        return targets

    def check_preflight_marker(self, marker: str) -> dict[str, Any]:
        targets = [t for t in self.build_simulator_targets() if t.get("device_id") and t.get("lab_ip")]
        expected = [str(t["device_id"]) for t in targets]
        events = self.list_events(limit=300)
        matched_events = [
            ev
            for ev in events
            if marker in str(ev.get("path", ""))
            or marker in str(ev.get("user_agent", ""))
            or marker in str(ev.get("details", ""))
            or marker in str(ev.get("username", ""))
        ]
        confirmed_set = {str(ev.get("device_id")) for ev in matched_events if ev.get("device_id")}
        confirmed = [d for d in expected if d in confirmed_set]
        missing = [d for d in expected if d not in confirmed_set]
        return {
            "ok": bool(expected) and len(missing) == 0,
            "marker": marker,
            "expected_devices": expected,
            "confirmed_devices": confirmed,
            "missing_devices": missing,
            "events_found": len(matched_events),
        }


class InMemoryStore(BaseStore):
    """Fast deterministic store for unit and API tests."""

    def __init__(self, devices_dir: Path = DEVICES_DIR, models_dir: Path | None = None) -> None:
        self.devices_dir = devices_dir
        self.models_dir = models_dir if models_dir is not None else Path("__inmemory_no_models__")
        self.join_codes: dict[str, dict[str, Any]] = {}
        self.sensors: dict[str, dict[str, Any]] = {}
        self.events: list[dict[str, Any]] = []
        self.dead_letters: list[dict[str, Any]] = []
        self.detections: dict[str, dict[str, Any]] = {}
        self.simulator_tokens: set[str] = set()
        self.config: dict[str, Any] = {"session_quiet_seconds": 60}
        self.bandit_meta: dict[str, Any] = {"bandit": BanditState().to_dict(), "reset_nonce": 0, "reset_acks": {}}
        self.decisions: list[dict[str, Any]] = []
        self.active_actions: list[dict[str, Any]] = []
        self.system_events: list[dict[str, Any]] = []

    def ensure_ready(self) -> None:
        return None

    def create_join_code(self, sensor_id: str, ttl_seconds: int = 900) -> dict[str, Any]:
        code = secrets.token_urlsafe(12)
        expires_at = utc_iso(utc_now() + timedelta(seconds=ttl_seconds))
        doc = {"sensor_id": sensor_id, "code_hash": hash_token(code), "expires_at": expires_at, "used": False}
        self.join_codes[doc["code_hash"]] = doc
        return {"sensor_id": sensor_id, "code": code, "expires_at": expires_at}

    def consume_join_code(self, code: str) -> str | None:
        doc = self.join_codes.get(hash_token(code))
        if not doc or doc["used"]:
            return None
        if doc["expires_at"] < utc_iso():
            return None
        doc["used"] = True
        return str(doc["sensor_id"])

    def register_sensor(self, sensor_id: str, token: str, arch: str, lab_ip: str) -> dict[str, Any]:
        existing = self.sensors.get(sensor_id, {})
        desired = existing.get("desired_device") or ("ip-camera" if sensor_id == "pi" else None)
        doc = {
            "sensor_id": sensor_id,
            "token_hash": hash_token(token),
            "arch": arch,
            "lab_ip": lab_ip,
            "lab_mac": existing.get("lab_mac", ""),
            "desired_device": desired,
            "overrides": existing.get("overrides") or {},
            "running_device": None,
            "device_status": "joining",
            "memory_total_mb": 0,
            "memory_used_mb": 0,
            "last_seen": utc_iso(),
        }
        self.sensors[sensor_id] = doc
        self.record_system_event("sensor_joined", sensor_id, f"Sensor {sensor_id} joined", {"arch": arch})
        return doc

    def authenticate_sensor(self, sensor_id: str, token: str) -> dict[str, Any] | None:
        doc = self.sensors.get(sensor_id)
        if not doc:
            return None
        if not secrets.compare_digest(doc["token_hash"], hash_token(token)):
            return None
        return doc

    def update_heartbeat(self, sensor_id: str, payload: dict[str, Any]) -> dict[str, Any] | None:
        doc = self.sensors.get(sensor_id)
        if not doc:
            return None
        prev_dev = doc.get("running_device")
        doc.update({
            "lab_ip": payload["lab_ip"],
            "lab_mac": payload.get("lab_mac", doc.get("lab_mac", "")),
            "arch": payload["arch"],
            "memory_total_mb": payload["memory_total_mb"],
            "memory_used_mb": payload["memory_used_mb"],
            "running_device": payload["running_device"],
            "device_status": payload["device_status"],
            "last_seen": utc_iso(),
        })
        if prev_dev != payload["running_device"]:
            self.record_system_event(
                "device_state", sensor_id, f"Running device changed to {payload['running_device']}"
            )
        return doc

    def assign_device(self, sensor_id: str, device_id: str | None, overrides: dict[str, Any]) -> dict[str, Any] | None:
        doc = self.sensors.get(sensor_id)
        if not doc:
            return None
        doc["desired_device"] = device_id
        doc["overrides"] = overrides
        self.clear_actions_for_sensor(sensor_id)
        self.record_system_event("device_assigned", sensor_id, f"Assigned {device_id} to {sensor_id}")
        return doc

    def update_settings(self, sensor_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        doc = self.sensors.get(sensor_id)
        if not doc:
            return None
        doc["overrides"] = apply_settings_patch(doc.get("overrides") or {}, patch)
        self.record_system_event("device_settings", sensor_id, f"Updated settings overrides on {sensor_id}")
        return doc

    def list_sensors(self) -> list[dict[str, Any]]:
        now = utc_now()
        out = []
        for doc in self.sensors.values():
            copy = {k: v for k, v in doc.items() if k != "token_hash"}
            last = datetime.fromisoformat(doc["last_seen"].replace("Z", "+00:00"))
            copy["online"] = (now - last).total_seconds() <= 15
            out.append(copy)
        return sorted(out, key=lambda x: x["sensor_id"])

    def record_system_event(self, kind: str, sensor_id: str, message: str, details: dict[str, Any] | None = None) -> None:
        self.system_events.append({
            "timestamp": utc_iso(),
            "kind": kind,
            "sensor_id": sensor_id,
            "message": message,
            "details": details or {},
        })

    def ingest_event_batch(self, sensor_id: str, docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        seen_ids = {str(e.get("event_id")) for e in self.events if e.get("event_id")}
        items: list[dict[str, Any]] = []
        for raw in docs:
            ok, doc = self.prepare_event_doc(sensor_id, raw)
            if ok:
                eid = str(doc["event_id"])
                if eid not in seen_ids:
                    self.events.append(doc)
                    seen_ids.add(eid)
                items.append({"index": {"_index": "trapsig-events-inmem", "_id": eid, "status": 201}})
            else:
                self.dead_letters.append(doc)
                items.append({"index": {"_index": "trapsig-dead-letter-inmem", "status": 201}})
        return items

    def list_events(
        self,
        *,
        limit: int = 100,
        sensor_id: str | None = None,
        device_id: str | None = None,
        src_ip: str | None = None,
        protocol: str | None = None,
        event_type: str | None = None,
    ) -> list[dict[str, Any]]:
        rows = self.events
        filters = {
            "sensor_id": sensor_id,
            "device_id": device_id,
            "src_ip": src_ip,
            "protocol": protocol,
            "event_type": event_type,
        }
        for k, val in filters.items():
            if val:
                rows = [r for r in rows if r.get(k) == val]
        return sorted(rows, key=lambda r: r.get("event_time", ""), reverse=True)[:limit]

    def get_config(self) -> dict[str, Any]:
        return dict(self.config)

    def update_config(self, patch: dict[str, Any]) -> dict[str, Any]:
        if "session_quiet_seconds" in patch:
            self.config["session_quiet_seconds"] = max(10, min(3600, int(patch["session_quiet_seconds"])))
        return dict(self.config)

    def persist_detections(self, detections: list[dict[str, Any]]) -> None:
        for det in detections:
            self.detections[str(det["detection_id"])] = det

    def list_detections(self, limit: int = 200) -> list[dict[str, Any]]:
        rows = list(self.detections.values())
        rows.sort(key=lambda d: str(d.get("detected_at", "")), reverse=True)
        return rows[:limit]

    def create_simulator_token(self) -> str:
        token = secrets.token_urlsafe(32)
        self.simulator_tokens.add(hash_token(token))
        return token

    def authenticate_simulator_token(self, token: str) -> bool:
        digest = hash_token(token)
        return any(secrets.compare_digest(saved, digest) for saved in self.simulator_tokens)

    def clear_telemetry_data(self) -> dict[str, Any]:
        cleared_events = len(self.events)
        cleared_detections = len(self.detections)
        cleared_dead = len(self.dead_letters)
        self.events.clear()
        self.detections.clear()
        self.dead_letters.clear()
        self.record_system_event("data_cleared", "central", "Cleared events, detections and dead letters")
        return {
            "cleared_events": cleared_events,
            "cleared_detections": cleared_detections,
            "cleared_dead_letters": cleared_dead,
        }

    def get_bandit_meta(self) -> dict[str, Any]:
        return dict(self.bandit_meta)

    def save_bandit_meta(self, meta: dict[str, Any]) -> None:
        self.bandit_meta = dict(meta)

    def list_decisions(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = sorted(self.decisions, key=lambda d: str(d.get("created_at", "")), reverse=True)
        return [dict(r) for r in rows[:limit]]

    def save_decision(self, doc: dict[str, Any]) -> None:
        for i, cur in enumerate(self.decisions):
            if cur.get("decision_id") == doc.get("decision_id"):
                self.decisions[i] = dict(doc)
                return
        self.decisions.append(dict(doc))

    def list_active_actions(self) -> list[dict[str, Any]]:
        return [dict(a) for a in self.active_actions]

    def save_active_actions(self, actions: list[dict[str, Any]]) -> None:
        self.active_actions = [dict(a) for a in actions]


class ElasticsearchStore(BaseStore):
    """Production store using Elasticsearch 8.19 as the sole central database."""

    def __init__(self, es_url: str, devices_dir: Path = DEVICES_DIR, models_dir: Path | None = None) -> None:
        self.es = Elasticsearch(es_url, request_timeout=30)
        self.devices_dir = devices_dir
        self.models_dir = models_dir
        self._persisted_det_sigs: dict[str, tuple[Any, ...]] = {}
        self._det_lock = threading.Lock()
        self._adapt_lock = threading.Lock()
        self._det_cache_ts: float = 0.0
        self._det_cache_val: tuple[list[dict[str, Any]], list[dict[str, Any]]] | None = None
        self._adapt_last_ts: float = 0.0
        self._adapt_cache_val: list[dict[str, Any]] = []

    def evaluate_detections(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        with self._det_lock:
            now_m = time.monotonic()
            if self._det_cache_val is not None and (now_m - self._det_cache_ts) < 2.5:
                return self._det_cache_val
            val = super().evaluate_detections()
            self._det_cache_val = val
            self._det_cache_ts = time.monotonic()
            return val

    def evaluate_adaptations(self) -> list[dict[str, Any]]:
        with self._adapt_lock:
            now_m = time.monotonic()
            if self._adapt_cache_val and (now_m - self._adapt_last_ts) < 2.5:
                return self._adapt_cache_val
            res = super().evaluate_adaptations()
            self._adapt_cache_val = res
            self._adapt_last_ts = time.monotonic()
            return res

    def is_ready(self) -> bool:
        try:
            return bool(self.es.ping())
        except Exception:
            return False

    def ensure_ready(self) -> None:
        template_body = {
            "index_patterns": ["trapsig-events-*"],
            "template": {
                "mappings": {
                    "properties": {
                        "@timestamp": {"type": "date"},
                        "event_time": {"type": "date"},
                        "received_time": {"type": "date"},
                        "schema_version": {"type": "keyword"},
                        "event_id": {"type": "keyword"},
                        "sensor_id": {"type": "keyword"},
                        "device_id": {"type": "keyword"},
                        "device_ip": {"type": "ip"},
                        "src_ip": {"type": "ip"},
                        "src_port": {"type": "integer"},
                        "dst_port": {"type": "integer"},
                        "transport": {"type": "keyword"},
                        "protocol": {"type": "keyword"},
                        "connection_id": {"type": "keyword"},
                        "event_type": {"type": "keyword"},
                        "outcome": {"type": "keyword"},
                        "username": {"type": "keyword"},
                        "password": {"type": "keyword"},
                        "method": {"type": "keyword"},
                        "path": {"type": "keyword"},
                        "user_agent": {"type": "text"},
                    }
                }
            },
        }
        self.es.indices.put_index_template(name="trapsig-events-template", body=template_body)
        for idx in (SENSORS_INDEX, JOIN_CODES_INDEX):
            if not self.es.indices.exists(index=idx):
                self.es.indices.create(index=idx)

    def create_join_code(self, sensor_id: str, ttl_seconds: int = 900) -> dict[str, Any]:
        code = secrets.token_urlsafe(12)
        code_hash = hash_token(code)
        expires_at = utc_iso(utc_now() + timedelta(seconds=ttl_seconds))
        self.es.index(
            index=JOIN_CODES_INDEX,
            id=code_hash,
            document={"sensor_id": sensor_id, "code_hash": code_hash, "expires_at": expires_at, "used": False},
            refresh="wait_for",
        )
        return {"sensor_id": sensor_id, "code": code, "expires_at": expires_at}

    def consume_join_code(self, code: str) -> str | None:
        code_hash = hash_token(code)
        try:
            resp = self.es.get(index=JOIN_CODES_INDEX, id=code_hash)
        except Exception:
            return None
        doc = resp["_source"]
        if doc.get("used") or doc.get("expires_at", "") < utc_iso():
            return None
        self.es.update(index=JOIN_CODES_INDEX, id=code_hash, doc={"used": True}, refresh="wait_for")
        return str(doc["sensor_id"])

    def register_sensor(self, sensor_id: str, token: str, arch: str, lab_ip: str) -> dict[str, Any]:
        existing: dict[str, Any] = {}
        try:
            existing = self.es.get(index=SENSORS_INDEX, id=sensor_id)["_source"]
        except Exception:
            pass
        desired = existing.get("desired_device") or ("ip-camera" if sensor_id == "pi" else None)
        doc = {
            "sensor_id": sensor_id,
            "token_hash": hash_token(token),
            "arch": arch,
            "lab_ip": lab_ip,
            "lab_mac": existing.get("lab_mac", ""),
            "desired_device": desired,
            "overrides": existing.get("overrides") or {},
            "running_device": None,
            "device_status": "joining",
            "memory_total_mb": 0,
            "memory_used_mb": 0,
            "last_seen": utc_iso(),
        }
        self.es.index(index=SENSORS_INDEX, id=sensor_id, document=doc, refresh="wait_for")
        self.record_system_event("sensor_joined", sensor_id, f"Sensor {sensor_id} joined", {"arch": arch})
        return doc

    def authenticate_sensor(self, sensor_id: str, token: str) -> dict[str, Any] | None:
        try:
            doc = self.es.get(index=SENSORS_INDEX, id=sensor_id)["_source"]
        except Exception:
            return None
        if not secrets.compare_digest(str(doc.get("token_hash", "")), hash_token(token)):
            return None
        return doc

    def update_heartbeat(self, sensor_id: str, payload: dict[str, Any]) -> dict[str, Any] | None:
        try:
            doc = self.es.get(index=SENSORS_INDEX, id=sensor_id)["_source"]
        except Exception:
            return None
        prev_dev = doc.get("running_device")
        updates = {
            "lab_ip": payload["lab_ip"],
            "lab_mac": payload.get("lab_mac", doc.get("lab_mac", "")),
            "arch": payload["arch"],
            "memory_total_mb": payload["memory_total_mb"],
            "memory_used_mb": payload["memory_used_mb"],
            "running_device": payload["running_device"],
            "device_status": payload["device_status"],
            "last_seen": utc_iso(),
        }
        self.es.update(index=SENSORS_INDEX, id=sensor_id, doc=updates)
        doc.update(updates)
        if prev_dev != payload["running_device"]:
            self.record_system_event(
                "device_state", sensor_id, f"Running device changed to {payload['running_device']}"
            )
        return doc

    def assign_device(self, sensor_id: str, device_id: str | None, overrides: dict[str, Any]) -> dict[str, Any] | None:
        try:
            doc = self.es.get(index=SENSORS_INDEX, id=sensor_id)["_source"]
        except Exception:
            return None
        self.es.update(
            index=SENSORS_INDEX,
            id=sensor_id,
            doc={"desired_device": device_id, "overrides": overrides},
            refresh="wait_for",
        )
        doc["desired_device"] = device_id
        doc["overrides"] = overrides
        self.clear_actions_for_sensor(sensor_id)
        self.record_system_event("device_assigned", sensor_id, f"Assigned {device_id} to {sensor_id}")
        return doc

    def update_settings(self, sensor_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        try:
            doc = self.es.get(index=SENSORS_INDEX, id=sensor_id)["_source"]
        except Exception:
            return None
        merged = apply_settings_patch(doc.get("overrides") or {}, patch)
        self.es.update(
            index=SENSORS_INDEX,
            id=sensor_id,
            doc={"overrides": merged},
            refresh="wait_for",
        )
        doc["overrides"] = merged
        self.record_system_event("device_settings", sensor_id, f"Updated settings overrides on {sensor_id}")
        return doc

    def list_sensors(self) -> list[dict[str, Any]]:
        try:
            resp = self.es.search(index=SENSORS_INDEX, query={"match_all": {}}, size=20)
        except Exception:
            return []
        now = utc_now()
        out = []
        for hit in resp["hits"]["hits"]:
            doc = hit["_source"]
            copy = {k: v for k, v in doc.items() if k != "token_hash"}
            last = datetime.fromisoformat(doc["last_seen"].replace("Z", "+00:00"))
            copy["online"] = (now - last).total_seconds() <= 15
            out.append(copy)
        return sorted(out, key=lambda x: x["sensor_id"])

    def record_system_event(self, kind: str, sensor_id: str, message: str, details: dict[str, Any] | None = None) -> None:
        idx = f"{SYSTEM_INDEX_PREFIX}-{utc_now().strftime('%Y.%m.%d')}"
        self.es.index(
            index=idx,
            document={
                "@timestamp": utc_iso(),
                "kind": kind,
                "sensor_id": sensor_id,
                "message": message,
                "details": details or {},
            },
        )

    def ingest_event_batch(self, sensor_id: str, docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not docs:
            return []
        day = utc_now().strftime("%Y.%m.%d")
        ops: list[dict[str, Any]] = []
        for raw in docs:
            ok, doc = self.prepare_event_doc(sensor_id, raw)
            if ok:
                ops.append({"index": {"_index": f"trapsig-events-{day}", "_id": str(doc["event_id"])}})
                ops.append(doc)
            else:
                ops.append({"index": {"_index": f"{DEAD_LETTER_PREFIX}-{day}"}})
                ops.append(doc)
        resp = self.es.bulk(operations=ops)
        return list(resp.get("items", []))

    def list_events(
        self,
        *,
        limit: int = 100,
        sensor_id: str | None = None,
        device_id: str | None = None,
        src_ip: str | None = None,
        protocol: str | None = None,
        event_type: str | None = None,
    ) -> list[dict[str, Any]]:
        filters: list[dict[str, Any]] = []
        for key, val in (
            ("sensor_id", sensor_id),
            ("device_id", device_id),
            ("src_ip", src_ip),
            ("protocol", protocol),
            ("event_type", event_type),
        ):
            if val:
                filters.append({"term": {key: val}})
        query = {"bool": {"filter": filters}} if filters else {"match_all": {}}
        try:
            resp = self.es.search(
                index=EVENTS_INDEX_PATTERN,
                query=query,
                size=min(limit, 500),
                sort=[{"received_time": {"order": "desc", "unmapped_type": "date"}}, {"event_time": {"order": "desc"}}],
            )
            return [hit["_source"] for hit in resp["hits"]["hits"]]
        except Exception:
            return []

    def get_config(self) -> dict[str, Any]:
        try:
            doc = self.es.get(index=CONFIG_INDEX, id="detection")["_source"]
            return {"session_quiet_seconds": int(doc.get("session_quiet_seconds", 60))}
        except Exception:
            return {"session_quiet_seconds": 60}

    def update_config(self, patch: dict[str, Any]) -> dict[str, Any]:
        cfg = self.get_config()
        if "session_quiet_seconds" in patch:
            cfg["session_quiet_seconds"] = max(10, min(3600, int(patch["session_quiet_seconds"])))
        self.es.index(index=CONFIG_INDEX, id="detection", document=cfg, refresh="wait_for")
        self._det_cache_val = None
        return cfg

    def persist_detections(self, detections: list[dict[str, Any]]) -> None:
        if not detections:
            return
        day = utc_now().strftime("%Y.%m.%d")
        ops: list[dict[str, Any]] = []
        pending_sigs: dict[str, tuple[Any, ...]] = {}
        for det in detections:
            did = str(det["detection_id"])
            sig = (
                det.get("matched_event_count"),
                tuple(det.get("engines") or []),
                det.get("severity"),
                det.get("session_status"),
            )
            if self._persisted_det_sigs.get(did) == sig:
                continue
            pending_sigs[did] = sig
            ops.append({"index": {"_index": f"{DETECTIONS_INDEX_PREFIX}-{day}", "_id": did}})
            ops.append(det)
        if not ops:
            return
        self.es.bulk(operations=ops, refresh="wait_for")
        self._persisted_det_sigs.update(pending_sigs)

    def list_detections(self, limit: int = 200) -> list[dict[str, Any]]:
        try:
            resp = self.es.search(
                index=DETECTIONS_INDEX_PATTERN,
                query={"match_all": {}},
                size=min(limit, 500),
                sort=[{"detected_at": {"order": "desc", "unmapped_type": "date"}}],
            )
            return [hit["_source"] for hit in resp["hits"]["hits"]]
        except Exception:
            return []

    def create_simulator_token(self) -> str:
        token = secrets.token_urlsafe(32)
        digest = hash_token(token)
        self.es.index(
            index=SIMULATOR_TOKENS_INDEX,
            id=digest,
            document={"token_hash": digest, "created_at": utc_iso()},
            refresh="wait_for",
        )
        return token

    def authenticate_simulator_token(self, token: str) -> bool:
        digest = hash_token(token)
        try:
            doc = self.es.get(index=SIMULATOR_TOKENS_INDEX, id=digest)["_source"]
            return secrets.compare_digest(str(doc.get("token_hash", "")), digest)
        except Exception:
            return False

    def clear_telemetry_data(self) -> dict[str, Any]:
        for pattern in (EVENTS_INDEX_PATTERN, DETECTIONS_INDEX_PATTERN, f"{DEAD_LETTER_PREFIX}-*"):
            try:
                self.es.indices.delete(
                    index=pattern,
                    allow_no_indices=True,
                    ignore_unavailable=True,
                )
            except Exception:
                pass
        self._persisted_det_sigs.clear()
        self._det_cache_val = None
        self._adapt_last_ts = 0.0
        self.record_system_event("data_cleared", "central", "Cleared events, detections and dead letters")
        return {"status": "cleared"}

    def get_bandit_meta(self) -> dict[str, Any]:
        try:
            return dict(self.es.get(index=ADAPT_STATE_INDEX, id="state")["_source"])
        except Exception:
            return {"bandit": BanditState().to_dict(), "reset_nonce": 0, "reset_acks": {}}

    def save_bandit_meta(self, meta: dict[str, Any]) -> None:
        self.es.index(index=ADAPT_STATE_INDEX, id="state", document=meta, refresh="wait_for")

    def list_decisions(self, limit: int = 100) -> list[dict[str, Any]]:
        try:
            resp = self.es.search(
                index=DECISIONS_INDEX,
                query={"match_all": {}},
                size=min(limit, 500),
                sort=[{"created_at": {"order": "desc", "unmapped_type": "date"}}],
            )
            return [hit["_source"] for hit in resp["hits"]["hits"]]
        except Exception:
            return []

    def save_decision(self, doc: dict[str, Any]) -> None:
        self.es.index(index=DECISIONS_INDEX, id=str(doc["decision_id"]), document=doc, refresh="wait_for")

    def list_active_actions(self) -> list[dict[str, Any]]:
        try:
            doc = self.es.get(index=ACTIVE_ACTIONS_INDEX, id="current")["_source"]
            return list(doc.get("actions") or [])
        except Exception:
            return []

    def save_active_actions(self, actions: list[dict[str, Any]]) -> None:
        self.es.index(index=ACTIVE_ACTIONS_INDEX, id="current", document={"actions": actions}, refresh="wait_for")
