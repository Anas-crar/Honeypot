"""Storage abstraction backed by Elasticsearch (with in-memory store for tests)."""

from __future__ import annotations

import hashlib
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import yaml
from elasticsearch import Elasticsearch

_DEFAULT_DEV_DIR = Path("/opt/trapsig/devices")
if not _DEFAULT_DEV_DIR.exists() and len(Path(__file__).resolve().parents) > 2:
    _DEFAULT_DEV_DIR = Path(__file__).resolve().parents[2] / "devices"
DEVICES_DIR = Path(os.environ.get("TRAPSIG_DEVICES_DIR", str(_DEFAULT_DEV_DIR)))
EVENTS_INDEX_PATTERN = "trapsig-events-*"
SENSORS_INDEX = "trapsig-sensors"
JOIN_CODES_INDEX = "trapsig-join-codes"
SYSTEM_INDEX_PREFIX = "trapsig-system"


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
                "services": cfg.get("services", []),
                "requirements": cfg.get("requirements", {}),
            })
        return devices

    def record_system_event(self, kind: str, sensor_id: str, message: str, details: dict[str, Any] | None = None) -> None:
        raise NotImplementedError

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


class InMemoryStore(BaseStore):
    """Fast deterministic store for unit and API tests."""

    def __init__(self, devices_dir: Path = DEVICES_DIR) -> None:
        self.devices_dir = devices_dir
        self.join_codes: dict[str, dict[str, Any]] = {}
        self.sensors: dict[str, dict[str, Any]] = {}
        self.events: list[dict[str, Any]] = []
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


class ElasticsearchStore(BaseStore):
    """Production store using Elasticsearch 8.19 as the sole central database."""

    def __init__(self, es_url: str, devices_dir: Path = DEVICES_DIR) -> None:
        self.es = Elasticsearch(es_url)
        self.devices_dir = devices_dir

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
