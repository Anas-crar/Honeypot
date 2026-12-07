"""Host-Only Admin & Dashboard API (never exposed on the lab adapter)."""

from __future__ import annotations

import asyncio
import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import StreamingResponse

from certs import ensure_ca_and_server_cert
from detection import engine_status_summary
from models import (
    AdaptationConfigRequest,
    AssignDeviceRequest,
    ConfigUpdateRequest,
    JoinCodeCreateRequest,
    JoinCodeResponse,
    SensorSettingsRequest,
    SimulatorPackRequest,
)
from store import BaseStore, DEMO_SET, ElasticsearchStore, check_device_compatibility, utc_iso

CERTS_DIR = Path(os.environ.get("TRAPSIG_CERTS_DIR", "/data/certs"))
LAB_IP_FILE = Path(os.environ.get("TRAPSIG_LAB_IP_FILE", "/data/central_lab_ip"))
ES_URL = os.environ.get("TRAPSIG_ES_URL", "http://elasticsearch:9200")


def read_central_lab_ip(override: str | None = None) -> str:
    if override:
        return override.strip()
    if LAB_IP_FILE.exists():
        val = LAB_IP_FILE.read_text(encoding="utf-8").strip()
        if val:
            return val
    return os.environ.get("TRAPSIG_CENTRAL_LAB_IP", "127.0.0.1")


def build_join_command(central_ip: str, code: str, fingerprint: str) -> str:
    """Build a one-line join command that verifies Central's TLS fingerprint before running sudo."""
    py = (
        "import hashlib,ssl,tempfile,subprocess,urllib.request;"
        f"fp='{fingerprint}';ip='{central_ip}';"
        "ctx=ssl._create_unverified_context();"
        "c=ssl.create_connection((ip,8443),timeout=5);"
        "s=ctx.wrap_socket(c,server_hostname='central.trapsig.internal');"
        "got=hashlib.sha256(s.getpeercert(True)).hexdigest();"
        "s.close();"
        "assert got==fp, f'Central fingerprint mismatch: {got}';"
        "req=urllib.request.Request(f'https://{ip}:8443/install/join.sh');"
        "script=urllib.request.urlopen(req,context=ctx,timeout=10).read();"
        "f=tempfile.NamedTemporaryFile(delete=False,suffix='.sh');"
        "f.write(script);f.close();"
        f"subprocess.run(['sudo','bash',f.name,'--central',ip,'--code','{code}','--fingerprint',fp],check=True)"
    )
    return f'python3 -c "{py}"'


def create_admin_app(store: BaseStore | None = None, certs_dir: Path | None = None) -> FastAPI:
    active_certs = certs_dir or CERTS_DIR
    active_store = store or ElasticsearchStore(ES_URL)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        ensure_ca_and_server_cert(active_certs, [read_central_lab_ip()])
        active_store.ensure_ready()

        async def _detector_loop() -> None:
            while True:
                try:
                    await asyncio.to_thread(active_store.evaluate_detections)
                    await asyncio.to_thread(active_store.evaluate_adaptations)
                except Exception:
                    pass
                await asyncio.sleep(3)

        task = asyncio.create_task(_detector_loop())
        try:
            yield
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    app = FastAPI(title="TRAPSIG Admin API", version="1.0.0", lifespan=lifespan)

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "elasticsearch_ready": active_store.is_ready(),
            "central_lab_ip": read_central_lab_ip(),
            "host_only_ip": "192.168.56.10",
        }

    @app.get("/api/events")
    def list_events(
        limit: int = Query(default=100, ge=1, le=500),
        sensor_id: str | None = None,
        device_id: str | None = None,
        src_ip: str | None = None,
        protocol: str | None = None,
        event_type: str | None = None,
    ) -> dict[str, Any]:
        events = active_store.list_events(
            limit=limit,
            sensor_id=sensor_id,
            device_id=device_id,
            src_ip=src_ip,
            protocol=protocol,
            event_type=event_type,
        )
        return {"events": events}

    @app.get("/api/events/stream")
    async def stream_events() -> StreamingResponse:
        async def gen():
            seen: set[str] = set()
            while True:
                events = active_store.list_events(limit=50)
                for ev in reversed(events):
                    eid = str(ev.get("event_id", ""))
                    if eid and eid not in seen:
                        seen.add(eid)
                        if len(seen) > 2000:
                            seen.clear()
                        yield f"data: {json.dumps(ev)}\n\n"
                await asyncio.sleep(1.0)

        return StreamingResponse(gen(), media_type="text/event-stream")

    @app.get("/api/devices")
    def list_devices() -> dict[str, Any]:
        return {"devices": active_store.list_devices()}

    @app.get("/api/sensors")
    def list_sensors() -> dict[str, Any]:
        return {"sensors": active_store.list_sensors()}

    @app.post("/api/join-codes", response_model=JoinCodeResponse)
    def create_join_code(body: JoinCodeCreateRequest) -> JoinCodeResponse:
        cert_info = ensure_ca_and_server_cert(active_certs, [read_central_lab_ip(body.central_lab_ip)])
        created = active_store.create_join_code(body.sensor_id)
        lab_ip = read_central_lab_ip(body.central_lab_ip)
        fp = cert_info["srv_fingerprint"]
        return JoinCodeResponse(
            sensor_id=created["sensor_id"],
            code=created["code"],
            expires_at=created["expires_at"],
            central_lab_ip=lab_ip,
            fingerprint=fp,
            join_command=build_join_command(lab_ip, created["code"], fp),
        )

    @app.post("/api/sensors/{sensor_id}/assign")
    def assign_device(sensor_id: str, body: AssignDeviceRequest) -> dict[str, Any]:
        if body.device_id is not None:
            devs = {d["id"]: d for d in active_store.list_devices()}
            if body.device_id not in devs:
                raise HTTPException(status_code=400, detail="Unknown device_id")
            sensor_map = {s["sensor_id"]: s for s in active_store.list_sensors()}
            if sensor_id in sensor_map:
                reason = check_device_compatibility(sensor_map[sensor_id], devs[body.device_id])
                if reason:
                    raise HTTPException(status_code=400, detail=reason)
        updated = active_store.assign_device(sensor_id, body.device_id, body.overrides)
        if updated is None:
            raise HTTPException(status_code=404, detail="Sensor not found")
        return {"sensor_id": sensor_id, "desired_device": updated.get("desired_device")}

    @app.post("/api/demo-set")
    def apply_demo_set() -> dict[str, Any]:
        sensors = {s["sensor_id"]: s for s in active_store.list_sensors()}
        devs = {d["id"]: d for d in active_store.list_devices()}
        assigned: dict[str, str] = {}
        skipped: dict[str, str] = {}
        for slot, dev_id in DEMO_SET.items():
            if slot not in sensors:
                skipped[slot] = "Sensor not joined"
                continue
            if dev_id not in devs:
                skipped[slot] = f"Device {dev_id} not available"
                continue
            reason = check_device_compatibility(sensors[slot], devs[dev_id])
            if reason:
                skipped[slot] = reason
                continue
            active_store.assign_device(slot, dev_id, sensors[slot].get("overrides") or {})
            assigned[slot] = dev_id
        return {"assigned": assigned, "skipped": skipped}

    @app.post("/api/sensors/{sensor_id}/settings")
    def update_sensor_settings(sensor_id: str, body: SensorSettingsRequest) -> dict[str, Any]:
        updated = active_store.update_settings(sensor_id, body.model_dump())
        if updated is None:
            raise HTTPException(status_code=404, detail="Sensor not found")
        return {
            "sensor_id": sensor_id,
            "desired_device": updated.get("desired_device"),
            "overrides": updated.get("overrides", {}),
            "effective_settings": active_store.effective_settings(updated),
        }

    @app.get("/api/sessions")
    def list_sessions() -> dict[str, Any]:
        sessions = active_store.list_sessions()
        return {
            "sessions": sessions,
            "engines": engine_status_summary(active_store.models_dir),
            "rule_count": len(active_store.get_rules()),
        }

    @app.get("/api/sessions/{session_id}")
    def get_session(session_id: str) -> dict[str, Any]:
        detail = active_store.get_session_detail(session_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="Session not found")
        detail["engines"] = engine_status_summary(active_store.models_dir)
        return detail

    @app.get("/api/detections")
    def list_detections(limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
        _, detections = active_store.evaluate_detections()
        return {
            "detections": detections[:limit],
            "total": len(detections),
            "engines": engine_status_summary(active_store.models_dir),
            "rule_count": len(active_store.get_rules()),
        }

    @app.get("/api/detection/status")
    def detection_status() -> dict[str, Any]:
        rules = active_store.get_rules()
        return {
            "engines": engine_status_summary(active_store.models_dir),
            "rule_count": len(rules),
            "rules": [
                {
                    "id": r.id,
                    "name": r.name,
                    "description": r.description,
                    "severity": r.severity,
                    "stage": r.stage,
                    "mitre_id": r.mitre_id,
                    "mitre_name": r.mitre_name,
                }
                for r in rules
            ],
            "config": active_store.get_config(),
        }

    @app.get("/api/config")
    def get_config() -> dict[str, Any]:
        return active_store.get_config()

    @app.post("/api/config")
    def update_config(body: ConfigUpdateRequest) -> dict[str, Any]:
        return active_store.update_config(body.model_dump())

    @app.post("/api/data/clear")
    def clear_data() -> dict[str, Any]:
        return active_store.clear_telemetry_data()

    @app.get("/api/adaptation")
    def get_adaptation() -> dict[str, Any]:
        active_store.evaluate_adaptations()
        return active_store.get_adaptation_overview()

    @app.post("/api/adaptation/config")
    def update_adaptation_config(body: AdaptationConfigRequest) -> dict[str, Any]:
        return active_store.set_demo_mode(body.demo_mode)

    @app.post("/api/adaptation/reset")
    def reset_adaptation() -> dict[str, Any]:
        return active_store.reset_adaptation_scores()

    @app.post("/api/simulator/pack")
    def generate_simulator_pack(body: SimulatorPackRequest | None = None) -> dict[str, Any]:
        lab_ip = read_central_lab_ip(body.central_lab_ip if body else None)
        cert_info = ensure_ca_and_server_cert(active_certs, [lab_ip])
        token = active_store.create_simulator_token()
        return {
            "schema_version": "1.0",
            "central_lab_ip": lab_ip,
            "sensor_api_port": 8443,
            "central_url": f"https://{lab_ip}:8443",
            "tls_fingerprint": cert_info["srv_fingerprint"],
            "token": token,
            "generated_at": utc_iso(),
            "targets": active_store.build_simulator_targets(),
        }

    return app


app = create_admin_app()
