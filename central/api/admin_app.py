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
from models import AssignDeviceRequest, JoinCodeCreateRequest, JoinCodeResponse, SensorSettingsRequest
from store import BaseStore, DEMO_SET, ElasticsearchStore, check_device_compatibility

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
        yield

    app = FastAPI(title="TRAPSIG Admin API", version="1.0.0", lifespan=lifespan)

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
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

    return app


app = create_admin_app()
