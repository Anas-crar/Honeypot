"""TLS Sensor API (reachable on Host-Only and Lab adapters; rejects unauthenticated requests)."""

from __future__ import annotations

import io
import os
import re
import secrets
import tarfile
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import PlainTextResponse, Response

from certs import ensure_ca_and_server_cert, issue_client_cert
from models import (
    SensorHeartbeatRequest,
    SensorHeartbeatResponse,
    SensorJoinRequest,
    SensorJoinResponse,
)
from store import BaseStore, ElasticsearchStore

CERTS_DIR = Path(os.environ.get("TRAPSIG_CERTS_DIR", "/data/certs"))
LAB_IP_FILE = Path(os.environ.get("TRAPSIG_LAB_IP_FILE", "/data/central_lab_ip"))
INSTALL_DIR = Path(os.environ.get("TRAPSIG_INSTALL_DIR", "/opt/trapsig/install/sensor"))
SENSOR_FILES_DIR = Path(os.environ.get("TRAPSIG_SENSOR_FILES_DIR", "/opt/trapsig/sensor"))
ES_URL = os.environ.get("TRAPSIG_ES_URL", "http://elasticsearch:9200")


def _extract_bearer(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing bearer token")
    return authorization.removeprefix("Bearer ").strip()


def _read_lab_ip() -> str:
    if LAB_IP_FILE.exists():
        val = LAB_IP_FILE.read_text(encoding="utf-8").strip()
        if val:
            return val
    return os.environ.get("TRAPSIG_CENTRAL_LAB_IP", "127.0.0.1")


def create_sensor_app(
    store: BaseStore | None = None,
    certs_dir: Path | None = None,
    install_dir: Path | None = None,
    sensor_files_dir: Path | None = None,
) -> FastAPI:
    active_certs = certs_dir or CERTS_DIR
    active_store = store or ElasticsearchStore(ES_URL)
    active_install = install_dir or INSTALL_DIR
    active_sensor_files = sensor_files_dir or SENSOR_FILES_DIR

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        ensure_ca_and_server_cert(active_certs, [_read_lab_ip()])
        active_store.ensure_ready()
        yield

    app = FastAPI(title="TRAPSIG Sensor API", version="1.0.0", lifespan=lifespan)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/install/join.sh", response_class=PlainTextResponse)
    def get_join_script() -> str:
        path = active_install / "join.sh"
        if not path.exists():
            raise HTTPException(status_code=404, detail="join.sh not found")
        return path.read_text(encoding="utf-8")

    @app.get("/install/sensor/{filename}", response_class=PlainTextResponse)
    def get_sensor_file(filename: str) -> str:
        if filename not in ("agent.py", "filebeat.yml", "trapsig-sensor.service", "doctor.sh"):
            raise HTTPException(status_code=404, detail="File not allowed")
        path = active_sensor_files / filename
        if not path.exists():
            raise HTTPException(status_code=404, detail="File missing")
        return path.read_text(encoding="utf-8")

    @app.get("/install/devices/{device_id}.tar.gz")
    def get_device_bundle(device_id: str) -> Response:
        if not re.fullmatch(r"[a-z0-9-]+", device_id):
            raise HTTPException(status_code=400, detail="Invalid device_id")
        dev_dir = active_store.devices_dir / device_id
        if not (dev_dir / "device.yaml").exists():
            raise HTTPException(status_code=404, detail="Device not found")
        buf = io.BytesIO()
        shared_dir = active_store.devices_dir / "_shared"
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for item in dev_dir.rglob("*"):
                if "__pycache__" in item.parts or item.suffix == ".pyc":
                    continue
                tar.add(item, arcname=item.relative_to(dev_dir))
            if shared_dir.is_dir():
                for item in shared_dir.rglob("*"):
                    if "__pycache__" in item.parts or "tests" in item.parts or item.suffix == ".pyc":
                        continue
                    tar.add(item, arcname=Path("_shared") / item.relative_to(shared_dir))
        return Response(content=buf.getvalue(), media_type="application/gzip")

    @app.post("/api/sensors/join", response_model=SensorJoinResponse)
    def join_sensor(body: SensorJoinRequest) -> SensorJoinResponse:
        sensor_id = active_store.consume_join_code(body.code)
        if not sensor_id:
            raise HTTPException(status_code=401, detail="Invalid or expired join code")
        token = secrets.token_urlsafe(32)
        active_store.register_sensor(sensor_id, token, body.arch, body.lab_ip)
        cert_info = ensure_ca_and_server_cert(active_certs, [_read_lab_ip()])
        cli_crt, cli_key = issue_client_cert(active_certs, sensor_id)
        return SensorJoinResponse(
            sensor_id=sensor_id,
            token=token,
            ca_crt=cert_info["ca_pem"],
            client_crt=cli_crt,
            client_key=cli_key,
            logstash_host="central.trapsig.internal",
            logstash_port=5044,
        )

    @app.post("/api/sensors/heartbeat", response_model=SensorHeartbeatResponse)
    def heartbeat(
        body: SensorHeartbeatRequest,
        authorization: str | None = Header(default=None),
    ) -> SensorHeartbeatResponse:
        token = _extract_bearer(authorization)
        if active_store.authenticate_sensor(body.sensor_id, token) is None:
            raise HTTPException(status_code=401, detail="Invalid sensor credentials")
        updated = active_store.update_heartbeat(body.sensor_id, body.model_dump())
        if updated is None:
            raise HTTPException(status_code=401, detail="Sensor not registered")
        return SensorHeartbeatResponse(
            desired_device=updated.get("desired_device"),
            settings=active_store.effective_settings(updated),
        )

    return app


app = create_sensor_app()
