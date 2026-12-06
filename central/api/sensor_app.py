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

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response

from certs import ensure_ca_and_server_cert, issue_client_cert
from models import (
    SensorHeartbeatRequest,
    SensorHeartbeatResponse,
    SensorJoinRequest,
    SensorJoinResponse,
    SimulatorPreflightRequest,
)
from store import BaseStore, ElasticsearchStore, utc_iso

CERTS_DIR = Path(os.environ.get("TRAPSIG_CERTS_DIR", "/data/certs"))
LAB_IP_FILE = Path(os.environ.get("TRAPSIG_LAB_IP_FILE", "/data/central_lab_ip"))
INSTALL_DIR = Path(os.environ.get("TRAPSIG_INSTALL_DIR", "/opt/trapsig/install/sensor"))
SENSOR_FILES_DIR = Path(os.environ.get("TRAPSIG_SENSOR_FILES_DIR", "/opt/trapsig/sensor"))
ES_URL = os.environ.get("TRAPSIG_ES_URL", "http://elasticsearch:9200")


def _extract_bearer(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing bearer token")
    return authorization.removeprefix("Bearer ").strip()


def _authenticate_ingest(store: BaseStore, authorization: str | None) -> str:
    creds = _extract_bearer(authorization)
    sensor_id, sep, token = creds.partition(":")
    if not sep or store.authenticate_sensor(sensor_id, token) is None:
        raise HTTPException(status_code=401, detail="Invalid sensor ingest credentials")
    return sensor_id


def _authenticate_simulator(store: BaseStore, authorization: str | None) -> None:
    token = _extract_bearer(authorization)
    if not store.authenticate_simulator_token(token):
        raise HTTPException(status_code=401, detail="Invalid simulator token")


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

    @app.get("/")
    def elastic_info(authorization: str | None = Header(default=None)) -> JSONResponse:
        _authenticate_ingest(active_store, authorization)
        return JSONResponse(
            content={
                "name": "trapsig-sensor-ingest",
                "cluster_name": "trapsig",
                "cluster_uuid": "trapsig-cluster",
                "version": {
                    "number": "8.19.26",
                    "build_flavor": "default",
                    "build_type": "deb",
                    "build_hash": "trapsig",
                    "build_snapshot": False,
                    "lucene_version": "9.12.2",
                    "minimum_wire_compatibility_version": "7.17.0",
                    "minimum_index_compatibility_version": "7.0.0",
                },
                "tagline": "You Know, for Search",
            },
            headers={"X-Elastic-Product": "Elasticsearch"},
        )

    @app.get("/_license")
    def elastic_license(authorization: str | None = Header(default=None)) -> JSONResponse:
        _authenticate_ingest(active_store, authorization)
        return JSONResponse(
            content={
                "license": {
                    "status": "active",
                    "uid": "trapsig-basic-license",
                    "type": "basic",
                    "issue_date": "2026-01-01T00:00:00.000Z",
                    "issue_date_in_millis": 1767225600000,
                    "max_nodes": 1,
                    "issued_to": "trapsig",
                    "issuer": "elasticsearch",
                }
            },
            headers={"X-Elastic-Product": "Elasticsearch"},
        )

    @app.post("/_bulk")
    @app.post("/_bulk/")
    async def elastic_bulk_ingest(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> JSONResponse:
        import json as _json

        sensor_id = _authenticate_ingest(active_store, authorization)
        raw_body = (await request.body()).decode("utf-8", errors="replace")
        lines = [ln for ln in raw_body.splitlines() if ln.strip()]
        docs: list[dict[str, Any]] = []
        idx = 0
        while idx < len(lines):
            try:
                header_obj = _json.loads(lines[idx])
            except Exception:
                docs.append({"error": "malformed_bulk_header", "raw": lines[idx][:256]})
                idx += 1
                continue
            if not isinstance(header_obj, dict) or not any(k in header_obj for k in ("index", "create", "update", "delete")):
                docs.append(header_obj if isinstance(header_obj, dict) else {"error": "unexpected_doc"})
                idx += 1
                continue
            if idx + 1 >= len(lines):
                break
            try:
                doc_obj = _json.loads(lines[idx + 1])
                if isinstance(doc_obj, dict):
                    docs.append(doc_obj)
                else:
                    docs.append({"error": "non_object_doc"})
            except Exception:
                docs.append({"error": "malformed_event_json", "raw": lines[idx + 1][:256]})
            idx += 2

        items = active_store.ingest_event_batch(sensor_id, docs)
        return JSONResponse(
            content={"took": 1, "errors": False, "items": items},
            headers={"X-Elastic-Product": "Elasticsearch"},
        )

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
        active_store.record_sensor_confirmations(
            body.sensor_id,
            body.applied_action_ids,
            body.unsupported_action_ids,
            body.confirmed_reset_nonce,
        )
        try:
            active_store.evaluate_adaptations()
        except Exception:
            pass
        actions, reset_nonce = active_store.active_actions_for_sensor(body.sensor_id)
        return SensorHeartbeatResponse(
            desired_device=updated.get("desired_device"),
            settings=active_store.effective_settings(updated),
            active_actions=actions,
            reset_nonce=reset_nonce,
        )

    @app.get("/api/simulator/targets")
    def simulator_targets(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        _authenticate_simulator(active_store, authorization)
        return {
            "targets": active_store.build_simulator_targets(),
            "generated_at": utc_iso(),
        }

    @app.post("/api/simulator/preflight")
    def simulator_preflight(
        body: SimulatorPreflightRequest,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _authenticate_simulator(active_store, authorization)
        return active_store.check_preflight_marker(body.marker)

    @app.get("/api/simulator/adaptation")
    def simulator_adaptation(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        _authenticate_simulator(active_store, authorization)
        active_store.evaluate_adaptations()
        ov = active_store.get_adaptation_overview()
        return {
            "demo_mode": ov["demo_mode"],
            "outcome_window_seconds": ov["outcome_window_seconds"],
            "active_actions": ov["active_actions"],
            "decisions": ov["decisions"],
        }

    return app


app = create_sensor_app()
