"""Stage 1 system-level checks for schema, Logstash config, sensor bundle, and agent."""

from __future__ import annotations

import io
import sys
import tarfile
from pathlib import Path

from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "central" / "api"))
sys.path.insert(0, str(REPO_ROOT / "sensor"))

from certs import ensure_ca_and_server_cert, issue_client_cert  # noqa: E402
from sensor_app import create_sensor_app  # noqa: E402
from store import InMemoryStore  # noqa: E402


def test_generated_certs_pass_strict_x509_verification(tmp_path: Path) -> None:
    import socket
    import ssl
    import threading
    from cryptography import x509

    certs_dir = tmp_path / "certs"
    info = ensure_ca_and_server_cert(certs_dir, ["10.113.137.47"])
    cli_crt, cli_key = issue_client_cert(certs_dir, "pi")
    assert "BEGIN CERTIFICATE" in cli_crt
    assert "BEGIN PRIVATE KEY" in cli_key

    ca = x509.load_pem_x509_certificate(Path(info["ca_crt_path"]).read_bytes())
    assert ca.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
    assert ca.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
    srv = x509.load_pem_x509_certificate(Path(info["srv_crt_path"]).read_bytes())
    assert srv.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
    assert srv.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
    cli = x509.load_pem_x509_certificate(cli_crt.encode("ascii"))
    assert cli.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)

    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(info["srv_crt_path"], info["srv_key_path"])
    cli_ctx = ssl.create_default_context(cafile=info["ca_crt_path"])
    cli_ctx.verify_flags |= ssl.VERIFY_X509_STRICT

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    port = sock.getsockname()[1]

    def _accept() -> None:
        conn, _ = sock.accept()
        with srv_ctx.wrap_socket(conn, server_side=True) as tls:
            tls.recv(4)
            tls.sendall(b"ok")
        sock.close()

    t = threading.Thread(target=_accept, daemon=True)
    t.start()
    with cli_ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), 3), server_hostname="central.trapsig.internal") as c:
        c.sendall(b"hi")
        assert c.recv(4) == b"ok"
    t.join(timeout=2)


def test_direct_bulk_ingest_deduplicates_and_routes_dead_letters(tmp_path: Path) -> None:
    store = InMemoryStore(devices_dir=REPO_ROOT / "devices")
    certs_dir = tmp_path / "certs"
    ensure_ca_and_server_cert(certs_dir, ["10.113.137.47"])
    client = TestClient(create_sensor_app(store=store, certs_dir=certs_dir))

    code = store.create_join_code("pi")["code"]
    joined = client.post("/api/sensors/join", json={"code": code, "arch": "arm64", "lab_ip": "10.113.137.120"}).json()
    auth = {"Authorization": f"Bearer pi:{joined['token']}"}

    # Unauthenticated direct bulk or root ping must be rejected cleanly.
    assert client.get("/").status_code == 401
    assert client.post("/_bulk", content=b"").status_code == 401

    ping = client.get("/", headers=auth)
    assert ping.status_code == 200
    assert ping.headers.get("x-elastic-product") == "Elasticsearch"

    lic = client.get("/_license?human=false", headers=auth)
    assert lic.status_code == 200
    assert lic.json()["license"]["status"] == "active"
    assert lic.json()["license"]["type"] == "basic"

    bulk_lines = "\n".join([
        '{"index":{}}',
        '{"schema_version":"1.0","event_id":"ev-dedup-1","event_time":"2026-12-07T01:00:00Z","sensor_id":"pi","device_id":"ip-camera","src_ip":"10.0.0.50","event_type":"http_request","outcome":"success"}',
        '{"index":{}}',
        '{"schema_version":"1.0","event_id":"ev-dedup-1","event_time":"2026-12-07T01:00:00Z","sensor_id":"pi","device_id":"ip-camera","src_ip":"10.0.0.50","event_type":"http_request","outcome":"success"}',
        '{"index":{}}',
        '{"error":"bad_json","event_type":"unknown_type"}',
        "",
    ])
    res = client.post("/_bulk", headers=auth, content=bulk_lines.encode("utf-8"))
    assert res.status_code == 200
    assert res.json()["errors"] is False
    assert len(store.events) == 1
    assert store.events[0]["received_time"]
    assert len(store.dead_letters) == 1


def test_filebeat_config_enables_disk_queue_and_direct_tls_ingest() -> None:
    fb = (REPO_ROOT / "sensor" / "filebeat.yml").read_text(encoding="utf-8")
    assert "queue.disk:" in fb
    assert "output.elasticsearch:" in fb
    assert "ssl.certificate_authorities:" in fb
    assert "ssl.certificate:" in fb
    assert "ssl.key:" in fb


def test_sensor_app_serves_install_files_and_device_bundle(tmp_path: Path) -> None:
    store = InMemoryStore(devices_dir=REPO_ROOT / "devices")
    certs_dir = tmp_path / "certs"
    ensure_ca_and_server_cert(certs_dir, ["10.113.137.221"])
    client = TestClient(
        create_sensor_app(
            store=store,
            certs_dir=certs_dir,
            install_dir=REPO_ROOT / "install" / "sensor",
            sensor_files_dir=REPO_ROOT / "sensor",
        )
    )
    assert client.get("/install/join.sh").status_code == 200
    assert client.get("/install/sensor/agent.py").status_code == 200
    assert client.get("/install/sensor/secret.txt").status_code == 404

    bundle = client.get("/install/devices/ip-camera.tar.gz")
    assert bundle.status_code == 200
    with tarfile.open(fileobj=io.BytesIO(bundle.content), mode="r:gz") as tar:
        names = tar.getnames()
    assert "device.yaml" in names
    assert "service/app.py" in names
