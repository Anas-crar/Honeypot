"""Internal PKI helpers for TRAPSIG TLS and Filebeat-to-Logstash mTLS."""

from __future__ import annotations

import hashlib
import ipaddress
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def _gen_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _write_private_key(path: Path, key: rsa.RSAPrivateKey) -> bytes:
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path.write_bytes(pem)
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return pem


def cert_sha256_fingerprint(cert_pem: bytes) -> str:
    """Return lowercase colon-free SHA-256 fingerprint of a PEM certificate."""
    cert = x509.load_pem_x509_certificate(cert_pem)
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def ensure_ca_and_server_cert(certs_dir: Path, extra_ips: list[str] | None = None) -> dict[str, str]:
    """Create internal CA and Central server certificates if missing; return paths and fingerprint."""
    certs_dir.mkdir(parents=True, exist_ok=True)
    ca_key_path = certs_dir / "ca.key"
    ca_crt_path = certs_dir / "ca.crt"
    srv_key_path = certs_dir / "central.pkcs8.key"
    srv_crt_path = certs_dir / "central.crt"

    now = datetime.now(timezone.utc)
    if not ca_key_path.exists() or not ca_crt_path.exists():
        ca_key = _gen_key()
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "TRAPSIG-Internal-CA")])
        ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=1825))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(ca_ski, critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski), critical=False)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(ca_key, hashes.SHA256())
        )
        _write_private_key(ca_key_path, ca_key)
        ca_crt_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    else:
        ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)
        ca_cert = x509.load_pem_x509_certificate(ca_crt_path.read_bytes())

    if not srv_key_path.exists() or not srv_crt_path.exists():
        srv_key = _gen_key()
        san_entries: list[x509.GeneralName] = [
            x509.DNSName("central.trapsig.internal"),
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("192.168.56.10")),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]
        for ip_text in extra_ips or []:
            try:
                san_entries.append(x509.IPAddress(ipaddress.ip_address(ip_text)))
            except ValueError:
                pass
        srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "central.trapsig.internal")])
        srv_cert = (
            x509.CertificateBuilder()
            .subject_name(srv_name)
            .issuer_name(ca_cert.subject)
            .public_key(srv_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=730))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(srv_key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        _write_private_key(srv_key_path, srv_key)
        srv_crt_path.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))

    ca_pem = ca_crt_path.read_bytes()
    srv_pem = srv_crt_path.read_bytes()
    return {
        "ca_crt_path": str(ca_crt_path),
        "srv_crt_path": str(srv_crt_path),
        "srv_key_path": str(srv_key_path),
        "ca_pem": ca_pem.decode("ascii"),
        "ca_fingerprint": cert_sha256_fingerprint(ca_pem),
        "srv_fingerprint": cert_sha256_fingerprint(srv_pem),
    }


def issue_client_cert(certs_dir: Path, sensor_id: str) -> tuple[str, str]:
    """Issue a fresh CA-signed mTLS client certificate and PKCS#8 private key for a sensor."""
    ca_key = serialization.load_pem_private_key((certs_dir / "ca.key").read_bytes(), password=None)
    ca_cert = x509.load_pem_x509_certificate((certs_dir / "ca.crt").read_bytes())
    cli_key = _gen_key()
    now = datetime.now(timezone.utc)
    cli_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"sensor-{sensor_id}")])
    cli_cert = (
        x509.CertificateBuilder()
        .subject_name(cli_name)
        .issuer_name(ca_cert.subject)
        .public_key(cli_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(cli_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    crt_pem = cli_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    key_pem = cli_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    return crt_pem, key_pem
