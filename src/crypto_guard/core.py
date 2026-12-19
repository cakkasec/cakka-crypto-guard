"""Collect and assess public certificate metadata only."""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import ssl
import stat
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import (
    dsa, ec, ed25519, ed448, rsa,
)

from . import __version__

MAX_CERT_BYTES = 1024 * 1024
PEM_CERT = re.compile(
    rb"\s*-----BEGIN CERTIFICATE-----\r?\n"
    rb"[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*"
)


class DiscoveryError(Exception):
    """A safe, non-sensitive observation failure."""


def parse_certificate(data: bytes) -> x509.Certificate:
    if not data or len(data) > MAX_CERT_BYTES:
        raise DiscoveryError("Empty or oversized certificate.")
    try:
        if PEM_CERT.fullmatch(data):
            return x509.load_pem_x509_certificate(data)
        # Reject PEM bundles, keys and mixed PEM content.
        if b"-----BEGIN" in data:
            raise DiscoveryError("Expected exactly one public X.509 certificate.")
        return x509.load_der_x509_certificate(data)
    except (ValueError, TypeError):
        raise DiscoveryError("Invalid or unsupported public certificate.") from None


def load_certificate(path: Path) -> x509.Certificate:
    try:
        # This is intentionally not a recursive file or secret-store search.
        if path.is_symlink() or not stat.S_ISREG(path.stat().st_mode):
            raise DiscoveryError("Supply a regular public certificate file, not a link.")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise DiscoveryError("Supply a regular public certificate file.")
            data = handle.read(MAX_CERT_BYTES + 1)
    except OSError:
        raise DiscoveryError("Could not read the public certificate file.") from None
    return parse_certificate(data)


def certificate_inventory(cert: x509.Certificate, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    try:
        key = cert.public_key()
    except (UnsupportedAlgorithm, ValueError):
        key = None
    family, bits = "unknown", None
    if isinstance(key, rsa.RSAPublicKey):
        family, bits = "RSA", key.key_size
    elif isinstance(key, ec.EllipticCurvePublicKey):
        family, bits = "EC", key.key_size
    elif isinstance(key, dsa.DSAPublicKey):
        family, bits = "DSA", key.key_size
    elif isinstance(key, ed25519.Ed25519PublicKey):
        family = "Ed25519"
    elif isinstance(key, ed448.Ed448PublicKey):
        family = "Ed448"
    try:
        signature_hash = cert.signature_hash_algorithm
        signature_hash_name = signature_hash.name if signature_hash else None
    except (UnsupportedAlgorithm, ValueError, TypeError, NotImplementedError):
        signature_hash_name = None
    # Fingerprint deliberately identifies a public certificate without copying it.
    info = {
        "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "public_key_family": family,
        "public_key_bits": bits,
        "signature_algorithm_oid": cert.signature_algorithm_oid.dotted_string,
        "signature_hash": signature_hash_name,
        "pqc_public_key_signal": (
            "classical_quantum_vulnerable" if family != "unknown" else "unknown"
        ),
    }
    findings = []
    def add(rule, level, detail):
        findings.append({"rule_id": rule, "severity": level, "detail": detail})
    if now < cert.not_valid_before_utc:
        add("CERT_NOT_YET_VALID", "high", "Certificate validity has not started.")
    if now >= cert.not_valid_after_utc:
        add("CERT_EXPIRED", "high", "Certificate validity has ended.")
    elif (cert.not_valid_after_utc - now).total_seconds() <= 30 * 86400:
        add("CERT_EXPIRING", "medium", "Certificate expires within 30 days.")
    if family == "RSA" and bits is not None and bits < 2048:
        add("RSA_SHORT_KEY", "high", "RSA public key is shorter than 2048 bits; review policy and usage.")
    if signature_hash_name in {"md5", "sha1"}:
        add("LEGACY_CERT_HASH", "high", "Certificate uses a legacy signature hash; review replacement.")
    return {"certificate": info, "findings": findings}


def validate_host(host: str) -> str:
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if len(host) > 253 or not host or any(c.isspace() for c in host):
        raise DiscoveryError("Supply one DNS hostname or IP address, not a URL or range.")
    try:
        canonical = host.encode("idna").decode("ascii").rstrip(".")
    except UnicodeError:
        raise DiscoveryError("Invalid DNS hostname.") from None
    if not canonical or any(
        not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
        for label in canonical.split(".")
    ):
        raise DiscoveryError("Supply one DNS hostname or IP address, not a URL or range.")
    return canonical


def envelope(source: dict, result: dict, now: datetime) -> dict:
    return {
        "schema_version": "0.1-prototype",
        "tool_version": __version__,
        "observed_at": now.isoformat(),
        "source": source,
        "status": "observed",
        "coverage": "one public leaf certificate; no complete protocol, chain or PQC assessment",
        **result,
    }


def inspect_file(path: Path) -> dict:
    now = datetime.now(timezone.utc)
    cert = load_certificate(path)
    return envelope({"type": "public_certificate_file"},
                    certificate_inventory(cert, now), now)


def inspect_tls(host: str, port: int, timeout: float = 5.0) -> dict:
    host = validate_host(host)
    if not 1 <= port <= 65535:
        raise DiscoveryError("Port must be between 1 and 65535.")
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as tcp:
            with context.wrap_socket(tcp, server_hostname=host) as tls:
                data = tls.getpeercert(binary_form=True)
                if not data:
                    raise DiscoveryError("No peer certificate observed.")
                certificate = parse_certificate(data)
                cipher = tls.cipher()
                negotiated = {
                    "version": tls.version(),
                    "cipher_suite": cipher[0] if cipher else None,
                    "peer_validation": "verified_by_runtime",
                }
    except (OSError, ssl.SSLError):
        raise DiscoveryError("TLS connection or certificate verification failed; no observation recorded.") from None
    now = datetime.now(timezone.utc)
    result = certificate_inventory(certificate, now)
    result["negotiated_tls"] = negotiated
    return envelope({"type": "tls_endpoint", "host": host, "port": port}, result, now)
