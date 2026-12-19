"""Extended verified TLS cryptographic discovery (Phase 1B, schema 0.2-tls-extended).

Strictly preserves certificate and hostname verification on every handshake.
Never weakens OpenSSL security levels, never falls back to CERT_NONE, never
probes deprecated TLS 1.0/1.1, never sends application data, and never
disables certificate validation to obtain a result.
"""
from __future__ import annotations

import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any, Callable

from . import __version__
from .core import (
    DiscoveryError,
    certificate_inventory,
    parse_certificate,
    validate_host,
)
from .ssh import validate_port, validate_timeout

TLS_EXTENDED_SCHEMA_VERSION = "0.2-tls-extended"
TLS_RULES_VERSION = "2026.12.1"

DEFAULT_TLS_PORT = 443
DEFAULT_TIMEOUT_SECONDS = 5.0

MAX_BASELINE_CONNECT_ATTEMPTS = 4
MAX_TOTAL_CONNECT_ATTEMPTS = 12
MAX_TOTAL_PROBES = 12

MAX_CHAIN_CERTS = 10
MAX_CHAIN_CERT_BYTES = 1024 * 1024
MAX_CHAIN_TOTAL_BYTES = 4 * 1024 * 1024

PROBED_TLS_VERSIONS = ("TLSv1.3", "TLSv1.2")

# Explicit, reviewed TLS 1.2 cipher suite allowlist (OpenSSL names).
# Max 8 entries so baseline (1) + versions (2) + ciphers (8) = 11 <= MAX_TOTAL_PROBES (12).
PROBED_TLS12_CIPHERS = (
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-AES128-GCM-SHA256",
    "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-CHACHA20-POLY1305",
    "ECDHE-RSA-CHACHA20-POLY1305",
    "DHE-RSA-AES256-GCM-SHA384",
    "DHE-RSA-AES128-GCM-SHA256",
)

PROBE_OUTCOMES = frozenset({
    "supported_verified",
    "handshake_failed",
    "verification_failed",
    "unavailable_in_local_runtime",
    "timed_out",
    "not_probed_policy",
    "not_attempted_budget",
})

_VERSION_MAP = {
    "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}


def _remaining_timeout(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Observation deadline exceeded.")
    return remaining


def _new_verified_context(
    context_factory: Callable[[], ssl.SSLContext] | None,
) -> ssl.SSLContext:
    ctx = context_factory() if context_factory is not None else ssl.create_default_context()
    # Enforce strict verification even when an internal test factory is supplied.
    if ctx.verify_mode != ssl.CERT_REQUIRED or not ctx.check_hostname:
        raise DiscoveryError("TLS context must enforce certificate and hostname verification.")
    # Suppress TLS 1.3 session tickets / resumption where supported.
    no_ticket = getattr(ssl, "OP_NO_TICKET", 0)
    if no_ticket:
        ctx.options |= no_ticket
    return ctx


def _extract_chain_metadata(
    tls: ssl.SSLSocket, now: datetime
) -> tuple[str, list[dict[str, Any]], list[str]]:
    """Extract public verified chain metadata with strict bounds and provenance."""
    limitations: list[str] = []
    if not hasattr(tls, "get_verified_chain"):
        return (
            "chain_unavailable_on_runtime",
            [],
            ["Runtime Python ssl module does not expose get_verified_chain() (available in Python 3.13+)."],
        )
    try:
        raw_chain = tls.get_verified_chain()
    except (OSError, ssl.SSLError, ValueError):
        return (
            "chain_unavailable_on_runtime",
            [],
            ["Runtime failed to return verified certificate chain metadata."],
        )
    if not raw_chain:
        return ("empty", [], ["Runtime returned an empty verified certificate chain."])

    status = "complete_runtime_chain"
    total_bytes = 0
    members: list[dict[str, Any]] = []
    for idx, der in enumerate(raw_chain):
        if idx >= MAX_CHAIN_CERTS:
            status = "truncated"
            limitations.append(f"Verified chain truncated at MAX_CHAIN_CERTS={MAX_CHAIN_CERTS}.")
            break
        if not isinstance(der, (bytes, bytearray)) or len(der) > MAX_CHAIN_CERT_BYTES:
            status = "incomplete"
            limitations.append("Chain member exceeded individual certificate size bound and was omitted.")
            break
        total_bytes += len(der)
        if total_bytes > MAX_CHAIN_TOTAL_BYTES:
            status = "truncated"
            limitations.append(f"Verified chain truncated at MAX_CHAIN_TOTAL_BYTES={MAX_CHAIN_TOTAL_BYTES}.")
            break
        try:
            cert = parse_certificate(bytes(der))
            inv = certificate_inventory(cert, now)["certificate"]
        except DiscoveryError:
            status = "incomplete"
            limitations.append("Chain member could not be parsed safely and was omitted.")
            break
        if idx == 0:
            provenance = "peer_leaf_presented"
            usage_role = "tls_server_leaf_certificate"
        else:
            provenance = "runtime_validated_chain_member"
            usage_role = "runtime_validated_chain_certificate"
        members.append({
            "chain_position": idx,
            "provenance": provenance,
            "usage_role": usage_role,
            "certificate": inv,
        })
    return status, members, limitations


def _single_tls_handshake(
    family: int,
    socktype: int,
    proto: int,
    sockaddr: tuple,
    server_hostname: str,
    context: ssl.SSLContext,
    deadline: float,
    requested_version: str | None,
    requested_cipher: str | None,
    probe_id: str,
    probe_kind: str,
) -> dict[str, Any]:
    """Execute one strictly verified TLS handshake without sending app data."""
    now = datetime.now(timezone.utc)
    peer_ip = str(sockaddr[0])
    requested = {
        "protocol_version": requested_version,
        "cipher_suite": requested_cipher,
    }
    sock: socket.socket | None = None
    try:
        remaining = _remaining_timeout(deadline)
        sock = socket.socket(family, socktype, proto)
        sock.settimeout(remaining)
        sock.connect(sockaddr)
        try:
            peer = sock.getpeername()
            if peer:
                peer_ip = str(peer[0])
        except OSError:
            pass
        sock.settimeout(_remaining_timeout(deadline))
        with context.wrap_socket(sock, server_hostname=server_hostname) as tls:
            sock = None  # closed by context manager
            negotiated_version = tls.version()
            cipher_info = tls.cipher()
            negotiated_cipher = cipher_info[0] if cipher_info else None
            secret_bits = cipher_info[2] if (cipher_info and len(cipher_info) >= 3 and isinstance(cipher_info[2], int)) else None

            leaf_bytes = tls.getpeercert(binary_form=True)
            if not leaf_bytes:
                return {
                    "probe_id": probe_id,
                    "probe_kind": probe_kind,
                    "requested": requested,
                    "negotiated": {
                        "protocol_version": negotiated_version,
                        "cipher_suite": negotiated_cipher,
                        "reported_cipher_secret_bits": secret_bits,
                        "key_exchange_group": "unknown_not_exposed_by_runtime",
                    },
                    "outcome": "handshake_failed",
                    "status": "partial",
                    "observation_completeness": "incomplete",
                    "observed_at": datetime.now(timezone.utc).isoformat(),
                    "connected_address": peer_ip,
                    "peer_validation": "unverified",
                    "certificate": None,
                    "chain_status": "empty",
                    "chain_certificates": [],
                    "pqc_key_establishment_signal": "unknown",
                    "limitations": ["No peer leaf certificate observed."],
                    "findings": [],
                }

            leaf_cert = parse_certificate(leaf_bytes)
            leaf_data = certificate_inventory(leaf_cert, now)
            chain_status, chain_members, chain_limits = _extract_chain_metadata(tls, now)

            # For explicit version/cipher probes, confirm EXACT requested match.
            mismatch_reason = None
            if requested_version is not None and negotiated_version != requested_version:
                mismatch_reason = f"Requested protocol {requested_version} but negotiated {negotiated_version}."
            elif requested_cipher is not None and negotiated_cipher != requested_cipher:
                mismatch_reason = f"Requested cipher {requested_cipher} but negotiated {negotiated_cipher}."

            if mismatch_reason is not None:
                return {
                    "probe_id": probe_id,
                    "probe_kind": probe_kind,
                    "requested": requested,
                    "negotiated": {
                        "protocol_version": negotiated_version,
                        "cipher_suite": negotiated_cipher,
                        "reported_cipher_secret_bits": secret_bits,
                        "key_exchange_group": "unknown_not_exposed_by_runtime",
                    },
                    "outcome": "handshake_failed",
                    "status": "partial",
                    "observation_completeness": "incomplete",
                    "observed_at": datetime.now(timezone.utc).isoformat(),
                    "connected_address": peer_ip,
                    "peer_validation": "verified_by_runtime",
                    "certificate": leaf_data["certificate"],
                    "chain_status": chain_status,
                    "chain_certificates": chain_members,
                    "pqc_key_establishment_signal": "unknown",
                    "limitations": [mismatch_reason, *chain_limits],
                    "findings": leaf_data["findings"],
                }

            return {
                "probe_id": probe_id,
                "probe_kind": probe_kind,
                "requested": requested,
                "negotiated": {
                    "protocol_version": negotiated_version,
                    "cipher_suite": negotiated_cipher,
                    "reported_cipher_secret_bits": secret_bits,
                    "key_exchange_group": "unknown_not_exposed_by_runtime",
                },
                "outcome": "supported_verified",
                "status": "observed",
                "observation_completeness": "leaf_and_negotiated_tls",
                "observed_at": datetime.now(timezone.utc).isoformat(),
                "connected_address": peer_ip,
                "peer_validation": "verified_by_runtime",
                "certificate": leaf_data["certificate"],
                "chain_status": chain_status,
                "chain_certificates": chain_members,
                "pqc_key_establishment_signal": "unknown",
                "limitations": [
                    "Key exchange named group / hybrid PQC status is not exposed by Python stdlib ssl.",
                    "reported_cipher_secret_bits reflects the cipher secret size only, not overall connection security strength.",
                    *chain_limits,
                ],
                "findings": leaf_data["findings"],
            }
    except TimeoutError:
        outcome = "timed_out"
        lim = "Probe exceeded the shared monotonic observation deadline."
    except ssl.SSLCertVerificationError:
        outcome = "verification_failed"
        lim = "TLS certificate or hostname verification failed; no insecure fallback attempted."
    except ssl.SSLError:
        outcome = "handshake_failed"
        lim = "TLS handshake failed; this does not prove the peer does not support the requested parameter."
    except OSError:
        outcome = "handshake_failed"
        lim = "TCP connection failed during TLS probe; this does not prove the peer lacks support."
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    return {
        "probe_id": probe_id,
        "probe_kind": probe_kind,
        "requested": requested,
        "negotiated": None,
        "outcome": outcome,
        "status": "error",
        "observation_completeness": "failed",
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "connected_address": peer_ip,
        "peer_validation": "failed" if outcome == "verification_failed" else "unverified",
        "certificate": None,
        "chain_status": "unavailable",
        "chain_certificates": [],
        "pqc_key_establishment_signal": "unknown",
        "limitations": [lim],
        "findings": [],
    }


def _skipped_probe(
    probe_id: str,
    probe_kind: str,
    requested_version: str | None,
    requested_cipher: str | None,
    outcome: str,
    reason: str,
    peer_ip: str | None,
) -> dict[str, Any]:
    return {
        "probe_id": probe_id,
        "probe_kind": probe_kind,
        "requested": {
            "protocol_version": requested_version,
            "cipher_suite": requested_cipher,
        },
        "negotiated": None,
        "outcome": outcome,
        "status": "partial",
        "observation_completeness": "incomplete",
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "connected_address": peer_ip,
        "peer_validation": "unverified",
        "certificate": None,
        "chain_status": "unavailable",
        "chain_certificates": [],
        "pqc_key_establishment_signal": "unknown",
        "limitations": [reason],
        "findings": [],
    }


def inspect_tls_extended(
    host: str,
    port: int = DEFAULT_TLS_PORT,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    probe_versions: bool = False,
    probe_ciphers: bool = False,
    *,
    _context_factory: Callable[[], ssl.SSLContext] | None = None,
) -> dict[str, Any]:
    """Perform extended verified TLS discovery on one authorised endpoint.

    Resolves the target once, pins all subsequent probes to the successfully
    connected baseline socket address (preserving original hostname for SNI
    and identity verification), enforces MAX_BASELINE_CONNECT_ATTEMPTS (4),
    MAX_TOTAL_CONNECT_ATTEMPTS (12), MAX_TOTAL_PROBES (12), and one shared
    monotonic deadline. Stops immediately if baseline verification fails.
    """
    host = validate_host(host)
    port = validate_port(port)
    timeout = validate_timeout(timeout)
    deadline = time.monotonic() + timeout

    try:
        addrinfo = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        raise DiscoveryError("TLS connection failed; no observation recorded.") from None
    if not addrinfo:
        raise DiscoveryError("TLS connection failed; no observation recorded.")

    probes: list[dict[str, Any]] = []
    tcp_attempts = 0
    pinned_target: tuple[int, int, int, tuple] | None = None
    baseline_probe: dict[str, Any] | None = None

    # Step 1: Baseline verified handshake (up to MAX_BASELINE_CONNECT_ATTEMPTS).
    for family, socktype, proto, _canon, sockaddr in addrinfo[:MAX_BASELINE_CONNECT_ATTEMPTS]:
        if tcp_attempts >= MAX_TOTAL_CONNECT_ATTEMPTS:
            break
        tcp_attempts += 1
        ctx = _new_verified_context(_context_factory)
        probe = _single_tls_handshake(
            family=family,
            socktype=socktype,
            proto=proto,
            sockaddr=sockaddr,
            server_hostname=host,
            context=ctx,
            deadline=deadline,
            requested_version=None,
            requested_cipher=None,
            probe_id="baseline",
            probe_kind="baseline",
        )
        baseline_probe = probe
        if probe["outcome"] == "supported_verified":
            pinned_target = (family, socktype, proto, sockaddr)
            break
        # Do NOT retry alternate addresses on certificate verification failure!
        if probe["outcome"] == "verification_failed":
            break
        if probe["outcome"] == "timed_out":
            break

    if baseline_probe is None:
        raise DiscoveryError("TLS connection failed; no observation recorded.")

    probes.append(baseline_probe)
    peer_ip = baseline_probe["connected_address"]

    # If baseline failed (especially verification_failed), do NOT run optional probes.
    if pinned_target is not None:
        family, socktype, proto, sockaddr = pinned_target

        # Step 2: Optional protocol version probes (TLS 1.3 and TLS 1.2 ONLY).
        if probe_versions:
            for ver in PROBED_TLS_VERSIONS:
                pid = f"version:{ver}"
                if len(probes) >= MAX_TOTAL_PROBES or tcp_attempts >= MAX_TOTAL_CONNECT_ATTEMPTS:
                    probes.append(_skipped_probe(
                        pid, "protocol_version", ver, None, "not_attempted_budget",
                        "Probe budget exhausted before attempting version probe.", peer_ip,
                    ))
                    continue
                if time.monotonic() >= deadline:
                    probes.append(_skipped_probe(
                        pid, "protocol_version", ver, None, "timed_out",
                        "Shared observation deadline expired before attempting version probe.", peer_ip,
                    ))
                    continue
                try:
                    ctx = _new_verified_context(_context_factory)
                    tls_ver = _VERSION_MAP[ver]
                    ctx.minimum_version = tls_ver
                    ctx.maximum_version = tls_ver
                except (ValueError, ssl.SSLError, OSError):
                    probes.append(_skipped_probe(
                        pid, "protocol_version", ver, None, "unavailable_in_local_runtime",
                        f"Protocol {ver} is not available under the local runtime security policy.", peer_ip,
                    ))
                    continue
                tcp_attempts += 1
                probes.append(_single_tls_handshake(
                    family=family,
                    socktype=socktype,
                    proto=proto,
                    sockaddr=sockaddr,
                    server_hostname=host,
                    context=ctx,
                    deadline=deadline,
                    requested_version=ver,
                    requested_cipher=None,
                    probe_id=pid,
                    probe_kind="protocol_version",
                ))

        # Step 3: Optional TLS 1.2 cipher suite probes (exact allowlist only).
        if probe_ciphers:
            for cipher_name in PROBED_TLS12_CIPHERS:
                pid = f"cipher:TLSv1.2:{cipher_name}"
                if len(probes) >= MAX_TOTAL_PROBES or tcp_attempts >= MAX_TOTAL_CONNECT_ATTEMPTS:
                    probes.append(_skipped_probe(
                        pid, "tls12_cipher", "TLSv1.2", cipher_name, "not_attempted_budget",
                        "Probe budget exhausted before attempting cipher probe.", peer_ip,
                    ))
                    continue
                if time.monotonic() >= deadline:
                    probes.append(_skipped_probe(
                        pid, "tls12_cipher", "TLSv1.2", cipher_name, "timed_out",
                        "Shared observation deadline expired before attempting cipher probe.", peer_ip,
                    ))
                    continue
                try:
                    ctx = _new_verified_context(_context_factory)
                    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
                    ctx.set_ciphers(cipher_name)
                except (ValueError, ssl.SSLError, OSError):
                    probes.append(_skipped_probe(
                        pid, "tls12_cipher", "TLSv1.2", cipher_name, "unavailable_in_local_runtime",
                        f"Cipher {cipher_name} is unavailable under local OpenSSL policy.", peer_ip,
                    ))
                    continue
                tcp_attempts += 1
                probes.append(_single_tls_handshake(
                    family=family,
                    socktype=socktype,
                    proto=proto,
                    sockaddr=sockaddr,
                    server_hostname=host,
                    context=ctx,
                    deadline=deadline,
                    requested_version="TLSv1.2",
                    requested_cipher=cipher_name,
                    probe_id=pid,
                    probe_kind="tls12_cipher",
                ))

    baseline_ok = baseline_probe["outcome"] == "supported_verified"
    any_incomplete = any(p["status"] != "observed" for p in probes)
    overall_status = "error" if not baseline_ok else ("partial" if any_incomplete else "observed")
    overall_completeness = (
        "failed" if not baseline_ok else ("incomplete" if any_incomplete else "leaf_and_negotiated_tls")
    )

    limitations = [
        "OS DNS resolution (getaddrinfo) may block beyond the socket timeout deadline.",
        "Active probing is restricted to TLS 1.2 and TLS 1.3; deprecated TLS 1.0/1.1 are not probed.",
        "TLS 1.3 cipher suite enumeration is not configurable via Python stdlib ssl.SSLContext.set_ciphers().",
        "Key exchange named groups and hybrid PQC key establishment status are not exposed by Python stdlib ssl.",
        "TLS server identity verification does not imply client authentication or organisation-wide trust.",
        "Failed probes never establish that a server does not support a protocol or cipher.",
        "source.connected_address records the resolved peer IP and is sensitive infrastructure metadata.",
    ]

    return {
        "schema_version": TLS_EXTENDED_SCHEMA_VERSION,
        "tool_version": __version__,
        "rules_version": TLS_RULES_VERSION,
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "source": {
            "type": "tls_endpoint",
            "host": host,
            "port": port,
            "connected_address": peer_ip,
        },
        "status": overall_status,
        "observation_completeness": overall_completeness,
        "authenticated": False,
        "probe_budget": {
            "max_baseline_connect_attempts": MAX_BASELINE_CONNECT_ATTEMPTS,
            "max_total_connect_attempts": MAX_TOTAL_CONNECT_ATTEMPTS,
            "max_total_probes": MAX_TOTAL_PROBES,
            "tcp_attempts_used": tcp_attempts,
            "probes_recorded": len(probes),
        },
        "policy_notes": {
            "tls10_tls11_probed": False,
            "deprecated_probe_status": "not_probed_policy",
            "insecure_fallback_allowed": False,
        },
        "coverage": (
            "Extended verified TLS discovery (baseline handshake plus optional bounded "
            "TLS 1.2/1.3 version and TLS 1.2 cipher probes). No insecure fallback or "
            "application data exchange performed."
        ),
        "limitations": limitations,
        "probes": probes,
        "findings": list(baseline_probe["findings"]),
    }
