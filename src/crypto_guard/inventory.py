"""Unified Cryptographic Inventory Model (Phase 1D, schema 0.2-inventory).

Normalises existing 0.1-prototype collector outputs (public X.509 certificate
files, verified TLS endpoints, Stage 1 SSH transport metadata, and legacy
error records) into separated collections of sources, assets, capabilities,
observations, findings, and relationships.

Zero new runtime dependencies (Python standard library only).
Does NOT implement or claim CycloneDX CBOM compliance.
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import math
import os
import re
import secrets
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .core import DiscoveryError, validate_host
from .local_certificates import (
    ENTRY_OUTCOMES_SET,
    FIXED_CERT_FINDINGS,
    INTENTIONAL_EXCLUSIONS,
    LOCAL_CERTS_SCHEMA_VERSION,
    MAX_CANDIDATE_OPEN_ATTEMPTS,
    MAX_CERT_OCCURRENCES,
    MAX_CERT_PARSE_ATTEMPTS,
    MAX_CERTS_PER_BUNDLE,
    MAX_ENTRIES_EXAMINED,
    MAX_FILE_BYTES,
    MAX_RECURSIVE_DEPTH,
    MAX_SERIALIZED_BYTES,
    MAX_TOTAL_BYTES_READ,
    STOP_REASONS,
    _safe_relative_path,
    _serialize_snapshot,
)
from .ssh import (
    COMPRESSION_CLASSIFICATIONS,
    ENCRYPTION_CLASSIFICATIONS,
    HOST_KEY_CLASSIFICATIONS,
    KEX_CLASSIFICATIONS,
    KNOWN_PROTOCOL_EXTENSIONS,
    MAC_CLASSIFICATIONS,
    MAX_ALGORITHM_NAME_BYTES,
    assess_ssh_observation,
)

from .tls_extended import (
    MAX_CHAIN_CERTS,
    MAX_CIPHER_SECRET_BITS,
    MAX_TOTAL_CONNECT_ATTEMPTS,
    MAX_TOTAL_PROBES,
    PROBE_OUTCOMES,
    TLS_EXTENDED_SCHEMA_VERSION,
)

INVENTORY_SCHEMA_VERSION = "0.2-inventory"
SUPPORTED_INPUT_SCHEMAS = frozenset({
    "0.1-prototype",
    TLS_EXTENDED_SCHEMA_VERSION,
    LOCAL_CERTS_SCHEMA_VERSION,
})

MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024           # 2 MiB per file
MAX_CUMULATIVE_IMPORT_BYTES = 16 * 1024 * 1024  # 16 MiB total
MAX_IMPORT_FILES = 100
MAX_JSON_DEPTH = 16
MAX_COLLECTION_ITEMS = 1024
MAX_TOTAL_SOURCES = 10000
MAX_TOTAL_ASSETS = 10000
MAX_TOTAL_CAPABILITIES = 10000
MAX_TOTAL_OBSERVATIONS = 10000
MAX_TOTAL_FINDINGS = 10000
MAX_TOTAL_RELATIONSHIPS = 50000
MAX_KEY_BITS = 65536

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ALGO_NAME_RE = re.compile(r"^[A-Za-z0-9._+@=-]+$")

# Unexported sentinel required to mark a record as coming from an in-process
# trusted collector execution path rather than caller-supplied data.
_TRUSTED_RUNTIME_TOKEN = object()

# Exact reviewed public algorithm/extension allowlists for 'shareable' export.
_RECOGNISED_SSH_ALGORITHMS = frozenset(
    set(KEX_CLASSIFICATIONS.keys())
    | set(HOST_KEY_CLASSIFICATIONS.keys())
    | set(ENCRYPTION_CLASSIFICATIONS.keys())
    | set(MAC_CLASSIFICATIONS.keys())
    | set(COMPRESSION_CLASSIFICATIONS.keys())
    | set(KNOWN_PROTOCOL_EXTENSIONS.keys())
)
_RECOGNISED_TLS_CIPHERS = frozenset({
    # TLS 1.3 (RFC 8446)
    "TLS_AES_256_GCM_SHA384",
    "TLS_AES_128_GCM_SHA256",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_CCM_SHA256",
    "TLS_AES_128_CCM_8_SHA256",
    # Common TLS 1.2 (OpenSSL naming returned by ssl.SSLSocket.cipher())
    "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-RSA-CHACHA20-POLY1305",
    "ECDHE-ECDSA-CHACHA20-POLY1305",
    "DHE-RSA-AES128-GCM-SHA256",
    "DHE-RSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES128-SHA256",
    "ECDHE-RSA-AES256-SHA384",
    "ECDHE-ECDSA-AES128-SHA256",
    "ECDHE-ECDSA-AES256-SHA384",
    "ECDHE-RSA-AES128-SHA",
    "ECDHE-RSA-AES256-SHA",
    "ECDHE-ECDSA-AES128-SHA",
    "ECDHE-ECDSA-AES256-SHA",
    "AES128-GCM-SHA256",
    "AES256-GCM-SHA384",
    "AES128-SHA256",
    "AES256-SHA256",
    "AES128-SHA",
    "AES256-SHA",
})

_RECOGNISED_TLS_VERSIONS = frozenset({"TLSv1.2", "TLSv1.3", "TLSv1.1", "TLSv1.0"})
_RECOGNISED_SSH_VERSIONS = frozenset({"2.0", "1.99", "1.5"})
_VALID_PUBLIC_KEY_FAMILIES = frozenset({"RSA", "EC", "DSA", "Ed25519", "Ed448", "unknown"})
_VALID_SIGNATURE_OIDS = frozenset({
    "1.2.840.113549.1.1.4",    # md5WithRSAEncryption
    "1.2.840.113549.1.1.5",    # sha1WithRSAEncryption
    "1.2.840.113549.1.1.10",   # rsassa-pss
    "1.2.840.113549.1.1.11",   # sha256WithRSAEncryption
    "1.2.840.113549.1.1.12",   # sha384WithRSAEncryption
    "1.2.840.113549.1.1.13",   # sha512WithRSAEncryption
    "1.2.840.113549.1.1.14",   # sha224WithRSAEncryption
    "1.2.840.10045.4.1",       # ecdsa-with-SHA1
    "1.2.840.10045.4.3.1",     # ecdsa-with-SHA224
    "1.2.840.10045.4.3.2",     # ecdsa-with-SHA256
    "1.2.840.10045.4.3.3",     # ecdsa-with-SHA384
    "1.2.840.10045.4.3.4",     # ecdsa-with-SHA512
    "1.3.101.112",             # id-Ed25519
    "1.3.101.113",             # id-Ed448
    "1.2.840.10040.4.3",       # id-dsa-with-sha1
})
_VALID_SIGNATURE_HASHES = frozenset({
    "md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_256", "sha3_384", "sha3_512",
})
_VALID_PQC_SIGNALS = frozenset({
    "classical_quantum_vulnerable",
    "hybrid_pqc",
    "pqc",
    "not_applicable",
    "unknown",
})
_VALID_RULES_VERSIONS = frozenset({"2026.12.1", "2026.12.2"})
_VALID_COMPLETENESS = frozenset({
    "single_certificate",
    "leaf_and_negotiated_tls",
    "banner_and_kexinit",
    "selected_scope_enumerated",
    "identification_only",
    "failed",
    "incomplete",
})
_COMPLETE_COMPLETENESS_VALUES = frozenset({
    "single_certificate",
    "leaf_and_negotiated_tls",
    "banner_and_kexinit",
    "selected_scope_enumerated",
})
_VALID_REPORTED_PEER_VALIDATION = frozenset({"verified_by_runtime", "unverified", "failed"})
_VALID_VERIFICATION_STATUSES = frozenset({
    "verified_by_runtime",
    "verified_negotiated",
    "parsed_unverified",
    "unverified_advertised",
    "imported_claim_unverified",
    "unknown",
})
_VALID_VERIFICATION_CONTEXTS = frozenset({
    "certificate_parsing",
    "certificate_trust_validation",
    "tls_server_identity_verification",
    "ssh_advertised_capabilities",
    "imported_collector_claim",
    "independent_verification",
})
_VALID_USAGE_ROLES = frozenset({
    "public_certificate_metadata",
    "tls_server_leaf_certificate",
    "runtime_validated_chain_certificate",
})
_VALID_CHAIN_PROVENANCES = frozenset({
    "peer_leaf_presented",
    "runtime_validated_chain_member",
})
_VALID_CHAIN_STATUSES = frozenset({
    "complete_runtime_chain",
    "chain_unavailable_on_runtime",
    "empty",
    "truncated",
    "incomplete",
    "unavailable",
})
_VALID_PROBE_KINDS = frozenset({"baseline", "protocol_version", "tls12_cipher"})
_VALID_SOURCE_TYPES = frozenset({
    "public_certificate_file",
    "local_certificate_directory",
    "tls_endpoint",
    "ssh_endpoint",
    "unknown_legacy_error",
})
_VALID_COLLECTORS = frozenset({
    "certificate_file", "local_certificates", "tls_verified", "tls_extended", "ssh_stage1", "unknown_legacy_error",
})
_VALID_ORIGINATING_COLLECTORS = frozenset({
    "public_certificate_file", "local_certificate_directory", "tls_endpoint", "ssh_endpoint", "legacy_cli_error",
})
_VALID_INGESTION_METHODS = frozenset({"direct_adapter", "offline_json_file", "trusted_runtime"})
_VALID_CLASSIFICATIONS = frozenset({
    "recommended",
    "recommended_hybrid_pqc",
    "acceptable_hybrid_pqc",
    "acceptable_classical",
    "legacy_deprecated",
    "legacy_cbc",
    "legacy_migration_recommended",
    "weak_deprecated",
    "protocol_signal",
    "unknown",
})
_VALID_RULE_IDS = frozenset({
    "CERT_NOT_YET_VALID",
    "CERT_EXPIRED",
    "CERT_EXPIRING",
    "RSA_SHORT_KEY",
    "LEGACY_CERT_HASH",
    "SSH_PROTOCOL_V1",
    "SSH_PROTOCOL_199_COMPAT",
    "SSH_PROTOCOL_UNSUPPORTED_VERSION",
    "SSH_ADV_WEAK_KEX",
    "SSH_ADV_LEGACY_KEX",
    "SSH_ADV_WEAK_HOST_KEY_ALG",
    "SSH_ADV_LEGACY_HOST_KEY_ALG",
    "SSH_ADV_WEAK_CIPHER",
    "SSH_ADV_LEGACY_CBC_CIPHER",
    "SSH_ADV_WEAK_MAC",
    "SSH_ADV_LEGACY_MAC",
    "SSH_ADV_LEGACY_MAC_POLICY",
    "SSH_ADV_PREAUTH_COMPRESSION",
    "SSH_EXT_STRICT_KEX_PRESENT",
    "SSH_EXT_STRICT_KEX_ABSENT",
    "SSH_EXT_INFO_PRESENT",
    "SSH_PQC_HYBRID_KEX_ADVERTISED",
    "SSH_PQC_NO_HYBRID_KEX_ADVERTISED",
})
_VALID_CATEGORIES = frozenset({
    "certificate_lifecycle",
    "certificate_crypto",
    "protocol_version",
    "current_weakness",
    "policy_recommendation",
    "pqc_consideration",
    "protocol_signal",
})
_VALID_REFERENCE_BASES = frozenset({
    "standards_requirement",
    "deprecated_standard",
    "confirmed_weakness",
    "cakka_security_policy",
    "pqc_migration_consideration",
    "protocol_signal",
})
_VALID_SEVERITIES = frozenset({"high", "medium", "low", "info"})
_VALID_CONFIDENCES = frozenset({"observed", "advertised", "inferred", "unknown", "imported_claim"})
_VALID_CAP_KINDS = frozenset({"algorithm", "protocol_extension"})
_VALID_CAP_ROLES = frozenset({
    "key_exchange", "host_key_signature", "encryption", "mac", "compression", "cipher_suite", "extension_signal",
})
_VALID_DIRECTIONS = frozenset({"bidirectional", "client_to_server", "server_to_client", "unknown"})
_VALID_CAP_STATES = frozenset({"advertised", "negotiated", "probed_supported", "unknown"})

_TOP_LEVEL_KEYS = frozenset({
    "schema_version",
    "tool_version",
    "rules_version",
    "observed_at",
    "source",
    "status",
    "observation_completeness",
    "authenticated",
    "coverage",
    "limitations",
    "certificate",
    "negotiated_tls",
    "ssh",
    "assessment",
    "findings",
})
_LEGACY_ERROR_KEYS = frozenset({"status", "message"})
_CERT_KEYS = frozenset({
    "fingerprint_sha256",
    "not_before",
    "not_after",
    "public_key_family",
    "public_key_bits",
    "signature_algorithm_oid",
    "signature_hash",
    "pqc_public_key_signal",
})
_TLS_KEYS = frozenset({"version", "cipher_suite", "peer_validation"})
_SSH_KEYS = frozenset({
    "protocol_version",
    "pre_banner_lines_skipped",
    "banner_included",
    "raw_banner",
    "advertised_algorithms",
    "languages_client_to_server",
    "languages_server_to_client",
    "protocol_extensions",
    "first_kex_packet_follows",
    "negotiated_algorithms",
    "verified_host_keys",
    "host_key_sizes",
})
_SSH_ADV_KEYS = frozenset({
    "kex_algorithms",
    "server_host_key_algorithms",
    "encryption_algorithms_client_to_server",
    "encryption_algorithms_server_to_client",
    "mac_algorithms_client_to_server",
    "mac_algorithms_server_to_client",
    "compression_algorithms_client_to_server",
    "compression_algorithms_server_to_client",
})
_SSH_EXT_KEYS = frozenset({"indicator", "source_list", "purpose", "reference"})
_ASSESSMENT_KEYS = frozenset({
    "rules_version",
    "algorithm_classifications",
    "pqc_kex_signal",
})
_FINDING_KEYS = frozenset({
    "rule_id",
    "rules_version",
    "category",
    "reference_basis",
    "severity",
    "confidence",
    "detail",
    "evidence",
    "reference",
})
_SOURCE_KEYS_BY_TYPE: dict[str, frozenset[str]] = {
    "public_certificate_file": frozenset({"type", "source_label"}),
    "tls_endpoint": frozenset({"type", "host", "port", "connected_address"}),
    "ssh_endpoint": frozenset({"type", "host", "port", "connected_address"}),
}
_TLS_EXT_TOP_KEYS = frozenset({
    "schema_version",
    "tool_version",
    "rules_version",
    "observed_at",
    "source",
    "status",
    "observation_completeness",
    "authenticated",
    "probe_budget",
    "policy_notes",
    "coverage",
    "limitations",
    "probes",
    "findings",
})
_TLS_EXT_BUDGET_KEYS = frozenset({
    "max_baseline_connect_attempts",
    "max_total_connect_attempts",
    "max_total_probes",
    "tcp_attempts_used",
    "probes_recorded",
})
_TLS_EXT_POLICY_KEYS = frozenset({
    "tls10_tls11_probed",
    "deprecated_probe_status",
    "insecure_fallback_allowed",
})
_TLS_EXT_PROBE_KEYS = frozenset({
    "probe_id",
    "probe_kind",
    "requested",
    "negotiated",
    "outcome",
    "status",
    "observation_completeness",
    "observed_at",
    "connected_address",
    "peer_validation",
    "certificate",
    "chain_status",
    "chain_certificates",
    "pqc_key_establishment_signal",
    "limitations",
    "findings",
})
_TLS_EXT_REQ_KEYS = frozenset({"protocol_version", "cipher_suite"})
_TLS_EXT_NEG_KEYS = frozenset({
    "protocol_version",
    "cipher_suite",
    "reported_cipher_secret_bits",
    "key_exchange_group",
})
_TLS_EXT_CHAIN_MEMBER_KEYS = frozenset({
    "chain_position",
    "provenance",
    "usage_role",
    "certificate",
})


def canonical_json_bytes(obj: Any) -> bytes:
    """Canonical, cross-platform unambiguous UTF-8 JSON representation."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def deterministic_id(entity_type: str, payload: Any) -> str:
    """Return full-length 64-hex SHA-256 ID with entity-type separation."""
    digest = hashlib.sha256(
        entity_type.encode("ascii") + b"\x00" + canonical_json_bytes(payload)
    ).hexdigest()
    return f"{entity_type}:{digest}"


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DiscoveryError("Duplicate JSON key rejected.")
        result[key] = value
    return result


def _reject_non_finite(_token: str) -> Any:
    raise DiscoveryError("Non-finite numeric value rejected.")


def _check_depth_and_values(obj: Any, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise DiscoveryError("JSON nesting depth exceeded safety limit.")
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise DiscoveryError("Non-finite numeric value rejected.")
    elif isinstance(obj, str):
        if len(obj) > 4096:
            raise DiscoveryError("JSON string exceeded safety limit.")
    elif isinstance(obj, dict):
        if len(obj) > MAX_COLLECTION_ITEMS:
            raise DiscoveryError("JSON object size exceeded safety limit.")
        for key, value in obj.items():
            if not isinstance(key, str) or len(key) > 4096:
                raise DiscoveryError("JSON object keys must be bounded strings.")
            _check_depth_and_values(value, depth + 1)
    elif isinstance(obj, list):
        if len(obj) > MAX_COLLECTION_ITEMS:
            raise DiscoveryError("JSON array size exceeded safety limit.")
        for item in obj:
            _check_depth_and_values(item, depth + 1)
    elif obj is not None and not isinstance(obj, (bool, int)):
        raise DiscoveryError("Unsupported JSON value type.")


def _require_keys(obj: dict[str, Any], allowed: frozenset[str], label: str) -> None:
    extra = set(obj.keys()) - allowed
    if extra:
        raise DiscoveryError(f"Unexpected field(s) in {label}.")


def _require_str(value: Any, label: str, allow_none: bool = False) -> str | None:
    if value is None and allow_none:
        return None
    if not isinstance(value, str) or len(value) > 4096:
        raise DiscoveryError(f"Invalid type or length for {label}.")
    return value


def _require_iso_timestamp(value: Any, label: str, allow_none: bool = False) -> str | None:
    text = _require_str(value, label, allow_none=allow_none)
    if text is None:
        return None
    try:
        stamp = datetime.fromisoformat(text)
        if stamp.tzinfo is None or stamp.utcoffset() is None:
            raise ValueError
        return stamp.astimezone(timezone.utc).isoformat()
    except (ValueError, OverflowError):
        raise DiscoveryError(f"Invalid timezone-aware ISO-8601 timestamp for {label}.") from None


def _validate_address(value: Any, label: str) -> str | None:
    address = _require_str(value, label, allow_none=True)
    if address is not None:
        try:
            ipaddress.ip_address(address)
        except ValueError:
            raise DiscoveryError(f"Invalid IP address for {label}.") from None
    return address


def _validate_tls_parameters(version: str | None, cipher: str | None, extended: bool = False) -> None:
    versions = {"TLSv1.2", "TLSv1.3"} if extended else {"TLSv1", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3", "SSLv3"}
    if version is not None and version not in versions:
        raise DiscoveryError("Invalid TLS protocol version.")
    if cipher is not None and not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", cipher):
        raise DiscoveryError("Invalid TLS cipher suite syntax.")


def _require_int(value: Any, label: str, allow_none: bool = False) -> int | None:
    if value is None and allow_none:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise DiscoveryError(f"Invalid type for {label}.")
    return value


def _require_bool(value: Any, label: str, allow_none: bool = False) -> bool | None:
    if value is None and allow_none:
        return None
    if not isinstance(value, bool):
        raise DiscoveryError(f"Invalid type for {label}.")
    return value


def _require_str_list(value: Any, label: str, allow_none: bool = False) -> list[str] | None:
    if value is None and allow_none:
        return None
    if (
        not isinstance(value, list)
        or len(value) > MAX_COLLECTION_ITEMS
        or not all(isinstance(x, str) for x in value)
    ):
        raise DiscoveryError(f"Invalid string list for {label}.")
    return list(value)


def _validate_algo_name(name: str, label: str) -> None:
    if (
        not name
        or len(name) > MAX_ALGORITHM_NAME_BYTES
        or not _ALGO_NAME_RE.fullmatch(name)
    ):
        raise DiscoveryError(f"Invalid algorithm identifier in {label}.")


def parse_snapshot_json(raw: bytes) -> dict[str, Any]:
    """Strictly parse and validate an untrusted collector JSON snapshot."""
    if not raw or len(raw) > MAX_SNAPSHOT_BYTES:
        raise DiscoveryError("Empty or oversized snapshot file.")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise DiscoveryError("Snapshot is not valid UTF-8.") from None
    try:
        data = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite,
        )
    except (json.JSONDecodeError, ValueError, RecursionError):
        raise DiscoveryError("Malformed or excessively nested JSON snapshot.") from None
    if not isinstance(data, dict):
        raise DiscoveryError("Snapshot root must be a JSON object.")
    _check_depth_and_values(data)
    return validate_snapshot_record(data)


def _validate_certificate_dict(cert: Any, label: str = "certificate") -> None:
    if not isinstance(cert, dict):
        raise DiscoveryError(f"{label} must be a JSON object.")
    _require_keys(cert, _CERT_KEYS, label)
    fp = _require_str(cert.get("fingerprint_sha256"), f"{label}.fingerprint_sha256")
    if fp is None or not _HEX64_RE.fullmatch(fp):
        raise DiscoveryError(f"Invalid {label} SHA-256 fingerprint.")
    _require_iso_timestamp(cert.get("not_before"), f"{label}.not_before", allow_none=True)
    _require_iso_timestamp(cert.get("not_after"), f"{label}.not_after", allow_none=True)
    family = _require_str(cert.get("public_key_family"), f"{label}.public_key_family")
    if family not in _VALID_PUBLIC_KEY_FAMILIES:
        raise DiscoveryError("Invalid public key family.")
    before = _require_iso_timestamp(cert.get("not_before"), f"{label}.not_before", allow_none=True)
    after = _require_iso_timestamp(cert.get("not_after"), f"{label}.not_after", allow_none=True)
    if before and after and datetime.fromisoformat(before) > datetime.fromisoformat(after):
        raise DiscoveryError("Inverted certificate validity.")
    bits = _require_int(cert.get("public_key_bits"), f"{label}.public_key_bits", allow_none=True)
    if bits is not None and not 1 <= bits <= MAX_KEY_BITS:
        raise DiscoveryError(f"Invalid {label}.public_key_bits.")
    _require_str(cert.get("signature_algorithm_oid"), f"{label}.signature_algorithm_oid", allow_none=True)
    _require_str(cert.get("signature_hash"), f"{label}.signature_hash", allow_none=True)
    _require_str(cert.get("pqc_public_key_signal"), f"{label}.pqc_public_key_signal", allow_none=True)


def _validate_finding_dict(item: Any) -> None:
    if not isinstance(item, dict):
        raise DiscoveryError("finding entry must be a JSON object.")
    _require_keys(item, _FINDING_KEYS, "finding")
    _require_str(item.get("rule_id"), "finding.rule_id")
    _require_str(item.get("rules_version"), "finding.rules_version", allow_none=True)
    _require_str(item.get("category"), "finding.category", allow_none=True)
    _require_str(item.get("reference_basis"), "finding.reference_basis", allow_none=True)
    _require_str(item.get("severity"), "finding.severity")
    _require_str(item.get("confidence"), "finding.confidence", allow_none=True)
    _require_str(item.get("detail"), "finding.detail")
    ev = item.get("evidence")
    if ev is not None and not isinstance(ev, str):
        _require_str_list(ev, "finding.evidence")
    _require_str(item.get("reference"), "finding.reference", allow_none=True)


def _validate_tls_extended_record(record: dict[str, Any]) -> dict[str, Any]:
    _require_keys(record, _TLS_EXT_TOP_KEYS, "tls_extended_snapshot")
    _require_str(record.get("tool_version"), "tool_version", allow_none=True)
    _require_str(record.get("rules_version"), "rules_version", allow_none=True)
    _require_iso_timestamp(record.get("observed_at"), "observed_at", allow_none=True)
    status = _require_str(record.get("status"), "status")
    if status not in {"observed", "partial", "error"}:
        raise DiscoveryError("Invalid observation status.")
    completeness = _require_str(
        record.get("observation_completeness"), "observation_completeness", allow_none=True
    )
    if completeness is not None and completeness not in _VALID_COMPLETENESS:
        raise DiscoveryError("Invalid observation completeness.")
    if status in {"partial", "error"} and completeness in _COMPLETE_COMPLETENESS_VALUES:
        raise DiscoveryError("Partial or failed record cannot claim complete observation status.")
    _require_bool(record.get("authenticated"), "authenticated", allow_none=True)
    _require_str(record.get("coverage"), "coverage", allow_none=True)
    _require_str_list(record.get("limitations"), "limitations", allow_none=True)

    source = record.get("source")
    if not isinstance(source, dict) or source.get("type") != "tls_endpoint":
        raise DiscoveryError("0.2-tls-extended source.type must be tls_endpoint.")
    _require_keys(source, _SOURCE_KEYS_BY_TYPE["tls_endpoint"], "source")
    host = _require_str(source.get("host"), "source.host")
    if not host:
        raise DiscoveryError("source.host must be non-empty.")
    validate_host(host)
    port = _require_int(source.get("port"), "source.port")
    if port is None or not 1 <= port <= 65535:
        raise DiscoveryError("Invalid source.port.")
    src_connected = _validate_address(source.get("connected_address"), "source.connected_address")

    policy = record.get("policy_notes")
    if policy is not None:
        if not isinstance(policy, dict):
            raise DiscoveryError("policy_notes must be an object.")
        _require_keys(policy, _TLS_EXT_POLICY_KEYS, "policy_notes")
        for flag in ("tls10_tls11_probed", "insecure_fallback_allowed"):
            if flag in policy and policy[flag] is not False:
                raise DiscoveryError("Contradictory TLS probe policy.")
        if "deprecated_probe_status" in policy and policy["deprecated_probe_status"] != "not_probed_policy":
            raise DiscoveryError("Contradictory deprecated protocol policy.")

    probes = record.get("probes")
    if not isinstance(probes, list) or not 1 <= len(probes) <= MAX_TOTAL_PROBES:
        raise DiscoveryError("probes must contain between 1 and MAX_TOTAL_PROBES entries.")

    budget = record.get("probe_budget")
    if budget is not None:
        if not isinstance(budget, dict):
            raise DiscoveryError("probe_budget must be an object.")
        _require_keys(budget, _TLS_EXT_BUDGET_KEYS, "probe_budget")
        max_total = _require_int(budget.get("max_total_connect_attempts"), "probe_budget.max_total_connect_attempts", allow_none=True)
        max_probes = _require_int(budget.get("max_total_probes"), "probe_budget.max_total_probes", allow_none=True)
        used = _require_int(budget.get("tcp_attempts_used"), "probe_budget.tcp_attempts_used", allow_none=True)
        recorded = _require_int(budget.get("probes_recorded"), "probe_budget.probes_recorded", allow_none=True)
        if max_total is not None and not 1 <= max_total <= MAX_TOTAL_CONNECT_ATTEMPTS:
            raise DiscoveryError("probe_budget.max_total_connect_attempts invalid.")
        if max_probes is not None and not 1 <= max_probes <= MAX_TOTAL_PROBES:
            raise DiscoveryError("probe_budget.max_total_probes invalid.")
        if used is not None and not 0 <= used <= (max_total or MAX_TOTAL_CONNECT_ATTEMPTS):
            raise DiscoveryError("probe_budget.tcp_attempts_used exceeded safety bound.")
        if recorded is not None and recorded != len(probes):
            raise DiscoveryError("probe_budget.probes_recorded does not match len(probes).")

    seen_probe_ids: set[str] = set()
    baseline_addr: str | None = None
    baseline_ok = False

    for idx, probe in enumerate(probes):
        if not isinstance(probe, dict):
            raise DiscoveryError("probe entry must be an object.")
        _require_keys(probe, _TLS_EXT_PROBE_KEYS, "probe")
        pid = _require_str(probe.get("probe_id"), "probe.probe_id")
        if not pid or pid in seen_probe_ids:
            raise DiscoveryError("probe.probe_id must be non-empty and unique.")
        seen_probe_ids.add(pid)
        pkind = _require_str(probe.get("probe_kind"), "probe.probe_kind")
        if pkind not in _VALID_PROBE_KINDS:
            raise DiscoveryError("Invalid probe.probe_kind.")
        if idx == 0:
            if pkind != "baseline":
                raise DiscoveryError("First probe must be baseline.")
        elif pkind == "baseline":
            raise DiscoveryError("Only one baseline probe is permitted, and it must appear first.")

        outcome = _require_str(probe.get("outcome"), "probe.outcome")
        if outcome not in PROBE_OUTCOMES:
            raise DiscoveryError("Invalid probe.outcome.")
        pstatus = _require_str(probe.get("status"), "probe.status")
        if pstatus not in {"observed", "partial", "error"}:
            raise DiscoveryError("Invalid probe.status.")
        pcomp = _require_str(probe.get("observation_completeness"), "probe.observation_completeness", allow_none=True)
        if pstatus in {"partial", "error"} and pcomp in _COMPLETE_COMPLETENESS_VALUES:
            raise DiscoveryError("Partial or failed probe cannot claim complete observation status.")
        _require_iso_timestamp(probe.get("observed_at"), "probe.observed_at", allow_none=True)
        paddr = _validate_address(probe.get("connected_address"), "probe.connected_address")
        peer_val = _require_str(probe.get("peer_validation"), "probe.peer_validation", allow_none=True)
        chain_status = _require_str(probe.get("chain_status"), "probe.chain_status", allow_none=True)
        if peer_val is not None and peer_val not in _VALID_REPORTED_PEER_VALIDATION:
            raise DiscoveryError("Invalid probe peer validation.")
        if chain_status is not None and chain_status not in {"empty", "chain_unavailable_on_runtime", "unavailable", "complete_runtime_chain", "truncated", "incomplete"}:
            raise DiscoveryError("Invalid chain status.")
        pqc_ke = _require_str(probe.get("pqc_key_establishment_signal"), "probe.pqc_key_establishment_signal", allow_none=True)
        if pqc_ke is not None and pqc_ke != "unknown":
            raise DiscoveryError("0.2-tls-extended requires pqc_key_establishment_signal to remain unknown.")
        _require_str_list(probe.get("limitations"), "probe.limitations", allow_none=True)

        if idx == 0:
            baseline_addr = paddr
            baseline_ok = outcome == "supported_verified"
            if src_connected is not None and paddr is not None and src_connected != paddr:
                raise DiscoveryError("source.connected_address does not match baseline connected_address.")
        else:
            if not baseline_ok and outcome == "supported_verified":
                raise DiscoveryError("Subsequent probe cannot succeed after a failed baseline.")
            if baseline_addr is not None and paddr is not None and paddr != baseline_addr:
                raise DiscoveryError("Subsequent probe connected_address does not match pinned baseline address.")

        req = probe.get("requested")
        if not isinstance(req, dict):
            raise DiscoveryError("probe.requested must be an object.")
        _require_keys(req, _TLS_EXT_REQ_KEYS, "probe.requested")
        req_ver = _require_str(req.get("protocol_version"), "probe.requested.protocol_version", allow_none=True)
        req_cipher = _require_str(req.get("cipher_suite"), "probe.requested.cipher_suite", allow_none=True)

        # Consistency between probe_kind and requested parameters.
        if pkind == "baseline":
            if req_ver is not None or req_cipher is not None:
                raise DiscoveryError("Baseline probe must not specify requested version or cipher.")
        elif pkind == "protocol_version":
            if req_ver not in {"TLSv1.2", "TLSv1.3"} or req_cipher is not None:
                raise DiscoveryError("protocol_version probe requires TLSv1.2/TLSv1.3 and null cipher_suite.")
        elif pkind == "tls12_cipher":
            if req_ver != "TLSv1.2" or not req_cipher:
                raise DiscoveryError("tls12_cipher probe requires TLSv1.2 and a requested cipher_suite.")

        neg = probe.get("negotiated")
        if neg is not None:
            if not isinstance(neg, dict):
                raise DiscoveryError("probe.negotiated must be an object.")
            _require_keys(neg, _TLS_EXT_NEG_KEYS, "probe.negotiated")
            _require_str(neg.get("protocol_version"), "probe.negotiated.protocol_version", allow_none=True)
            _require_str(neg.get("cipher_suite"), "probe.negotiated.cipher_suite", allow_none=True)
            sbits = _require_int(neg.get("reported_cipher_secret_bits"), "probe.negotiated.reported_cipher_secret_bits", allow_none=True)
            if sbits is not None and not 1 <= sbits <= MAX_CIPHER_SECRET_BITS:
                raise DiscoveryError("Impossible reported_cipher_secret_bits value.")
            kex_grp = _require_str(neg.get("key_exchange_group"), "probe.negotiated.key_exchange_group", allow_none=True)
            if kex_grp is not None and kex_grp != "unknown_not_exposed_by_runtime":
                raise DiscoveryError("0.2-tls-extended requires key_exchange_group to remain unknown_not_exposed_by_runtime.")

        if neg is not None:
            _validate_tls_parameters(neg.get("protocol_version"), neg.get("cipher_suite"), extended=True)

        # Outcome / status / completeness / verification consistency (all 7 outcomes).
        if outcome == "supported_verified":
            if pstatus != "observed" or pcomp != "leaf_and_negotiated_tls" or peer_val != "verified_by_runtime":
                raise DiscoveryError("supported_verified probe has contradictory status, completeness, or peer_validation.")
            if probe.get("certificate") is None or neg is None or not neg.get("protocol_version") or not neg.get("cipher_suite"):
                raise DiscoveryError("supported_verified probe must include certificate and negotiated evidence.")
            if pkind == "protocol_version" and neg.get("protocol_version") != req_ver:
                raise DiscoveryError("supported_verified protocol_version probe does not match requested version.")
            if pkind == "tls12_cipher":
                if neg.get("protocol_version") != "TLSv1.2" or neg.get("cipher_suite") != req_cipher:
                    raise DiscoveryError("supported_verified TLS 1.2 cipher probe does not match requested cipher.")
        elif outcome == "verification_failed":
            if pstatus != "error" or pcomp != "failed" or peer_val != "failed":
                raise DiscoveryError("verification_failed probe has contradictory status or peer_validation.")
        elif outcome in {"handshake_failed", "timed_out"}:
            if pstatus not in {"partial", "error"} or pcomp not in {"incomplete", "failed"}:
                raise DiscoveryError(f"{outcome} probe cannot claim observed status or complete coverage.")
        elif outcome in {"not_probed_policy", "not_attempted_budget", "unavailable_in_local_runtime"}:
            if pstatus != "partial" or pcomp != "incomplete":
                raise DiscoveryError("Skipped probe must be partial/incomplete.")
            if neg is not None or probe.get("certificate") is not None:
                raise DiscoveryError("Skipped probe must not carry negotiated or certificate evidence.")

        # A partial mismatch or missing leaf may be retained as a negative
        # observation, but must not be promoted to positive graph evidence.
        if outcome != "supported_verified":
            mismatch = (
                outcome == "handshake_failed" and pstatus == "partial" and neg is not None
                and (probe.get("certificate") is None or
                     (peer_val == "verified_by_runtime" and
                      ((req_ver is not None and neg.get("protocol_version") != req_ver) or
                       (req_cipher is not None and neg.get("cipher_suite") != req_cipher))))
            )
            if not mismatch and (neg is not None or probe.get("certificate") is not None or probe.get("chain_certificates")):
                raise DiscoveryError("Failed or skipped probe carries contradictory positive evidence.")
        leaf_fp: str | None = None
        if probe.get("certificate") is not None:
            _validate_certificate_dict(probe["certificate"], "probe.certificate")
            leaf_fp = probe["certificate"]["fingerprint_sha256"]

        chain = probe.get("chain_certificates")
        if chain is not None:
            if not isinstance(chain, list) or len(chain) > MAX_CHAIN_CERTS:
                raise DiscoveryError("chain_certificates exceeded safety bound.")
            seen_positions: set[int] = set()
            for member in chain:
                if not isinstance(member, dict):
                    raise DiscoveryError("chain member must be an object.")
                _require_keys(member, _TLS_EXT_CHAIN_MEMBER_KEYS, "chain_certificates[]")
                pos = _require_int(member.get("chain_position"), "chain_member.chain_position")
                if pos is None or not 0 <= pos < MAX_CHAIN_CERTS or pos in seen_positions:
                    raise DiscoveryError("Invalid or duplicate chain_member.chain_position.")
                seen_positions.add(pos)
                prov = _require_str(member.get("provenance"), "chain_member.provenance")
                role = _require_str(member.get("usage_role"), "chain_member.usage_role")
                _validate_certificate_dict(member.get("certificate"), "chain_member.certificate")
                if pos == 0:
                    if prov != "peer_leaf_presented" or role != "tls_server_leaf_certificate":
                        raise DiscoveryError("Chain position 0 must have peer_leaf_presented provenance and leaf role.")
                    if leaf_fp is not None and member["certificate"]["fingerprint_sha256"] != leaf_fp:
                        raise DiscoveryError("Chain position 0 does not match probe leaf certificate.")
                else:
                    if prov != "runtime_validated_chain_member" or role != "runtime_validated_chain_certificate":
                        raise DiscoveryError("Non-leaf chain member must have runtime_validated_chain_member provenance.")

            if seen_positions != set(range(len(chain))) or (chain and leaf_fp is None):
                raise DiscoveryError("Chain positions must be contiguous and bound to the peer leaf.")
            if chain_status in {"empty", "chain_unavailable_on_runtime", "unavailable"} and chain:
                raise DiscoveryError("Contradictory non-empty chain_certificates for empty/unavailable chain_status.")
            if chain_status in {"complete_runtime_chain", "truncated"} and not chain:
                raise DiscoveryError("Contradictory empty chain_certificates for complete/truncated chain_status.")

        pfindings = probe.get("findings")
        if pfindings is not None:
            if not isinstance(pfindings, list) or len(pfindings) > MAX_COLLECTION_ITEMS:
                raise DiscoveryError("probe.findings must be a bounded list.")
            for item in pfindings:
                _validate_finding_dict(item)

    # Top-level status consistency with probes.
    any_incomplete = any(p["status"] != "observed" for p in probes)
    expected_status = "error" if not baseline_ok else ("partial" if any_incomplete else "observed")
    if status != expected_status:
        raise DiscoveryError("Top-level status contradicts probe outcomes.")

    top_findings = record.get("findings")
    if top_findings is not None:
        if not isinstance(top_findings, list) or len(top_findings) > MAX_COLLECTION_ITEMS:
            raise DiscoveryError("findings must be a bounded list.")
        for item in top_findings:
            _validate_finding_dict(item)

    return record


_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
_LC_TOP_KEYS = frozenset({
    "schema_version",
    "tool_version",
    "observed_at",
    "source",
    "status",
    "observation_completeness",
    "authenticated",
    "scope",
    "coverage",
    "entries",
})
_LC_SOURCE_KEYS = frozenset({"type", "scan_id", "platform"})
_LC_SCOPE_KEYS = frozenset({"recursive", "include_paths", "local_confirmed"})
_LC_COVERAGE_KEYS = frozenset({
    "stop_reason",
    "entries_examined",
    "candidate_open_attempts",
    "bytes_read",
    "certificate_parse_attempts",
    "certificate_occurrences",
    "outcome_counts",
})
_LC_ENTRY_KEYS = frozenset({
    "entry_id",
    "depth",
    "outcome",
    "relative_path",
    "candidate_open_attempted",
    "bytes_read",
    "certificate_parse_attempts",
    "certificates",
})
_LC_OCC_KEYS = frozenset({"certificate", "findings"})
_LC_FINDING_KEYS = frozenset({"rule_id", "severity", "detail"})


_VERSION_TOKEN_RE = re.compile(r"^[A-Za-z0-9._+-]{1,32}$")
_OID_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)+$")
_SIG_HASH_RE = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")


def _require_exact_keys(obj: dict[str, Any], expected: frozenset[str], label: str) -> None:
    keys = set(obj.keys())
    if keys != expected:
        raise DiscoveryError(f"Missing or unexpected field(s) in {label}.")


def _require_utc_timestamp(value: Any, label: str) -> str:
    if not isinstance(value, str) or len(value) > 40 or not value.isascii():
        raise DiscoveryError(f"Invalid UTC timestamp for {label}.")
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        raise DiscoveryError(f"Invalid UTC timestamp for {label}.") from None
    offset = dt.utcoffset()
    if offset is None or offset.total_seconds() != 0:
        raise DiscoveryError(f"Timestamp for {label} must include explicit UTC offset.")
    return value


def _validate_lc_certificate_dict(cert: Any, label: str) -> None:
    if not isinstance(cert, dict):
        raise DiscoveryError(f"{label} must be a JSON object.")
    _require_exact_keys(cert, _CERT_KEYS, label)
    fp = _require_str(cert.get("fingerprint_sha256"), f"{label}.fingerprint_sha256")
    if fp is None or not _HEX64_RE.fullmatch(fp):
        raise DiscoveryError(f"Invalid {label} SHA-256 fingerprint.")
    nb = _require_utc_timestamp(cert.get("not_before"), f"{label}.not_before")
    na = _require_utc_timestamp(cert.get("not_after"), f"{label}.not_after")
    if datetime.fromisoformat(na) < datetime.fromisoformat(nb):
        raise DiscoveryError(f"{label}.not_after must not precede not_before.")
    family = _require_str(cert.get("public_key_family"), f"{label}.public_key_family")
    if family not in _VALID_PUBLIC_KEY_FAMILIES:
        raise DiscoveryError(f"Invalid {label}.public_key_family.")
    bits = _require_int(cert.get("public_key_bits"), f"{label}.public_key_bits", allow_none=True)
    if family in {"Ed25519", "Ed448"}:
        if bits is not None:
            raise DiscoveryError(f"{label}.public_key_bits must be null for {family}.")
    elif family in {"RSA", "EC", "DSA"}:
        if bits is None or not 1 <= bits <= MAX_KEY_BITS:
            raise DiscoveryError(f"Invalid {label}.public_key_bits for {family}.")
    elif bits is not None and not 1 <= bits <= MAX_KEY_BITS:
        raise DiscoveryError(f"Invalid {label}.public_key_bits.")
    oid = _require_str(cert.get("signature_algorithm_oid"), f"{label}.signature_algorithm_oid")
    if oid is None or len(oid) > 128 or not _OID_RE.fullmatch(oid):
        raise DiscoveryError(f"Invalid {label}.signature_algorithm_oid.")
    sig_hash = _require_str(cert.get("signature_hash"), f"{label}.signature_hash", allow_none=True)
    if sig_hash is not None and not _SIG_HASH_RE.fullmatch(sig_hash):
        raise DiscoveryError(f"Invalid {label}.signature_hash.")
    pqc = _require_str(cert.get("pqc_public_key_signal"), f"{label}.pqc_public_key_signal")
    expected_pqc = "classical_quantum_vulnerable" if family != "unknown" else "unknown"
    if pqc != expected_pqc:
        raise DiscoveryError(f"Inconsistent {label}.pqc_public_key_signal for key family.")


def _validate_local_certificates_record(record: dict[str, Any]) -> dict[str, Any]:
    _require_exact_keys(record, _LC_TOP_KEYS, "local_certificates_snapshot")
    if len(_serialize_snapshot(record)) > MAX_SERIALIZED_BYTES:
        raise DiscoveryError("0.2-local-certificates snapshot exceeds serialized size limit.")
    tool_version = _require_str(record.get("tool_version"), "tool_version")
    if tool_version is None or not _VERSION_TOKEN_RE.fullmatch(tool_version):
        raise DiscoveryError("Invalid tool_version token.")
    _require_utc_timestamp(record.get("observed_at"), "observed_at")
    status = _require_str(record.get("status"), "status")
    completeness = _require_str(record.get("observation_completeness"), "observation_completeness")
    if status not in {"observed", "partial", "error"}:
        raise DiscoveryError("Invalid status in 0.2-local-certificates.")
    if completeness not in {"selected_scope_enumerated", "incomplete", "failed"}:
        raise DiscoveryError("Invalid observation_completeness in 0.2-local-certificates.")
    if record.get("authenticated") is not False:
        raise DiscoveryError("0.2-local-certificates authenticated must be false.")

    source = record.get("source")
    if not isinstance(source, dict):
        raise DiscoveryError("source must be an object.")
    _require_exact_keys(source, _LC_SOURCE_KEYS, "source")
    if _require_str(source.get("type"), "source.type") != "local_certificate_directory":
        raise DiscoveryError("source.type must be local_certificate_directory.")
    scan_id = _require_str(source.get("scan_id"), "source.scan_id")
    if scan_id is None or not _HEX32_RE.fullmatch(scan_id):
        raise DiscoveryError("source.scan_id must be 32 lowercase hex characters.")
    platform_val = _require_str(source.get("platform"), "source.platform")
    if platform_val not in {"linux", "macos"}:
        raise DiscoveryError("source.platform must be linux or macos in Phase 1C-A1.")

    scope = record.get("scope")
    if not isinstance(scope, dict):
        raise DiscoveryError("scope must be an object.")
    _require_exact_keys(scope, _LC_SCOPE_KEYS, "scope")
    recursive = _require_bool(scope.get("recursive"), "scope.recursive")
    _require_bool(scope.get("include_paths"), "scope.include_paths")
    if scope.get("local_confirmed") is not True:
        raise DiscoveryError("scope.local_confirmed must be true.")

    cov = record.get("coverage")
    if not isinstance(cov, dict):
        raise DiscoveryError("coverage must be an object.")
    _require_exact_keys(cov, _LC_COVERAGE_KEYS, "coverage")
    stop_reason = _require_str(cov.get("stop_reason"), "coverage.stop_reason")
    if stop_reason not in STOP_REASONS:
        raise DiscoveryError("Invalid coverage.stop_reason.")
    entries_examined = _require_int(cov.get("entries_examined"), "coverage.entries_examined")
    open_attempts = _require_int(cov.get("candidate_open_attempts"), "coverage.candidate_open_attempts")
    bytes_read = _require_int(cov.get("bytes_read"), "coverage.bytes_read")
    parse_attempts = _require_int(cov.get("certificate_parse_attempts"), "coverage.certificate_parse_attempts")
    cert_occs = _require_int(cov.get("certificate_occurrences"), "coverage.certificate_occurrences")
    if (
        entries_examined is None or not 0 <= entries_examined <= MAX_ENTRIES_EXAMINED
        or open_attempts is None or not 0 <= open_attempts <= MAX_CANDIDATE_OPEN_ATTEMPTS
        or bytes_read is None or not 0 <= bytes_read <= MAX_TOTAL_BYTES_READ
        or parse_attempts is None or not 0 <= parse_attempts <= MAX_CERT_PARSE_ATTEMPTS
        or cert_occs is None or not 0 <= cert_occs <= MAX_CERT_OCCURRENCES
    ):
        raise DiscoveryError("Coverage counter outside allowed bounds.")

    oc = cov.get("outcome_counts")
    if not isinstance(oc, dict) or set(oc.keys()) != ENTRY_OUTCOMES_SET:
        raise DiscoveryError("coverage.outcome_counts must contain exact outcome enum keys.")
    for k, v in oc.items():
        iv = _require_int(v, f"outcome_counts.{k}")
        if iv is None or iv < 0:
            raise DiscoveryError("Outcome count must be a non-negative integer.")

    entries = record.get("entries")
    if not isinstance(entries, list) or len(entries) > MAX_ENTRIES_EXAMINED:
        raise DiscoveryError("entries must be a bounded list.")
    if len(entries) != entries_examined:
        raise DiscoveryError("coverage.entries_examined does not match len(entries).")

    sum_opens = 0
    sum_bytes = 0
    sum_parses = 0
    sum_occs = 0
    computed_counts = {k: 0 for k in ENTRY_OUTCOMES_SET}

    for idx, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            raise DiscoveryError("entry must be an object.")
        _require_exact_keys(entry, _LC_ENTRY_KEYS, "entry")
        eid = _require_int(entry.get("entry_id"), "entry.entry_id")
        if eid != idx:
            raise DiscoveryError("entry.entry_id must be consecutive starting at 1.")
        depth = _require_int(entry.get("depth"), "entry.depth")
        if depth is None or not 1 <= depth <= MAX_RECURSIVE_DEPTH:
            raise DiscoveryError("entry.depth outside allowed bounds.")
        if not recursive and depth != 1:
            raise DiscoveryError("Non-recursive scan entry depth must be 1.")
        outcome = _require_str(entry.get("outcome"), "entry.outcome")
        if outcome not in ENTRY_OUTCOMES_SET:
            raise DiscoveryError("Invalid entry.outcome.")
        computed_counts[outcome] += 1

        rel_path = entry.get("relative_path")
        if rel_path is not None:
            if not isinstance(rel_path, str):
                raise DiscoveryError("entry.relative_path must be string or null.")
            if not scope.get("include_paths"):
                raise DiscoveryError("entry.relative_path must be null when include_paths is false.")
            if _safe_relative_path(tuple(rel_path.split("/"))) != rel_path:
                raise DiscoveryError("Invalid entry.relative_path format.")

        open_att = _require_bool(entry.get("candidate_open_attempted"), "entry.candidate_open_attempted")
        ebytes = _require_int(entry.get("bytes_read"), "entry.bytes_read")
        eparses = _require_int(entry.get("certificate_parse_attempts"), "entry.certificate_parse_attempts")
        if ebytes is None or not 0 <= ebytes <= MAX_FILE_BYTES + 1:
            raise DiscoveryError("entry.bytes_read outside allowed bounds.")
        if eparses is None or not 0 <= eparses <= MAX_CERTS_PER_BUNDLE:
            raise DiscoveryError("entry.certificate_parse_attempts outside allowed bounds.")

        certs = entry.get("certificates")
        if not isinstance(certs, list) or len(certs) > MAX_CERTS_PER_BUNDLE:
            raise DiscoveryError("entry.certificates must be a bounded list.")

        if not open_att and (ebytes != 0 or eparses != 0):
            raise DiscoveryError("Unopened entry must not report bytes read or parse attempts.")
        if eparses > 0 and ebytes == 0:
            raise DiscoveryError("Parse attempts require non-zero bytes read.")

        if outcome == "observed":
            if not open_att or ebytes <= 0 or not certs or eparses != len(certs):
                raise DiscoveryError("observed entry has inconsistent work counters or certificates.")
        elif certs:
            raise DiscoveryError("Non-observed entry must not contain certificate evidence.")

        if outcome in {"directory_opened", "directory_enumeration_failed"}:
            if open_att or ebytes != 0 or eparses != 0:
                raise DiscoveryError("Directory entry must not report file open, read, or parse work.")
        elif outcome in INTENTIONAL_EXCLUSIONS and (ebytes != 0 or eparses != 0):
            raise DiscoveryError("Excluded entry must not report bytes read or parse attempts.")
        elif outcome == "invalid_format":
            if not open_att:
                raise DiscoveryError("invalid_format entry requires an opened file.")
        elif outcome in {"bundle_too_large", "metadata_unsupported"}:
            if not open_att or ebytes <= 0:
                raise DiscoveryError(f"{outcome} entry requires an opened file with bytes read.")
        elif outcome == "omitted_output_budget":
            if rel_path is not None:
                raise DiscoveryError("omitted_output_budget entry must not include relative_path.")
        elif outcome == "file_too_large" and eparses != 0:
            raise DiscoveryError("file_too_large entry must not report parse attempts.")

        for occ in certs:
            if not isinstance(occ, dict):
                raise DiscoveryError("certificate occurrence must be an object.")
            _require_exact_keys(occ, _LC_OCC_KEYS, "certificate_occurrence")
            _validate_lc_certificate_dict(occ.get("certificate"), "occurrence.certificate")
            fnds = occ.get("findings")
            if not isinstance(fnds, list) or len(fnds) > len(FIXED_CERT_FINDINGS):
                raise DiscoveryError("occurrence.findings must be a bounded list.")
            seen_rules: set[str] = set()
            for fnd in fnds:
                if not isinstance(fnd, dict):
                    raise DiscoveryError("occurrence finding must be an object.")
                _require_exact_keys(fnd, _LC_FINDING_KEYS, "occurrence.finding")
                rid = _require_str(fnd.get("rule_id"), "finding.rule_id")
                sev = _require_str(fnd.get("severity"), "finding.severity")
                det = _require_str(fnd.get("detail"), "finding.detail")
                if rid not in FIXED_CERT_FINDINGS or rid in seen_rules:
                    raise DiscoveryError("Unknown or duplicate certificate finding rule_id.")
                exp_sev, exp_det = FIXED_CERT_FINDINGS[rid]
                if sev != exp_sev or det != exp_det:
                    raise DiscoveryError("Certificate finding severity or detail mismatch.")
                seen_rules.add(rid)

        sum_opens += 1 if open_att else 0
        sum_bytes += ebytes
        sum_parses += eparses
        sum_occs += len(certs)

    if (
        sum_opens != open_attempts
        or sum_bytes != bytes_read
        or sum_parses != parse_attempts
        or sum_occs != cert_occs
        or computed_counts != oc
    ):
        raise DiscoveryError("Coverage counters do not match entry totals.")

    if stop_reason == "root_enumeration_error" and entries_examined == 0:
        exp_status, exp_comp = "error", "failed"
    elif stop_reason != "finished" or any(
        e["outcome"] not in (INTENTIONAL_EXCLUSIONS | {"observed", "directory_opened"})
        for e in entries
    ):
        exp_status, exp_comp = "partial", "incomplete"
    else:
        exp_status, exp_comp = "observed", "selected_scope_enumerated"

    if status != exp_status or completeness != exp_comp:
        raise DiscoveryError("Top-level status or completeness contradicts scan entries/stop_reason.")

    return record


def validate_snapshot_record(record: dict[str, Any]) -> dict[str, Any]:
    """Validate a collector record dict against strict semantic & schema rules."""
    if not isinstance(record, dict):
        raise DiscoveryError("Snapshot record must be a JSON object.")
    _check_depth_and_values(record)

    # Legacy CLI error output (no schema_version, source, or timestamp).
    if "schema_version" not in record:
        if set(record.keys()) <= _LEGACY_ERROR_KEYS and record.get("status") == "error":
            _require_str(record.get("message"), "error.message", allow_none=True)
            return record
        raise DiscoveryError("Missing or unsupported schema_version.")

    schema = _require_str(record.get("schema_version"), "schema_version")
    if schema == TLS_EXTENDED_SCHEMA_VERSION:
        return _validate_tls_extended_record(record)
    if schema == LOCAL_CERTS_SCHEMA_VERSION:
        return _validate_local_certificates_record(record)
    if schema not in SUPPORTED_INPUT_SCHEMAS:
        raise DiscoveryError("Unsupported snapshot schema_version.")

    _require_keys(record, _TOP_LEVEL_KEYS, "snapshot")

    _require_str(record.get("tool_version"), "tool_version", allow_none=True)
    _require_str(record.get("rules_version"), "rules_version", allow_none=True)
    _require_iso_timestamp(record.get("observed_at"), "observed_at", allow_none=True)
    status = _require_str(record.get("status"), "status")
    if status not in {"observed", "partial", "error"}:
        raise DiscoveryError("Invalid observation status.")
    completeness = _require_str(
        record.get("observation_completeness"), "observation_completeness", allow_none=True
    )
    if completeness is not None and completeness not in _VALID_COMPLETENESS:
        raise DiscoveryError("Invalid observation completeness.")
    if status in {"partial", "error"} and completeness in _COMPLETE_COMPLETENESS_VALUES:
        raise DiscoveryError("Partial or failed record cannot claim complete observation status.")

    _require_bool(record.get("authenticated"), "authenticated", allow_none=True)
    _require_str(record.get("coverage"), "coverage", allow_none=True)
    _require_str_list(record.get("limitations"), "limitations", allow_none=True)

    source = record.get("source")
    if not isinstance(source, dict):
        raise DiscoveryError("Snapshot source must be a JSON object.")
    source_type = _require_str(source.get("type"), "source.type")
    if source_type not in _SOURCE_KEYS_BY_TYPE:
        raise DiscoveryError("Unsupported source.type.")
    _require_keys(source, _SOURCE_KEYS_BY_TYPE[source_type], "source")
    if source_type == "public_certificate_file":
        _require_str(source.get("source_label"), "source.source_label", allow_none=True)
    else:
        host = _require_str(source.get("host"), "source.host")
        if not host:
            raise DiscoveryError("source.host must be non-empty.")
        validate_host(host)
        port = _require_int(source.get("port"), "source.port")
        if port is None or not 1 <= port <= 65535:
            raise DiscoveryError("Invalid source.port.")
        if source_type == "ssh_endpoint":
            _validate_address(source.get("connected_address"), "source.connected_address")

    if source_type == "public_certificate_file":
        if record.get("negotiated_tls") is not None or record.get("ssh") is not None:
            raise DiscoveryError("Unexpected TLS/SSH fields on certificate file record.")
    elif source_type == "tls_endpoint":
        if record.get("ssh") is not None:
            raise DiscoveryError("Unexpected SSH fields on TLS endpoint record.")
    elif source_type == "ssh_endpoint":
        if record.get("certificate") is not None or record.get("negotiated_tls") is not None:
            raise DiscoveryError("Unexpected certificate/TLS fields on SSH endpoint record.")

    cert = record.get("certificate")
    if cert is not None:
        _validate_certificate_dict(cert)
    if status != "observed" and source_type in {"tls_endpoint", "public_certificate_file"} and (cert is not None or record.get("negotiated_tls") is not None):
        raise DiscoveryError("Failed or partial legacy record carries positive evidence.")

    tls = record.get("negotiated_tls")
    if tls is not None:
        if not isinstance(tls, dict):
            raise DiscoveryError("negotiated_tls must be a JSON object.")
        _require_keys(tls, _TLS_KEYS, "negotiated_tls")
        _require_str(tls.get("version"), "negotiated_tls.version", allow_none=True)
        _require_str(tls.get("cipher_suite"), "negotiated_tls.cipher_suite", allow_none=True)
        peer = _require_str(tls.get("peer_validation"), "negotiated_tls.peer_validation", allow_none=True)
        if peer is not None and peer not in _VALID_REPORTED_PEER_VALIDATION:
            raise DiscoveryError("Invalid TLS peer validation.")
        _validate_tls_parameters(tls.get("version"), tls.get("cipher_suite"))

    ssh = record.get("ssh")
    if ssh is not None:
        if not isinstance(ssh, dict):
            raise DiscoveryError("ssh must be a JSON object.")
        _require_keys(ssh, _SSH_KEYS, "ssh")
        _require_str(ssh.get("protocol_version"), "ssh.protocol_version")
        _require_int(ssh.get("pre_banner_lines_skipped"), "ssh.pre_banner_lines_skipped", allow_none=True)
        _require_bool(ssh.get("banner_included"), "ssh.banner_included", allow_none=True)
        banner = _require_str(ssh.get("raw_banner"), "ssh.raw_banner", allow_none=True)
        proto = ssh["protocol_version"]
        if not re.fullmatch(r"[0-9]{1,8}\.[0-9]{1,8}", proto):
            raise DiscoveryError("Invalid SSH version.")
        if bool(banner is not None) != bool(ssh.get("banner_included")):
            raise DiscoveryError("Contradictory SSH banner flag.")
        if banner is not None and (len(banner) > 255 or not banner.startswith(f"SSH-{proto}-") or any(ord(c) < 32 or ord(c) > 126 for c in banner)):
            raise DiscoveryError("Invalid SSH banner.")
        _require_bool(ssh.get("first_kex_packet_follows"), "ssh.first_kex_packet_follows", allow_none=True)
        _require_str_list(ssh.get("languages_client_to_server"), "ssh.languages_client_to_server", allow_none=True)
        _require_str_list(ssh.get("languages_server_to_client"), "ssh.languages_server_to_client", allow_none=True)
        _require_str(ssh.get("host_key_sizes"), "ssh.host_key_sizes", allow_none=True)
        if ssh.get("negotiated_algorithms") is not None:
            raise DiscoveryError("SSH Stage 1 negotiated_algorithms must be null.")
        if ssh.get("verified_host_keys") is not None:
            raise DiscoveryError("SSH Stage 1 verified_host_keys must be null.")
        adv = ssh.get("advertised_algorithms")
        if adv is not None:
            if not isinstance(adv, dict):
                raise DiscoveryError("ssh.advertised_algorithms must be a JSON object.")
            _require_keys(adv, _SSH_ADV_KEYS, "ssh.advertised_algorithms")
            for k in _SSH_ADV_KEYS:
                names = _require_str_list(adv.get(k), f"ssh.advertised_algorithms.{k}")
                if not names:
                    raise DiscoveryError(f"Mandatory SSH list '{k}' must be non-empty.")
                for name in names:
                    _validate_algo_name(name, k)
        if adv is not None and (proto not in {"2.0", "1.99"} or all(name in KNOWN_PROTOCOL_EXTENSIONS for name in adv["kex_algorithms"])):
            raise DiscoveryError("Contradictory SSH KEX evidence.")
        exts = ssh.get("protocol_extensions")
        if exts is not None:
            if not isinstance(exts, list) or len(exts) > MAX_COLLECTION_ITEMS:
                raise DiscoveryError("ssh.protocol_extensions must be a bounded list.")
            for ext in exts:
                if not isinstance(ext, dict):
                    raise DiscoveryError("protocol extension entry must be an object.")
                _require_keys(ext, _SSH_EXT_KEYS, "ssh.protocol_extensions[]")
                ind = _require_str(ext.get("indicator"), "protocol_extension.indicator")
                if ind is not None:
                    _validate_algo_name(ind, "protocol_extension.indicator")
                if ext.get("source_list") != "kex_algorithms" or adv is None:
                    raise DiscoveryError("Contradictory SSH extension provenance.")
                _require_str(ext.get("purpose"), "protocol_extension.purpose", allow_none=True)
                _require_str(ext.get("reference"), "protocol_extension.reference", allow_none=True)

    if status == "observed":
        if source_type == "public_certificate_file" and cert is None:
            raise DiscoveryError("Observed certificate file record must include certificate metadata.")
        if source_type == "tls_endpoint":
            if cert is None or tls is None or not tls.get("version") or not tls.get("cipher_suite"):
                raise DiscoveryError("Observed TLS record must include certificate and negotiated TLS evidence.")
        if source_type == "ssh_endpoint":
            if ssh is None or ssh.get("advertised_algorithms") is None:
                raise DiscoveryError("Observed SSH Stage 1 record must include advertised_algorithms evidence.")

    assessment = record.get("assessment")
    if assessment is not None:
        if not isinstance(assessment, dict):
            raise DiscoveryError("assessment must be a JSON object.")
        _require_keys(assessment, _ASSESSMENT_KEYS, "assessment")
        _require_str(assessment.get("rules_version"), "assessment.rules_version", allow_none=True)
        _require_str(assessment.get("pqc_kex_signal"), "assessment.pqc_kex_signal", allow_none=True)
        ac = assessment.get("algorithm_classifications")
        if ac is not None:
            if not isinstance(ac, dict):
                raise DiscoveryError("assessment.algorithm_classifications must be an object.")
            for group_name, group_map in ac.items():
                if not isinstance(group_name, str) or not isinstance(group_map, dict):
                    raise DiscoveryError("Invalid algorithm_classifications structure.")
                for status_name, algo_names in group_map.items():
                    if not isinstance(status_name, str) or status_name not in _VALID_CLASSIFICATIONS:
                        raise DiscoveryError("Invalid algorithm classification value.")
                    _require_str_list(algo_names, f"algorithm_classifications.{group_name}.{status_name}")

    findings = record.get("findings")
    if findings is not None:
        if not isinstance(findings, list) or len(findings) > MAX_COLLECTION_ITEMS:
            raise DiscoveryError("findings must be a bounded list.")
        for item in findings:
            if not isinstance(item, dict):
                raise DiscoveryError("finding entry must be a JSON object.")
            _require_keys(item, _FINDING_KEYS, "finding")
            _require_str(item.get("rule_id"), "finding.rule_id")
            _require_str(item.get("rules_version"), "finding.rules_version", allow_none=True)
            _require_str(item.get("category"), "finding.category", allow_none=True)
            _require_str(item.get("reference_basis"), "finding.reference_basis", allow_none=True)
            _require_str(item.get("severity"), "finding.severity")
            _require_str(item.get("confidence"), "finding.confidence", allow_none=True)
            _require_str(item.get("detail"), "finding.detail")
            ev = item.get("evidence")
            if ev is not None and not isinstance(ev, str):
                _require_str_list(ev, "finding.evidence")
            _require_str(item.get("reference"), "finding.reference", allow_none=True)

    return record


def load_snapshot_file(path: Path) -> bytes:
    """Safely read one regular snapshot JSON file without following symlinks."""
    try:
        if path.is_symlink() or not stat.S_ISREG(path.stat().st_mode):
            raise DiscoveryError("Supply a regular JSON snapshot file, not a link.")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise DiscoveryError("Supply a regular JSON snapshot file.")
            data = handle.read(MAX_SNAPSHOT_BYTES + 1)
    except OSError:
        raise DiscoveryError("Could not read the snapshot file.") from None
    if not data or len(data) > MAX_SNAPSHOT_BYTES:
        raise DiscoveryError("Empty or oversized snapshot file.")
    return data


def _put_unique(registry: dict[str, dict[str, Any]], key: str, value: dict[str, Any], label: str) -> str:
    existing = registry.get(key)
    if existing is not None:
        if canonical_json_bytes(existing) != canonical_json_bytes(value):
            raise DiscoveryError(f"Identifier collision or conflicting {label} record detected.")
        return key
    registry[key] = value
    return key


def _default_completeness(status: str, observed_default: str) -> str:
    if status == "error":
        return "failed"
    if status == "partial":
        return "incomplete"
    return observed_default


def _ssh_algo_classification_lookup(assessment: dict[str, Any] | None) -> dict[str, dict[str, str]]:
    lookup: dict[str, dict[str, str]] = {}
    if not assessment:
        return lookup
    ac = assessment.get("algorithm_classifications")
    if not isinstance(ac, dict):
        return lookup
    for group_name, status_map in ac.items():
        group_lookup: dict[str, str] = {}
        for status_name, names in status_map.items():
            for algo in names:
                group_lookup[algo] = status_name
        lookup[group_name] = group_lookup
    return lookup


class _StagingBatch:
    """Atomic staging buffer enforcing aggregate limits BEFORE allocation."""

    def __init__(self, parent: InventoryBuilder) -> None:
        self.parent = parent
        self.sources: dict[str, dict[str, Any]] = {}
        self.assets: dict[str, dict[str, Any]] = {}
        self.capabilities: dict[str, dict[str, Any]] = {}
        self.observations: dict[str, dict[str, Any]] = {}
        self.findings: dict[str, dict[str, Any]] = {}
        self.relationships: dict[str, dict[str, Any]] = {}

    def _stage_unique(
        self,
        staged: dict[str, dict[str, Any]],
        existing_map: dict[str, dict[str, Any]],
        limit: int,
        key: str,
        value: dict[str, Any],
        label: str,
    ) -> str:
        if key in existing_map:
            if canonical_json_bytes(existing_map[key]) != canonical_json_bytes(value):
                raise DiscoveryError(f"Conflicting {label} metadata detected.")
            return key
        if key not in staged:
            projected = len(existing_map) + len(staged) + 1
            if projected > limit:
                raise DiscoveryError(f"Aggregate {label} count exceeded safety limit.")
            staged[key] = value
            return key
        if canonical_json_bytes(staged[key]) != canonical_json_bytes(value):
            raise DiscoveryError(f"Conflicting {label} metadata detected.")
        return key

    def add_source(self, src_id: str, rec: dict[str, Any]) -> str:
        return self._stage_unique(self.sources, self.parent.sources, MAX_TOTAL_SOURCES, src_id, rec, "source")

    def add_asset(self, asset_id: str, rec: dict[str, Any]) -> str:
        return self._stage_unique(self.assets, self.parent.assets, MAX_TOTAL_ASSETS, asset_id, rec, "asset")

    def add_capability(self, cap_id: str, rec: dict[str, Any]) -> str:
        return self._stage_unique(
            self.capabilities, self.parent.capabilities, MAX_TOTAL_CAPABILITIES, cap_id, rec, "capability"
        )

    def add_observation(self, obs_id: str, rec: dict[str, Any]) -> str:
        return self._stage_unique(
            self.observations, self.parent.observations, MAX_TOTAL_OBSERVATIONS, obs_id, rec, "observation"
        )

    def add_finding(self, fnd_id: str, rec: dict[str, Any]) -> str:
        return self._stage_unique(self.findings, self.parent.findings, MAX_TOTAL_FINDINGS, fnd_id, rec, "finding")

    def add_relationship(self, rel_id: str, rec: dict[str, Any]) -> str:
        return self._stage_unique(
            self.relationships, self.parent.relationships, MAX_TOTAL_RELATIONSHIPS, rel_id, rec, "relationship"
        )

    def commit(self) -> None:
        self.parent.sources.update(self.sources)
        self.parent.assets.update(self.assets)
        self.parent.capabilities.update(self.capabilities)
        self.parent.observations.update(self.observations)
        self.parent.findings.update(self.findings)
        self.parent.relationships.update(self.relationships)


class InventoryBuilder:
    """Builds a deduplicated, provenance-preserving 0.2-inventory object."""

    def __init__(self, declared_scope: str | None = None) -> None:
        if declared_scope is not None and (not isinstance(declared_scope, str) or len(declared_scope) > 1024):
            raise DiscoveryError("Declared scope must be a string of at most 1024 characters.")
        self.declared_scope = declared_scope
        self.sources: dict[str, dict[str, Any]] = {}
        self.assets: dict[str, dict[str, Any]] = {}
        self.capabilities: dict[str, dict[str, Any]] = {}
        self.observations: dict[str, dict[str, Any]] = {}
        self.findings: dict[str, dict[str, Any]] = {}
        self.relationships: dict[str, dict[str, Any]] = {}

    def _add_relationship(
        self,
        batch: _StagingBatch,
        from_id: str,
        relation: str,
        to_id: str,
        observation_id: str,
        context: dict[str, Any] | None = None,
    ) -> str:
        rel_core: dict[str, Any] = {
            "from_id": from_id,
            "relation": relation,
            "to_id": to_id,
            "observation_id": observation_id,
        }
        if context:
            rel_core["context"] = context
        rel_id = deterministic_id("relationship", rel_core)
        return batch.add_relationship(rel_id, {"relationship_id": rel_id, **rel_core})

    def _add_certificate_asset(self, batch: _StagingBatch, cert_raw: dict[str, Any]) -> str:
        fp = cert_raw["fingerprint_sha256"]
        asset_id = f"asset_cert:{fp}"
        asset_core = {
            "asset_type": "certificate",
            "fingerprint_sha256": fp,
            "not_before": cert_raw.get("not_before"),
            "not_after": cert_raw.get("not_after"),
            "public_key_family": cert_raw["public_key_family"],
            "public_key_bits": cert_raw.get("public_key_bits"),
            "signature_algorithm_oid": cert_raw.get("signature_algorithm_oid"),
            "signature_hash": cert_raw.get("signature_hash"),
        }
        return batch.add_asset(asset_id, {"asset_id": asset_id, **asset_core})

    def _add_finding(
        self,
        batch: _StagingBatch,
        raw_finding: dict[str, Any],
        observation_id: str,
        target_type: str,
        target_id: str,
        cap_ids_by_name: dict[str, list[str]],
        verification_status: str,
    ) -> str:
        missing_metadata: list[str] = []
        rules_version = raw_finding.get("rules_version")
        if rules_version is None:
            missing_metadata.append("rules_version")
        reference_basis = raw_finding.get("reference_basis")
        if reference_basis is None:
            missing_metadata.append("reference_basis")
        reference = raw_finding.get("reference")
        if reference is None:
            missing_metadata.append("reference")

        evidence = raw_finding.get("evidence")
        if batch.observations[observation_id].get("ingestion_method") != "trusted_runtime":
            verification_status = "imported_claim_unverified"
        fnd_core: dict[str, Any] = {
            "observation_id": observation_id,
            "rule_id": raw_finding["rule_id"],
            "rules_version": rules_version,
            "category": raw_finding.get("category"),
            "reference_basis": reference_basis,
            "severity": raw_finding["severity"],
            "confidence": "imported_claim" if verification_status == "imported_claim_unverified" else raw_finding.get("confidence"),
            "verification_status": verification_status,
            "target_type": target_type,
            "target_id": target_id,
            "detail": raw_finding["detail"],
            "evidence": list(evidence) if isinstance(evidence, list) else evidence,
            "reference": reference,
            "missing_metadata": missing_metadata,
        }
        fnd_id = deterministic_id("finding", fnd_core)
        batch.add_finding(fnd_id, {"finding_id": fnd_id, **fnd_core})
        self._add_relationship(batch, fnd_id, "applies_to", target_id, observation_id)

        ev_names = evidence if isinstance(evidence, list) else ([evidence] if isinstance(evidence, str) else [])
        seen_cap_ids: set[str] = set()
        for name in dict.fromkeys(ev_names):
            for cap_id in cap_ids_by_name.get(name, []):
                if cap_id not in seen_cap_ids:
                    seen_cap_ids.add(cap_id)
                    self._add_relationship(batch, fnd_id, "applies_to", cap_id, observation_id)
        return fnd_id

    def add_record(
        self,
        record: dict[str, Any],
        ingestion_method: str = "direct_adapter",
    ) -> str:
        """Validate, stage atomically, and ingest a caller-supplied record.

        Caller-supplied records are ALWAYS treated as unverified collector claims
        regardless of the supplied ingestion_method label.
        """
        safe_method = (
            ingestion_method
            if ingestion_method in {"direct_adapter", "offline_json_file"}
            else "direct_adapter"
        )
        return self._add_record_internal(record, ingestion_method=safe_method, trusted_runtime=False)

    def _add_trusted_runtime_record(self, record: dict[str, Any], _token: object) -> str:
        """Internal trusted execution path for live in-process collectors only."""
        if _token is not _TRUSTED_RUNTIME_TOKEN:
            raise DiscoveryError("Untrusted runtime verification token.")
        return self._add_record_internal(record, ingestion_method="trusted_runtime", trusted_runtime=True)

    def _add_record_internal(
        self,
        record: dict[str, Any],
        ingestion_method: str,
        trusted_runtime: bool,
    ) -> str:
        record = validate_snapshot_record(record)
        record = copy.deepcopy(record)
        # Canonical UTC before IDs are generated. Input is validated first.
        def normalise_dates(obj: Any) -> None:
            if isinstance(obj, dict):
                for key, value in obj.items():
                    if key in {"observed_at", "not_before", "not_after"} and isinstance(value, str):
                        obj[key] = _require_iso_timestamp(value, key)
                    else:
                        normalise_dates(value)
            elif isinstance(obj, list):
                for value in obj:
                    normalise_dates(value)
        normalise_dates(record)
        batch = _StagingBatch(self)

        if "schema_version" not in record:
            obs_id = self._ingest_legacy_error(batch, record, ingestion_method)
        elif record.get("schema_version") == TLS_EXTENDED_SCHEMA_VERSION:
            obs_id = self._ingest_tls_extended(batch, record, ingestion_method, trusted_runtime)
        elif record.get("schema_version") == LOCAL_CERTS_SCHEMA_VERSION:
            obs_id = self._ingest_local_certificates(batch, record, ingestion_method, trusted_runtime)
        else:
            source_type = record["source"]["type"]
            if source_type == "public_certificate_file":
                obs_id = self._ingest_certificate_file(batch, record, ingestion_method, trusted_runtime)
            elif source_type == "tls_endpoint":
                obs_id = self._ingest_tls(batch, record, ingestion_method, trusted_runtime)
            elif source_type == "ssh_endpoint":
                obs_id = self._ingest_ssh(batch, record, ingestion_method, trusted_runtime)
            else:
                raise DiscoveryError("Unsupported source.type.")

        batch.commit()
        return obs_id

    def _ingest_legacy_error(
        self, batch: _StagingBatch, record: dict[str, Any], ingestion_method: str
    ) -> str:
        src_core = {
            "source_type": "unknown_legacy_error",
            "host": None,
            "port": None,
            "source_label": None,
        }
        src_id = deterministic_id("source", src_core)
        batch.add_source(src_id, {"source_id": src_id, **src_core})

        obs_core = {
            "source_id": src_id,
            "collector": "unknown_legacy_error",
            "originating_collector": "legacy_cli_error",
            "ingestion_method": ingestion_method,
            "observed_at": None,
            "status": "error",
            "observation_completeness": "failed",
            "independently_verified": False,
            "authenticated": False,
            "reported_peer_validation": None,
            "reported_server_identity_verified": False,
            "reported_client_authenticated": False,
            "verification_status": "unknown",
            "verification_context": "imported_collector_claim",
            "confidence": "unknown",
            "pqc_public_key_signal": None,
            "connected_address": None,
            "raw_banner": None,
            "rules_version": None,
            "source_schema_version": None,
            "evidence_summary": {"message": record.get("message")},
            "limitations": ["Legacy error record lacked source, schema_version, and timestamp."],
        }
        obs_id = deterministic_id("observation", obs_core)
        batch.add_observation(obs_id, {"observation_id": obs_id, **obs_core})
        self._add_relationship(batch, obs_id, "observed_by", src_id, obs_id)
        return obs_id

    def _ingest_certificate_file(
        self,
        batch: _StagingBatch,
        record: dict[str, Any],
        ingestion_method: str,
        trusted_runtime: bool,
    ) -> str:
        cert_raw = record.get("certificate")
        status = record["status"]
        completeness = record.get("observation_completeness") or _default_completeness(
            status, "single_certificate"
        )
        source_label = record["source"].get("source_label")
        evidence_binding = cert_raw["fingerprint_sha256"] if cert_raw else f"{status}:{record.get('observed_at') or 'none'}"
        src_core: dict[str, Any] = {
            "source_type": "public_certificate_file",
            "host": None,
            "port": None,
            "source_label": source_label,
            "anonymous_evidence_binding": None if source_label else evidence_binding,
        }
        src_id = deterministic_id("source", src_core)
        batch.add_source(src_id, {"source_id": src_id, **src_core})

        ver_status = "parsed_unverified" if (trusted_runtime and cert_raw) else (
            "unknown" if cert_raw is None else "imported_claim_unverified"
        )
        ver_context = "certificate_parsing" if (trusted_runtime and cert_raw) else "imported_collector_claim"

        obs_core = {
            "source_id": src_id,
            "collector": "certificate_file",
            "originating_collector": "public_certificate_file",
            "ingestion_method": ingestion_method,
            "observed_at": record.get("observed_at"),
            "status": status,
            "observation_completeness": completeness,
            "independently_verified": False,
            "authenticated": False,
            "reported_peer_validation": None,
            "reported_server_identity_verified": False,
            "reported_client_authenticated": False,
            "verification_status": ver_status,
            "verification_context": ver_context,
            "confidence": ("observed" if cert_raw else "unknown") if trusted_runtime else "imported_claim",
            "pqc_public_key_signal": cert_raw.get("pqc_public_key_signal", "unknown") if cert_raw else None,
            "connected_address": None,
            "raw_banner": None,
            "rules_version": record.get("rules_version"),
            "source_schema_version": record["schema_version"],
            "evidence_summary": {
                "certificate_fingerprint_sha256": cert_raw["fingerprint_sha256"] if cert_raw else None,
            },
            "limitations": list(
                record.get("limitations")
                or (
                    ["Single public certificate file parsed locally; no chain or trust validation performed."]
                    if cert_raw
                    else ["Certificate file observation lacked certificate metadata."]
                )
            ),
        }
        obs_id = deterministic_id("observation", obs_core)
        batch.add_observation(obs_id, {"observation_id": obs_id, **obs_core})
        self._add_relationship(batch, obs_id, "observed_by", src_id, obs_id)

        primary_target_type = "observation"
        primary_target_id = obs_id
        if cert_raw is not None:
            asset_id = self._add_certificate_asset(batch, cert_raw)
            self._add_relationship(
                batch,
                src_id,
                "presents_certificate",
                asset_id,
                obs_id,
                context={
                    "usage_role": "public_certificate_metadata",
                    "verification_status": ver_status,
                    "verification_context": ver_context,
                    "pqc_public_key_signal": cert_raw.get("pqc_public_key_signal", "unknown"),
                },
            )
            primary_target_type = "asset"
            primary_target_id = asset_id

        for finding in record.get("findings") or []:
            self._add_finding(batch, finding, obs_id, primary_target_type, primary_target_id, {}, ver_status)
        return obs_id

    def _ingest_tls(
        self,
        batch: _StagingBatch,
        record: dict[str, Any],
        ingestion_method: str,
        trusted_runtime: bool,
    ) -> str:
        source_raw = record["source"]
        src_core = {
            "source_type": "tls_endpoint",
            "host": source_raw["host"],
            "port": source_raw["port"],
            "source_label": None,
        }
        src_id = deterministic_id("source", src_core)
        batch.add_source(src_id, {"source_id": src_id, **src_core})

        cert_raw = record.get("certificate")
        tls_raw = record.get("negotiated_tls") or {}
        status = record["status"]
        completeness = record.get("observation_completeness") or _default_completeness(
            status, "leaf_and_negotiated_tls"
        )
        reported_peer_validation = tls_raw.get("peer_validation")
        reported_server_verified = reported_peer_validation == "verified_by_runtime"

        # Only the internal trusted runtime execution path may record
        # verified_by_runtime; caller-supplied dicts remain unverified claims.
        if trusted_runtime and reported_server_verified:
            ver_status = "verified_by_runtime"
            ver_context = "tls_server_identity_verification"
        elif reported_peer_validation is not None or cert_raw is not None or tls_raw:
            ver_status = "imported_claim_unverified"
            ver_context = "imported_collector_claim"
        else:
            ver_status = "unknown"
            ver_context = "imported_collector_claim"

        obs_core = {
            "source_id": src_id,
            "collector": "tls_verified",
            "originating_collector": "tls_endpoint",
            "ingestion_method": ingestion_method,
            "observed_at": record.get("observed_at"),
            "status": status,
            "observation_completeness": completeness,
            "independently_verified": False,
            "authenticated": False,  # TLS server identity verification != client auth
            "reported_peer_validation": reported_peer_validation,
            "reported_server_identity_verified": reported_server_verified,
            "reported_client_authenticated": False,
            "verification_status": ver_status,
            "verification_context": ver_context,
            "confidence": ("observed" if status == "observed" else "unknown") if trusted_runtime else "imported_claim",
            "pqc_public_key_signal": cert_raw.get("pqc_public_key_signal", "unknown") if cert_raw else None,
            "connected_address": None,
            "raw_banner": None,
            "rules_version": record.get("rules_version"),
            "source_schema_version": record["schema_version"],
            "evidence_summary": {
                "certificate_fingerprint_sha256": cert_raw["fingerprint_sha256"] if cert_raw else None,
                "negotiated_version": tls_raw.get("version"),
                "negotiated_cipher_suite": tls_raw.get("cipher_suite"),
                "reported_peer_validation": reported_peer_validation,
            },
            "limitations": list(
                record.get("limitations")
                or [
                    "Single leaf certificate and negotiated TLS parameters only; no full protocol/cipher enumeration.",
                    "TLS server identity verification does not imply client authentication or organisation-wide trust.",
                ]
            ),
        }
        obs_id = deterministic_id("observation", obs_core)
        batch.add_observation(obs_id, {"observation_id": obs_id, **obs_core})
        self._add_relationship(batch, obs_id, "observed_by", src_id, obs_id)

        primary_target_type = "observation"
        primary_target_id = obs_id

        if cert_raw:
            cert_asset_id = self._add_certificate_asset(batch, cert_raw)
            self._add_relationship(
                batch,
                src_id,
                "presents_certificate",
                cert_asset_id,
                obs_id,
                context={
                    "usage_role": "tls_server_leaf_certificate",
                    "verification_status": ver_status,
                    "verification_context": ver_context,
                    "reported_server_identity_verified": reported_server_verified,
                    "reported_client_authenticated": False,
                    "pqc_public_key_signal": cert_raw.get("pqc_public_key_signal", "unknown"),
                },
            )
            primary_target_type = "asset"
            primary_target_id = cert_asset_id

        if tls_raw.get("version"):
            proto_core = {
                "asset_type": "protocol",
                "protocol": "TLS",
                "protocol_version": tls_raw["version"],
            }
            proto_id = deterministic_id("asset_proto", proto_core)
            batch.add_asset(proto_id, {"asset_id": proto_id, **proto_core})
            self._add_relationship(
                batch,
                src_id,
                "negotiates_protocol",
                proto_id,
                obs_id,
                context={
                    "verification_status": ver_status,
                    "verification_context": ver_context,
                },
            )

        cap_ids_by_name: dict[str, list[str]] = {}
        if tls_raw.get("cipher_suite"):
            cap_ver = "verified_negotiated" if (trusted_runtime and reported_server_verified) else "imported_claim_unverified"
            cap_core = {
                "kind": "algorithm",
                "name": tls_raw["cipher_suite"],
                "protocol": "TLS",
                "role": "cipher_suite",
                "direction": "bidirectional",
                "capability_state": "negotiated",
                "verification_status": cap_ver,
                "classification": "unknown",
                "pqc_classification": "unknown",
                "rules_version": record.get("rules_version"),
            }
            cap_id = deterministic_id("capability", cap_core)
            batch.add_capability(cap_id, {"capability_id": cap_id, **cap_core})
            cap_ids_by_name.setdefault(tls_raw["cipher_suite"], []).append(cap_id)
            self._add_relationship(
                batch,
                src_id,
                "negotiates_capability",
                cap_id,
                obs_id,
                context={
                    "verification_status": cap_ver,
                    "verification_context": ver_context,
                },
            )

        for finding in record.get("findings") or []:
            self._add_finding(
                batch, finding, obs_id, primary_target_type, primary_target_id, cap_ids_by_name, ver_status
            )
        return obs_id

    def _ingest_tls_extended(
        self,
        batch: _StagingBatch,
        record: dict[str, Any],
        ingestion_method: str,
        trusted_runtime: bool,
    ) -> str:
        source_raw = record["source"]
        src_core = {
            "source_type": "tls_endpoint",
            "host": source_raw["host"],
            "port": source_raw["port"],
            "source_label": None,
        }
        src_id = deterministic_id("source", src_core)
        batch.add_source(src_id, {"source_id": src_id, **src_core})

        first_obs_id = ""
        for probe in record["probes"]:
            cert_raw = probe.get("certificate")
            neg = probe.get("negotiated")
            req = probe.get("requested") or {}
            pkind = probe["probe_kind"]
            outcome = probe["outcome"]
            pstatus = probe["status"]
            completeness = probe.get("observation_completeness") or _default_completeness(
                pstatus, "leaf_and_negotiated_tls"
            )
            reported_peer_validation = probe.get("peer_validation")
            reported_server_verified = reported_peer_validation == "verified_by_runtime"

            if trusted_runtime and reported_server_verified and outcome == "supported_verified":
                ver_status = "verified_by_runtime"
                ver_context = "tls_server_identity_verification"
            elif reported_peer_validation is not None or cert_raw is not None or neg is not None:
                ver_status = "imported_claim_unverified"
                ver_context = "imported_collector_claim"
            else:
                ver_status = "unknown"
                ver_context = "imported_collector_claim"

            obs_core = {
                "source_id": src_id,
                "collector": "tls_extended",
                "originating_collector": "tls_endpoint",
                "ingestion_method": ingestion_method,
                "observed_at": probe.get("observed_at"),
                "status": pstatus,
                "observation_completeness": completeness,
                "independently_verified": False,
                "authenticated": False,
                "reported_peer_validation": reported_peer_validation,
                "reported_server_identity_verified": reported_server_verified,
                "reported_client_authenticated": False,
                "verification_status": ver_status,
                "verification_context": ver_context,
                "confidence": ("observed" if outcome == "supported_verified" else "unknown") if trusted_runtime else "imported_claim",
                "pqc_public_key_signal": cert_raw.get("pqc_public_key_signal", "unknown") if cert_raw else None,
                "connected_address": probe.get("connected_address"),
                "raw_banner": None,
                "rules_version": record.get("rules_version"),
                "source_schema_version": TLS_EXTENDED_SCHEMA_VERSION,
                "evidence_summary": {
                    "probe_id": probe.get("probe_id"),
                    "probe_kind": pkind,
                    "probe_outcome": outcome,
                    "requested": req,
                    "negotiated": neg,
                    "leaf_certificate_fingerprint_sha256": (
                        cert_raw["fingerprint_sha256"] if cert_raw else None
                    ),
                    "chain_evidence": [
                        {
                            "pos": m["chain_position"],
                            "fp": m["certificate"]["fingerprint_sha256"],
                            "prov": m["provenance"],
                        }
                        for m in sorted(
                            probe.get("chain_certificates") or [],
                            key=lambda x: x["chain_position"],
                        )
                    ],
                    "chain_status": probe.get("chain_status"),
                    "pqc_key_establishment_signal": probe.get("pqc_key_establishment_signal", "unknown"),
                },
                "limitations": list(probe.get("limitations") or []),
            }
            obs_id = deterministic_id("observation", obs_core)
            batch.add_observation(obs_id, {"observation_id": obs_id, **obs_core})
            if not first_obs_id:
                first_obs_id = obs_id
            self._add_relationship(batch, obs_id, "observed_by", src_id, obs_id)

            primary_target_type = "observation"
            primary_target_id = obs_id

            if outcome != "supported_verified":
                # Keep negative/mismatch metadata in the observation only.
                # It does not establish a certificate, protocol or capability.
                continue

            if cert_raw:
                leaf_asset_id = self._add_certificate_asset(batch, cert_raw)
                self._add_relationship(
                    batch,
                    src_id,
                    "presents_certificate",
                    leaf_asset_id,
                    obs_id,
                    context={
                        "usage_role": "tls_server_leaf_certificate",
                        "chain_position": 0,
                        "chain_provenance": "peer_leaf_presented",
                        "verification_status": ver_status,
                        "verification_context": ver_context,
                        "reported_server_identity_verified": reported_server_verified,
                        "reported_client_authenticated": False,
                        "pqc_public_key_signal": cert_raw.get("pqc_public_key_signal", "unknown"),
                    },
                )
                primary_target_type = "asset"
                primary_target_id = leaf_asset_id

            # Record non-leaf chain members with explicit runtime-validated provenance
            # (never mislabeled as presented/deployed by the server).
            for member in probe.get("chain_certificates") or []:
                pos = member["chain_position"]
                mcert = member["certificate"]
                if pos == 0:
                    continue
                chain_asset_id = self._add_certificate_asset(batch, mcert)
                self._add_relationship(
                    batch,
                    src_id,
                    "validates_chain_member",
                    chain_asset_id,
                    obs_id,
                    context={
                        "usage_role": "runtime_validated_chain_certificate",
                        "chain_position": pos,
                        "chain_provenance": "runtime_validated_chain_member",
                        "verification_status": ver_status,
                        "verification_context": ver_context,
                        "pqc_public_key_signal": mcert.get("pqc_public_key_signal", "unknown"),
                    },
                )

            cap_ids_by_name: dict[str, list[str]] = {}
            if neg and neg.get("protocol_version"):
                proto_core = {
                    "asset_type": "protocol",
                    "protocol": "TLS",
                    "protocol_version": neg["protocol_version"],
                }
                proto_id = deterministic_id("asset_proto", proto_core)
                batch.add_asset(proto_id, {"asset_id": proto_id, **proto_core})
                self._add_relationship(
                    batch,
                    src_id,
                    "negotiates_protocol",
                    proto_id,
                    obs_id,
                    context={
                        "verification_status": ver_status,
                        "verification_context": ver_context,
                    },
                )

            if neg and neg.get("cipher_suite") and outcome == "supported_verified":
                # Only exact individual TLS 1.2 cipher probes establish probed_supported;
                # baseline AND protocol_version probes record negotiated ciphers.
                cap_state = "probed_supported" if pkind == "tls12_cipher" else "negotiated"
                rel_name = "supports_probed_capability" if pkind == "tls12_cipher" else "negotiates_capability"
                cap_ver = "verified_negotiated" if (trusted_runtime and reported_server_verified) else "imported_claim_unverified"
                cap_core = {
                    "kind": "algorithm",
                    "name": neg["cipher_suite"],
                    "protocol": "TLS",
                    "role": "cipher_suite",
                    "direction": "bidirectional",
                    "capability_state": cap_state,
                    "verification_status": cap_ver,
                    "classification": "unknown",
                    "pqc_classification": "unknown",
                    "rules_version": record.get("rules_version"),
                }
                cap_id = deterministic_id("capability", cap_core)
                batch.add_capability(cap_id, {"capability_id": cap_id, **cap_core})
                cap_ids_by_name.setdefault(neg["cipher_suite"], []).append(cap_id)
                self._add_relationship(
                    batch,
                    src_id,
                    rel_name,
                    cap_id,
                    obs_id,
                    context={
                        "verification_status": cap_ver,
                        "verification_context": ver_context,
                    },
                )

            for finding in probe.get("findings") or []:
                self._add_finding(
                    batch, finding, obs_id, primary_target_type, primary_target_id, cap_ids_by_name, ver_status
                )
        return first_obs_id

    def _ingest_local_certificates(
        self,
        batch: _StagingBatch,
        record: dict[str, Any],
        ingestion_method: str,
        trusted_runtime: bool,
    ) -> str:
        # Canonical path-free evidence digest (excludes relative_path and include_paths).
        sanitised_for_digest = {
            "schema_version": record["schema_version"],
            "observed_at": record["observed_at"],
            "scan_id": record["source"]["scan_id"],
            "platform": record["source"]["platform"],
            "status": record["status"],
            "observation_completeness": record["observation_completeness"],
            "recursive": record["scope"]["recursive"],
            "coverage": record["coverage"],
            "entries": [
                {
                    "entry_id": e["entry_id"],
                    "depth": e["depth"],
                    "outcome": e["outcome"],
                    "candidate_open_attempted": e["candidate_open_attempted"],
                    "bytes_read": e["bytes_read"],
                    "certificate_parse_attempts": e["certificate_parse_attempts"],
                    "certificates": e["certificates"],
                }
                for e in record["entries"]
            ],
        }
        evidence_digest = hashlib.sha256(canonical_json_bytes(sanitised_for_digest)).hexdigest()
        src_core = {
            "source_type": "local_certificate_directory",
            "scan_id": record["source"]["scan_id"],
            "platform": record["source"]["platform"],
            "evidence_digest": evidence_digest,
            "host": None,
            "port": None,
            "source_label": None,
        }
        src_id = deterministic_id("source", src_core)
        batch.add_source(src_id, {"source_id": src_id, **src_core})

        ver_status_ok = "parsed_unverified" if trusted_runtime else "imported_claim_unverified"
        ver_context_ok = "certificate_parsing" if trusted_runtime else "imported_collector_claim"

        cov = record["coverage"]
        summary_obs_core = {
            "source_id": src_id,
            "collector": "local_certificates",
            "originating_collector": "local_certificate_directory",
            "ingestion_method": ingestion_method,
            "observed_at": record["observed_at"],
            "status": record["status"],
            "observation_completeness": record["observation_completeness"],
            "independently_verified": False,
            "authenticated": False,
            "reported_peer_validation": None,
            "reported_server_identity_verified": False,
            "reported_client_authenticated": False,
            "verification_status": ver_status_ok,
            "verification_context": ver_context_ok,
            "confidence": ("observed" if record["status"] == "observed" else "unknown") if trusted_runtime else "imported_claim",
            "pqc_public_key_signal": None,
            "certificate_asset_id": None,
            "connected_address": None,
            "raw_banner": None,
            "rules_version": None,
            "source_schema_version": LOCAL_CERTS_SCHEMA_VERSION,
            "evidence_summary": {
                "kind": "scan_summary",
                "stop_reason": cov["stop_reason"],
                "entries_examined": cov["entries_examined"],
                "certificate_occurrences": cov["certificate_occurrences"],
                "outcome_counts": dict(cov["outcome_counts"]),
                "recursive": record["scope"]["recursive"],
            },
            "limitations": [
                "Local public certificate file metadata only; presence does not establish trust, deployment, or private-key possession.",
                "Relative paths are stripped during inventory ingestion.",
            ],
        }
        summary_obs_id = deterministic_id("observation", summary_obs_core)
        batch.add_observation(summary_obs_id, {"observation_id": summary_obs_id, **summary_obs_core})
        self._add_relationship(batch, summary_obs_id, "observed_by", src_id, summary_obs_id)

        for entry in record["entries"]:
            outcome = entry["outcome"]
            if outcome == "observed":
                for cert_idx, occ in enumerate(entry["certificates"]):
                    cert_raw = occ["certificate"]
                    asset_id = self._add_certificate_asset(batch, cert_raw)
                    occ_obs_core = {
                        "source_id": src_id,
                        "collector": "local_certificates",
                        "originating_collector": "local_certificate_directory",
                        "ingestion_method": ingestion_method,
                        "observed_at": record["observed_at"],
                        "status": "observed",
                        "observation_completeness": "single_certificate",
                        "independently_verified": False,
                        "authenticated": False,
                        "reported_peer_validation": None,
                        "reported_server_identity_verified": False,
                        "reported_client_authenticated": False,
                        "verification_status": ver_status_ok,
                        "verification_context": ver_context_ok,
                        "confidence": "observed" if trusted_runtime else "imported_claim",
                        "pqc_public_key_signal": cert_raw.get("pqc_public_key_signal", "unknown"),
                        "certificate_asset_id": asset_id,
                        "connected_address": None,
                        "raw_banner": None,
                        "rules_version": None,
                        "source_schema_version": LOCAL_CERTS_SCHEMA_VERSION,
                        "evidence_summary": {
                            "kind": "certificate_occurrence",
                            "entry_id": entry["entry_id"],
                            "certificate_index": cert_idx,
                            "certificate_fingerprint_sha256": cert_raw["fingerprint_sha256"],
                        },
                        "limitations": [
                            "Local public certificate file metadata only; no chain or trust validation performed.",
                        ],
                    }
                    occ_obs_id = deterministic_id("observation", occ_obs_core)
                    batch.add_observation(occ_obs_id, {"observation_id": occ_obs_id, **occ_obs_core})
                    self._add_relationship(batch, occ_obs_id, "observed_by", src_id, occ_obs_id)
                    self._add_relationship(
                        batch,
                        src_id,
                        "contains_public_certificate",
                        asset_id,
                        occ_obs_id,
                        context={
                            "usage_role": "public_certificate_metadata",
                            "verification_status": ver_status_ok,
                            "verification_context": ver_context_ok,
                            "pqc_public_key_signal": cert_raw.get("pqc_public_key_signal", "unknown"),
                        },
                    )
                    for finding in occ["findings"]:
                        self._add_finding(
                            batch, finding, occ_obs_id, "asset", asset_id, {}, ver_status_ok
                        )
            elif outcome not in (INTENTIONAL_EXCLUSIONS | {"directory_opened"}):
                err_obs_core = {
                    "source_id": src_id,
                    "collector": "local_certificates",
                    "originating_collector": "local_certificate_directory",
                    "ingestion_method": ingestion_method,
                    "observed_at": record["observed_at"],
                    "status": "error" if outcome == "inaccessible" else "partial",
                    "observation_completeness": "failed" if outcome == "inaccessible" else "incomplete",
                    "independently_verified": False,
                    "authenticated": False,
                    "reported_peer_validation": None,
                    "reported_server_identity_verified": False,
                    "reported_client_authenticated": False,
                    "verification_status": "unknown",
                    "verification_context": "imported_collector_claim" if not trusted_runtime else "certificate_parsing",
                    "confidence": "unknown",
                    "pqc_public_key_signal": None,
                    "certificate_asset_id": None,
                    "connected_address": None,
                    "raw_banner": None,
                    "rules_version": None,
                    "source_schema_version": LOCAL_CERTS_SCHEMA_VERSION,
                    "evidence_summary": {
                        "kind": "entry_outcome",
                        "entry_id": entry["entry_id"],
                        "outcome": outcome,
                    },
                    "limitations": [f"Entry outcome recorded as {outcome}; no certificate evidence emitted."],
                }
                err_obs_id = deterministic_id("observation", err_obs_core)
                batch.add_observation(err_obs_id, {"observation_id": err_obs_id, **err_obs_core})
                self._add_relationship(batch, err_obs_id, "observed_by", src_id, err_obs_id)

        return summary_obs_id

    def _ingest_ssh(
        self,
        batch: _StagingBatch,
        record: dict[str, Any],
        ingestion_method: str,
        trusted_runtime: bool,
    ) -> str:
        source_raw = record["source"]
        src_core = {
            "source_type": "ssh_endpoint",
            "host": source_raw["host"],
            "port": source_raw["port"],
            "source_label": None,
        }
        src_id = deterministic_id("source", src_core)
        batch.add_source(src_id, {"source_id": src_id, **src_core})

        ssh_raw = record.get("ssh") or {}
        assessment = record.get("assessment") or {}
        adv = ssh_raw.get("advertised_algorithms")
        exts = ssh_raw.get("protocol_extensions") or []
        # Recompute classifications from the supplied advertised algorithms,
        # not from a caller's asserted classification or PQC assessment.
        if not trusted_runtime and ssh_raw.get("protocol_version"):
            _, assessment = assess_ssh_observation(
                ssh_raw["protocol_version"],
                {"advertised_algorithms": adv, "protocol_extensions": exts} if adv is not None else None,
            )
        rules_version = assessment.get("rules_version") or record.get("rules_version")
        status = record["status"]
        completeness = record.get("observation_completeness") or (
            "failed" if status == "error" else ("identification_only" if status == "partial" else "banner_and_kexinit")
        )
        ver_status = "unverified_advertised" if trusted_runtime else "imported_claim_unverified"
        ver_context = "ssh_advertised_capabilities" if trusted_runtime else "imported_collector_claim"

        evidence_summary = {
            "protocol_version": ssh_raw.get("protocol_version"),
            "advertised_algorithms": adv,
            "protocol_extensions": [e.get("indicator") for e in exts],
            "pqc_kex_signal": assessment.get("pqc_kex_signal"),
            "host_key_sizes": ssh_raw.get("host_key_sizes"),
        }
        obs_core = {
            "source_id": src_id,
            "collector": "ssh_stage1",
            "originating_collector": "ssh_endpoint",
            "ingestion_method": ingestion_method,
            "observed_at": record.get("observed_at"),
            "status": status,
            "observation_completeness": completeness,
            "independently_verified": False,
            "authenticated": False,
            "reported_peer_validation": None,
            "reported_server_identity_verified": False,
            "reported_client_authenticated": False,
            "verification_status": ver_status,
            "verification_context": ver_context,
            "confidence": ("advertised" if adv is not None else "observed") if trusted_runtime else "imported_claim",
            "pqc_public_key_signal": None,
            "connected_address": source_raw.get("connected_address"),
            "raw_banner": ssh_raw.get("raw_banner"),
            "rules_version": rules_version,
            "source_schema_version": record["schema_version"],
            "evidence_summary": evidence_summary,
            "limitations": list(record.get("limitations") or []),
        }
        obs_id = deterministic_id("observation", obs_core)
        batch.add_observation(obs_id, {"observation_id": obs_id, **obs_core})
        self._add_relationship(batch, obs_id, "observed_by", src_id, obs_id)

        class_lookup = _ssh_algo_classification_lookup(assessment)
        cap_ids_by_name: dict[str, list[str]] = {}

        if adv is not None:
            list_specs = (
                ("kex_algorithms", "key_exchange", "bidirectional", "kex_algorithms"),
                ("server_host_key_algorithms", "host_key_signature", "server_to_client", "server_host_key_algorithms"),
                ("encryption_algorithms_client_to_server", "encryption", "client_to_server", "encryption_algorithms"),
                ("encryption_algorithms_server_to_client", "encryption", "server_to_client", "encryption_algorithms"),
                ("mac_algorithms_client_to_server", "mac", "client_to_server", "mac_algorithms"),
                ("mac_algorithms_server_to_client", "mac", "server_to_client", "mac_algorithms"),
                ("compression_algorithms_client_to_server", "compression", "client_to_server", "compression_algorithms"),
                ("compression_algorithms_server_to_client", "compression", "server_to_client", "compression_algorithms"),
            )
            for field, role, direction, class_group in list_specs:
                group_map = class_lookup.get(class_group, {})
                for name in dict.fromkeys(adv.get(field) or []):
                    classification = group_map.get(name, "unknown")
                    cap_core = {
                        "kind": "algorithm",
                        "name": name,
                        "protocol": "SSH",
                        "role": role,
                        "direction": direction,
                        "capability_state": "advertised",
                        "verification_status": ver_status,
                        "classification": classification,
                        "pqc_classification": "unknown",
                        "rules_version": rules_version,
                    }
                    cap_id = deterministic_id("capability", cap_core)
                    batch.add_capability(cap_id, {"capability_id": cap_id, **cap_core})
                    cap_ids_by_name.setdefault(name, []).append(cap_id)
                    self._add_relationship(
                        batch,
                        src_id,
                        "advertises_capability",
                        cap_id,
                        obs_id,
                        context={
                            "verification_status": ver_status,
                            "verification_context": ver_context,
                        },
                    )

        seen_exts: set[str] = set()
        for ext in exts:
            indicator = ext["indicator"]
            if indicator in seen_exts:
                continue
            seen_exts.add(indicator)
            cap_core = {
                "kind": "protocol_extension",
                "name": indicator,
                "protocol": "SSH",
                "role": "extension_signal",
                "direction": "server_to_client",
                "capability_state": "advertised",
                "verification_status": ver_status,
                "classification": "protocol_signal" if indicator in KNOWN_PROTOCOL_EXTENSIONS else "unknown",
                "pqc_classification": "not_applicable",
                "rules_version": rules_version,
            }
            cap_id = deterministic_id("capability", cap_core)
            batch.add_capability(cap_id, {"capability_id": cap_id, **cap_core})
            cap_ids_by_name.setdefault(indicator, []).append(cap_id)
            self._add_relationship(
                batch,
                src_id,
                "advertises_protocol_signal",
                cap_id,
                obs_id,
                context={
                    "verification_status": ver_status,
                    "verification_context": ver_context,
                },
            )

        for finding in record.get("findings") or []:
            self._add_finding(batch, finding, obs_id, "observation", obs_id, cap_ids_by_name, ver_status)
        return obs_id

    def build(self) -> dict[str, Any]:
        obs_by_status: dict[str, int] = {"observed": 0, "partial": 0, "error": 0}
        limitations_set: set[str] = set()
        for obs in self.observations.values():
            st = obs["status"]
            obs_by_status[st] = obs_by_status.get(st, 0) + 1
            for lim in obs.get("limitations") or []:
                limitations_set.add(lim)

        partial_count = obs_by_status.get("partial", 0)
        failed_count = obs_by_status.get("error", 0)
        total_obs = len(self.observations)

        if partial_count > 0 or failed_count > 0:
            scope_status = "incomplete"
        elif self.declared_scope is None:
            scope_status = "not_declared"
        elif total_obs > 0:
            scope_status = "all_supplied_records_observed"
        else:
            scope_status = "incomplete"

        coverage_summary = {
            "declared_scope": self.declared_scope,
            "observations_by_status": obs_by_status,
            "sources_assessed": len(self.sources),
            "partial_observations": partial_count,
            "failed_observations": failed_count,
            "known_limitations": sorted(limitations_set),
            "scope_completion_status": scope_status,
            "organisation_inventory_complete": False,
            "security_conclusion": "not_assessed_no_findings_does_not_imply_security_or_compliance",
        }

        inventory = {
            "schema_version": INVENTORY_SCHEMA_VERSION,
            "tool_version": __version__,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "redaction_profile": "local",
            "cbom_compliance_status": "not_validated",
            "coverage_summary": coverage_summary,
            "sources": [self.sources[k] for k in sorted(self.sources)],
            "assets": [self.assets[k] for k in sorted(self.assets)],
            "capabilities": [self.capabilities[k] for k in sorted(self.capabilities)],
            "observations": [self.observations[k] for k in sorted(self.observations)],
            "findings": [self.findings[k] for k in sorted(self.findings)],
            "relationships": [self.relationships[k] for k in sorted(self.relationships)],
        }
        verify_referential_integrity(inventory)
        return copy.deepcopy(inventory)


def _index_unique(items: list[dict[str, Any]], id_field: str, allowed_prefixes: tuple[str, ...]) -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    for item in items:
        item_id = item.get(id_field)
        if not isinstance(item_id, str) or not any(item_id.startswith(p) for p in allowed_prefixes):
            raise DiscoveryError(f"Referential integrity error: invalid {id_field} prefix.")
        if item_id in index:
            raise DiscoveryError(f"Referential integrity error: duplicate {id_field}.")
        index[item_id] = item
    return index


def verify_referential_integrity(inventory: dict[str, Any]) -> None:
    """Verify ID uniqueness, prefix types, provenance, and asset-type consistency."""
    sources_by_id = _index_unique(inventory["sources"], "source_id", ("source:",))
    assets_by_id = _index_unique(inventory["assets"], "asset_id", ("asset_cert:", "asset_proto:"))
    caps_by_id = _index_unique(inventory["capabilities"], "capability_id", ("capability:",))
    obs_by_id = _index_unique(inventory["observations"], "observation_id", ("observation:",))
    fnds_by_id = _index_unique(inventory["findings"], "finding_id", ("finding:",))
    _index_unique(inventory["relationships"], "relationship_id", ("relationship:",))

    for obs in inventory["observations"]:
        if obs["source_id"] not in sources_by_id:
            raise DiscoveryError("Referential integrity error: missing observation source_id.")

    for fnd in inventory["findings"]:
        if fnd["observation_id"] not in obs_by_id:
            raise DiscoveryError("Referential integrity error: missing finding observation_id.")
        ttype = fnd.get("target_type")
        tid = fnd.get("target_id")
        if ttype == "asset" and tid not in assets_by_id:
            raise DiscoveryError("Referential integrity error: finding target asset missing.")
        elif ttype == "capability" and tid not in caps_by_id:
            raise DiscoveryError("Referential integrity error: finding target capability missing.")
        elif ttype == "observation" and tid not in obs_by_id:
            raise DiscoveryError("Referential integrity error: finding target observation missing.")
        elif ttype not in {"asset", "capability", "observation"}:
            raise DiscoveryError("Referential integrity error: invalid finding target_type.")

    contains_edge_counts: dict[str, int] = {
        oid: 0 for oid, o in obs_by_id.items() if o.get("collector") == "local_certificates"
    }

    for rel in inventory["relationships"]:
        obs_id = rel["observation_id"]
        if obs_id not in obs_by_id:
            raise DiscoveryError("Referential integrity error: missing relationship observation_id.")
        obs = obs_by_id[obs_id]
        relation = rel["relation"]
        fid, tid = rel["from_id"], rel["to_id"]

        if relation == "observed_by":
            ok = fid == obs_id and tid == obs["source_id"]
        elif relation == "contains_public_certificate":
            src = sources_by_id.get(obs["source_id"])
            ctx = rel.get("context") or {}
            ok = (
                src is not None
                and src.get("source_type") == "local_certificate_directory"
                and fid == obs["source_id"]
                and tid in assets_by_id
                and assets_by_id[tid].get("asset_type") == "certificate"
                and obs.get("collector") == "local_certificates"
                and obs.get("certificate_asset_id") == tid
                and ctx.get("usage_role") == "public_certificate_metadata"
                and ctx.get("verification_status") == obs.get("verification_status")
                and ctx.get("verification_context") == obs.get("verification_context")
            )
            if ok:
                contains_edge_counts[obs_id] += 1
        elif relation in {"presents_certificate", "validates_chain_member"}:
            ok = (
                fid == obs["source_id"]
                and tid in assets_by_id
                and assets_by_id[tid].get("asset_type") == "certificate"
            )
        elif relation == "negotiates_protocol":
            ok = (
                fid == obs["source_id"]
                and tid in assets_by_id
                and assets_by_id[tid].get("asset_type") == "protocol"
            )
        elif relation in {
            "advertises_capability",
            "negotiates_capability",
            "supports_probed_capability",
            "advertises_protocol_signal",
        }:
            ok = fid == obs["source_id"] and tid in caps_by_id
        elif relation == "applies_to":
            if fid not in fnds_by_id:
                ok = False
            else:
                fnd = fnds_by_id[fid]
                ok = fnd["observation_id"] == obs_id and (
                    tid == fnd["target_id"] or tid in caps_by_id
                )
        else:
            ok = False

        if not ok:
            raise DiscoveryError("Referential integrity error: relationship provenance mismatch.")

    # Determine whether a local_certificates observation is a successful
    # certificate occurrence independently of certificate_asset_id so removing
    # BOTH the binding and its edge is always rejected on local & shareable graphs.
    for obs_id, count in contains_edge_counts.items():
        obs = obs_by_id[obs_id]
        is_occurrence = (
            obs.get("observation_completeness") == "single_certificate"
            and obs.get("status") == "observed"
        )
        asset_id = obs.get("certificate_asset_id")
        if is_occurrence:
            if (
                asset_id not in assets_by_id
                or assets_by_id[asset_id].get("asset_type") != "certificate"
                or count != 1
            ):
                raise DiscoveryError(
                    "Referential integrity error: successful local occurrence missing certificate binding or edge."
                )
        else:
            if asset_id is not None or count != 0:
                raise DiscoveryError(
                    "Referential integrity error: non-occurrence local observation must not bind a certificate."
                )


def _allow_value(value: Any, allowed: frozenset[str], fallback: str | None) -> str | None:
    if value is None:
        return None
    if isinstance(value, str) and value in allowed:
        return value
    return fallback


def _safe_iso(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        datetime.fromisoformat(value)
        return value
    except ValueError:
        return None


def _is_recognised_public_algorithm(name: str, protocol: str | None) -> bool:
    if protocol == "SSH":
        return name in _RECOGNISED_SSH_ALGORITHMS
    if protocol == "TLS":
        return name in _RECOGNISED_TLS_CIPHERS
    return False


def export_inventory(inventory: dict[str, Any], profile: str = "local") -> dict[str, Any]:
    """Export a builder-generated local inventory, never authenticate caller JSON."""
    try:
        return _export_inventory(inventory, profile)
    except (KeyError, TypeError, AttributeError, RecursionError, ValueError):
        raise DiscoveryError("Invalid inventory graph or export field.") from None


def _export_inventory(inventory: dict[str, Any], profile: str = "local") -> dict[str, Any]:
    """Export inventory under 'local' or strict value-allowlisted 'shareable' profile.

    Never mutates the original inventory. Under 'shareable', builds brand-new
    records with explicit field AND value allowlists, fresh random export-local
    IDs across ALL SIX collections, and pseudonymised unknown algorithm names.
    """
    if profile not in {"local", "shareable"}:
        raise DiscoveryError("Unsupported export profile.")
    try:
        if not isinstance(inventory, dict) or inventory.get("schema_version") != INVENTORY_SCHEMA_VERSION:
            raise DiscoveryError("Expected a builder-generated inventory.")
        for collection, limit in (
            ("sources", MAX_TOTAL_SOURCES), ("assets", MAX_TOTAL_ASSETS),
            ("capabilities", MAX_TOTAL_CAPABILITIES), ("observations", MAX_TOTAL_OBSERVATIONS),
            ("findings", MAX_TOTAL_FINDINGS), ("relationships", MAX_TOTAL_RELATIONSHIPS),
        ):
            rows = inventory[collection]
            if not isinstance(rows, list) or len(rows) > limit or any(not isinstance(row, dict) for row in rows):
                raise DiscoveryError("Invalid inventory collection.")
            for row in rows:
                _check_depth_and_values(row)
        _check_depth_and_values(inventory["coverage_summary"])
        verify_referential_integrity(inventory)
    except (KeyError, TypeError, AttributeError, RecursionError):
        raise DiscoveryError("Invalid inventory graph.") from None
    if profile == "local":
        cloned = copy.deepcopy(inventory)
        cloned["redaction_profile"] = "local"
        return cloned

    id_map: dict[str, str] = {}
    unknown_algo_map: dict[str, str] = {}

    def rand_id(old_id: str, prefix: str) -> str:
        new_id = f"{prefix}:redacted-{secrets.token_hex(16)}"
        id_map[old_id] = new_id
        return new_id

    def safe_algo_name(name: str, protocol: str | None) -> tuple[str, bool]:
        if _is_recognised_public_algorithm(name, protocol):
            return name, False
        if name not in unknown_algo_map:
            unknown_algo_map[name] = f"unknown-alg-{secrets.token_hex(8)}"
        return unknown_algo_map[name], True

    # 1. Sources (field + value allowlisted)
    out_sources: list[dict[str, Any]] = []
    for src in inventory["sources"]:
        out_sources.append({
            "source_id": rand_id(src["source_id"], "source"),
            "source_type": _allow_value(src.get("source_type"), _VALID_SOURCE_TYPES, "unknown_legacy_error"),
            "host": None,
            "port": None,
            "source_label": None,
            "redacted": True,
        })

    # 2. Assets (field + value allowlisted)
    out_assets: list[dict[str, Any]] = []
    for asset in inventory["assets"]:
        if asset["asset_type"] == "certificate":
            bits = asset.get("public_key_bits")
            safe_bits = bits if (isinstance(bits, int) and not isinstance(bits, bool) and 1 <= bits <= MAX_KEY_BITS) else None
            out_assets.append({
                "asset_id": rand_id(asset["asset_id"], "asset_cert"),
                "asset_type": "certificate",
                "fingerprint_sha256": None,
                "not_before": None,
                "not_after": None,
                "public_key_family": _allow_value(asset.get("public_key_family"), _VALID_PUBLIC_KEY_FAMILIES, "other_redacted"),
                "public_key_bits": safe_bits,
                "signature_algorithm_oid": _allow_value(asset.get("signature_algorithm_oid"), _VALID_SIGNATURE_OIDS, None),
                "signature_hash": _allow_value(asset.get("signature_hash"), _VALID_SIGNATURE_HASHES, None),
                "redacted": True,
            })
        else:
            proto = asset.get("protocol")
            pver = asset.get("protocol_version")
            safe_ver = pver if (
                (proto == "TLS" and pver in _RECOGNISED_TLS_VERSIONS)
                or (proto == "SSH" and pver in _RECOGNISED_SSH_VERSIONS)
            ) else "other_redacted"
            out_assets.append({
                "asset_id": rand_id(asset["asset_id"], "asset_proto"),
                "asset_type": "protocol",
                "protocol": proto if proto in {"TLS", "SSH"} else "other_redacted",
                "protocol_version": safe_ver,
                "redacted": True,
            })

    # 3. Capabilities (field + value allowlisted; unknown names pseudonymised)
    out_caps: list[dict[str, Any]] = []
    for cap in inventory["capabilities"]:
        proto = cap.get("protocol")
        safe_name, is_pseudonym = safe_algo_name(cap["name"], proto)
        out_caps.append({
            "capability_id": rand_id(cap["capability_id"], "capability"),
            "kind": _allow_value(cap.get("kind"), _VALID_CAP_KINDS, "algorithm"),
            "name": safe_name,
            "name_redacted": is_pseudonym,
            "protocol": proto if proto in {"TLS", "SSH"} else "other_redacted",
            "role": _allow_value(cap.get("role"), _VALID_CAP_ROLES, "other_redacted"),
            "direction": _allow_value(cap.get("direction"), _VALID_DIRECTIONS, "unknown"),
            "capability_state": _allow_value(cap.get("capability_state"), _VALID_CAP_STATES, "unknown"),
            "verification_status": _allow_value(cap.get("verification_status"), _VALID_VERIFICATION_STATUSES, "unknown"),
            "classification": _allow_value(cap.get("classification"), _VALID_CLASSIFICATIONS, "unknown"),
            "pqc_classification": _allow_value(cap.get("pqc_classification"), _VALID_PQC_SIGNALS, "unknown"),
            "rules_version": _allow_value(cap.get("rules_version"), _VALID_RULES_VERSIONS, None),
            "redacted": True,
        })

    # 4. Observations (field + value allowlisted)
    out_obs: list[dict[str, Any]] = []
    for obs in inventory["observations"]:
        st = obs.get("status")
        safe_status = st if st in {"observed", "partial", "error"} else "error"
        out_obs.append({
            "observation_id": rand_id(obs["observation_id"], "observation"),
            "source_id": id_map[obs["source_id"]],
            "collector": _allow_value(obs.get("collector"), _VALID_COLLECTORS, "unknown_legacy_error"),
            "originating_collector": _allow_value(obs.get("originating_collector"), _VALID_ORIGINATING_COLLECTORS, "legacy_cli_error"),
            "ingestion_method": _allow_value(obs.get("ingestion_method"), _VALID_INGESTION_METHODS, "offline_json_file"),
            "observed_at": None,
            "status": safe_status,
            "observation_completeness": _allow_value(obs.get("observation_completeness"), _VALID_COMPLETENESS, "incomplete"),
            "independently_verified": bool(obs.get("independently_verified", False)),
            "authenticated": bool(obs.get("authenticated", False)),
            "reported_peer_validation": _allow_value(obs.get("reported_peer_validation"), _VALID_REPORTED_PEER_VALIDATION, "other_redacted"),
            "reported_server_identity_verified": bool(obs.get("reported_server_identity_verified", False)),
            "reported_client_authenticated": bool(obs.get("reported_client_authenticated", False)),
            "verification_status": _allow_value(obs.get("verification_status"), _VALID_VERIFICATION_STATUSES, "unknown"),
            "verification_context": _allow_value(obs.get("verification_context"), _VALID_VERIFICATION_CONTEXTS, "imported_collector_claim"),
            "confidence": ("imported_claim" if obs.get("ingestion_method") != "trusted_runtime" else
                           _allow_value(obs.get("confidence"), _VALID_CONFIDENCES, "unknown")),
            "pqc_public_key_signal": _allow_value(obs.get("pqc_public_key_signal"), _VALID_PQC_SIGNALS, "unknown"),
            "certificate_asset_id": (
                id_map[obs["certificate_asset_id"]]
                if obs.get("certificate_asset_id") in id_map
                else None
            ),
            "rules_version": _allow_value(obs.get("rules_version"), _VALID_RULES_VERSIONS, None),
            "source_schema_version": _allow_value(obs.get("source_schema_version"), SUPPORTED_INPUT_SCHEMAS, None),
            "limitations_count": len(obs.get("limitations") or []),
            "redacted": True,
        })

    # 5. Findings (field + value allowlisted)
    out_findings: list[dict[str, Any]] = []
    observations_by_id = {obs["observation_id"]: obs for obs in inventory["observations"]}
    for fnd in inventory["findings"]:
        imported = observations_by_id[fnd["observation_id"]].get("ingestion_method") != "trusted_runtime"
        mm = [x for x in (fnd.get("missing_metadata") or []) if x in {"rules_version", "reference_basis", "reference"}]
        out_findings.append({
            "finding_id": rand_id(fnd["finding_id"], "finding"),
            "observation_id": id_map[fnd["observation_id"]],
            "target_type": fnd.get("target_type") if fnd.get("target_type") in {"asset", "capability", "observation"} else "observation",
            "target_id": id_map[fnd["target_id"]],
            "rule_id": _allow_value(fnd.get("rule_id"), _VALID_RULE_IDS, "redacted_custom_rule"),
            "rules_version": _allow_value(fnd.get("rules_version"), _VALID_RULES_VERSIONS, None),
            "category": _allow_value(fnd.get("category"), _VALID_CATEGORIES, None),
            "reference_basis": _allow_value(fnd.get("reference_basis"), _VALID_REFERENCE_BASES, None),
            "severity": _allow_value(fnd.get("severity"), _VALID_SEVERITIES, "info"),
            "confidence": "imported_claim" if imported else _allow_value(fnd.get("confidence"), _VALID_CONFIDENCES, "unknown"),
            "verification_status": "imported_claim_unverified" if imported else _allow_value(fnd.get("verification_status"), _VALID_VERIFICATION_STATUSES, "unknown"),
            "missing_metadata": mm,
            "detail": None,
            "evidence": None,
            "reference": None,
            "redacted": True,
        })

    # 6. Relationships (field + value allowlisted)
    out_rels: list[dict[str, Any]] = []
    for rel in inventory["relationships"]:
        safe_ctx: dict[str, Any] = {}
        if isinstance(rel.get("context"), dict):
            ctx = rel["context"]
            if "usage_role" in ctx:
                val = _allow_value(ctx["usage_role"], _VALID_USAGE_ROLES, None)
                if val is not None:
                    safe_ctx["usage_role"] = val
            if "verification_status" in ctx:
                safe_ctx["verification_status"] = _allow_value(
                    ctx["verification_status"], _VALID_VERIFICATION_STATUSES, "unknown"
                )
            if "verification_context" in ctx:
                safe_ctx["verification_context"] = _allow_value(
                    ctx["verification_context"], _VALID_VERIFICATION_CONTEXTS, "imported_collector_claim"
                )
            if "reported_server_identity_verified" in ctx:
                safe_ctx["reported_server_identity_verified"] = bool(ctx["reported_server_identity_verified"])
            if "reported_client_authenticated" in ctx:
                safe_ctx["reported_client_authenticated"] = bool(ctx["reported_client_authenticated"])
            if "pqc_public_key_signal" in ctx:
                safe_ctx["pqc_public_key_signal"] = _allow_value(
                    ctx["pqc_public_key_signal"], _VALID_PQC_SIGNALS, "unknown"
                )
            if "chain_provenance" in ctx:
                val = _allow_value(ctx["chain_provenance"], _VALID_CHAIN_PROVENANCES, None)
                if val is not None:
                    safe_ctx["chain_provenance"] = val
            if "chain_position" in ctx:
                pos = ctx["chain_position"]
                if isinstance(pos, int) and not isinstance(pos, bool) and 0 <= pos <= MAX_CHAIN_CERTS:
                    safe_ctx["chain_position"] = pos
        rec: dict[str, Any] = {
            "relationship_id": rand_id(rel["relationship_id"], "relationship"),
            "from_id": id_map[rel["from_id"]],
            "relation": rel["relation"],
            "to_id": id_map[rel["to_id"]],
            "observation_id": id_map[rel["observation_id"]],
            "redacted": True,
        }
        if safe_ctx:
            rec["context"] = safe_ctx
        out_rels.append(rec)

    # Coverage is calculated from the exported graph, never copied from
    # caller-controlled counters or completion labels.
    counts = {"observed": 0, "partial": 0, "error": 0}
    for obs in out_obs:
        counts[obs["status"]] += 1
    cov = inventory["coverage_summary"]
    scope = cov.get("declared_scope")
    if scope is not None and (not isinstance(scope, str) or len(scope) > 1024):
        raise DiscoveryError("Invalid declared scope.")
    if counts["partial"] or counts["error"]:
        scope_status = "incomplete"
    elif scope is None:
        scope_status = "not_declared"
    elif out_obs:
        scope_status = "all_supplied_records_observed"
    else:
        scope_status = "incomplete"
    limitations = set()
    for obs in inventory["observations"]:
        limitations.update(_require_str_list(obs.get("limitations") or [], "observation.limitations"))
    out_cov = {
        "declared_scope": None,
        "observations_by_status": counts,
        "sources_assessed": len(out_sources),
        "partial_observations": counts["partial"],
        "failed_observations": counts["error"],
        "known_limitations": [],
        "known_limitations_count": len(limitations),
        "scope_completion_status": scope_status,
        "organisation_inventory_complete": False,
        "security_conclusion": "not_assessed_no_findings_does_not_imply_security_or_compliance",
    }

    result = {
        "schema_version": INVENTORY_SCHEMA_VERSION,
        "tool_version": __version__,
        "generated_at": None,
        "redaction_profile": "shareable",
        "cbom_compliance_status": "not_validated",
        "privacy_notice": (
            "Shareable export uses explicit field and value allowlists with random, "
            "export-specific pseudonyms across all six collections and omits "
            "hostnames, IPs, banners, fingerprints, free text, and internal "
            "references, ports, and exact timestamps. Collection order is based "
            "only on random export IDs. Output remains potentially sensitive and is NOT "
            "guaranteed anonymous; review manually before external sharing."
        ),
        "coverage_summary": out_cov,
        "sources": out_sources,
        "assets": out_assets,
        "capabilities": out_caps,
        "observations": out_obs,
        "findings": out_findings,
        "relationships": out_rels,
    }
    # Original deterministic IDs must not influence the exported list order.
    # Sort exclusively on fresh random export-local IDs.
    for collection, id_field in (
        ("sources", "source_id"), ("assets", "asset_id"),
        ("capabilities", "capability_id"), ("observations", "observation_id"),
        ("findings", "finding_id"), ("relationships", "relationship_id"),
    ):
        result[collection].sort(key=lambda row: row[id_field])
    verify_referential_integrity(result)
    return result


def import_snapshot_files(
    paths: list[Path],
    declared_scope: str | None = None,
    profile: str = "local",
) -> dict[str, Any]:
    """Offline import of operator-selected collector JSON snapshot files."""
    if not paths or len(paths) > MAX_IMPORT_FILES:
        raise DiscoveryError(f"Supply between 1 and {MAX_IMPORT_FILES} snapshot files.")
    total_bytes = 0
    builder = InventoryBuilder(declared_scope=declared_scope)
    for path in paths:
        raw = load_snapshot_file(path)
        total_bytes += len(raw)
        if total_bytes > MAX_CUMULATIVE_IMPORT_BYTES:
            raise DiscoveryError("Cumulative snapshot import size exceeded safety limit.")
        record = parse_snapshot_json(raw)
        builder.add_record(record, ingestion_method="offline_json_file")
    return export_inventory(builder.build(), profile=profile)
