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
from .core import DiscoveryError
from .ssh import (
    COMPRESSION_CLASSIFICATIONS,
    ENCRYPTION_CLASSIFICATIONS,
    HOST_KEY_CLASSIFICATIONS,
    KEX_CLASSIFICATIONS,
    KNOWN_PROTOCOL_EXTENSIONS,
    MAC_CLASSIFICATIONS,
    MAX_ALGORITHM_NAME_BYTES,
)

INVENTORY_SCHEMA_VERSION = "0.2-inventory"
SUPPORTED_INPUT_SCHEMAS = frozenset({"0.1-prototype"})

MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024           # 2 MiB per file
MAX_CUMULATIVE_IMPORT_BYTES = 16 * 1024 * 1024  # 16 MiB total
MAX_IMPORT_FILES = 100
MAX_JSON_DEPTH = 16
MAX_COLLECTION_ITEMS = 1024
MAX_TOTAL_ASSETS = 10000
MAX_TOTAL_CAPABILITIES = 10000
MAX_TOTAL_OBSERVATIONS = 10000
MAX_TOTAL_RELATIONSHIPS = 50000
MAX_KEY_BITS = 65536

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ALGO_NAME_RE = re.compile(r"^[A-Za-z0-9._+@=-]+$")

# Public recognised algorithm/extension allowlist used by 'shareable' export.
# Any algorithm name NOT in this allowlist is replaced with a random export-local
# pseudonym so vendor/org-specific names cannot leak identifying information.
_RECOGNISED_SSH_ALGORITHMS = frozenset(
    set(KEX_CLASSIFICATIONS.keys())
    | set(HOST_KEY_CLASSIFICATIONS.keys())
    | set(ENCRYPTION_CLASSIFICATIONS.keys())
    | set(MAC_CLASSIFICATIONS.keys())
    | set(COMPRESSION_CLASSIFICATIONS.keys())
    | set(KNOWN_PROTOCOL_EXTENSIONS.keys())
)
_RECOGNISED_TLS_VERSIONS = frozenset({"TLSv1.2", "TLSv1.3", "TLSv1.1", "TLSv1.0"})
_RECOGNISED_SSH_VERSIONS = frozenset({"2.0", "1.99", "1.5"})
_SAFE_TLS_CIPHER_RE = re.compile(
    r"^(?:TLS_(?:AES_(?:128|256)_GCM_SHA(?:256|384)|CHACHA20_POLY1305_SHA256|AES_128_CCM(?:_8)?_SHA256)"
    r"|(?:ECDHE|DHE|AES)(?:-[A-Z0-9]+){1,6})$"
)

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
_VALID_CONFIDENCES = frozenset({"observed", "advertised", "inferred", "unknown"})
_COMPLETE_COMPLETENESS_VALUES = frozenset({
    "single_certificate",
    "leaf_and_negotiated_tls",
    "banner_and_kexinit",
})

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
    "tls_endpoint": frozenset({"type", "host", "port"}),
    "ssh_endpoint": frozenset({"type", "host", "port", "connected_address"}),
}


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
        # Catch exponent overflow such as 1e309 that bypasses parse_constant.
        if not math.isfinite(obj):
            raise DiscoveryError("Non-finite numeric value rejected.")
    elif isinstance(obj, dict):
        if len(obj) > MAX_COLLECTION_ITEMS:
            raise DiscoveryError("JSON object size exceeded safety limit.")
        for key, value in obj.items():
            if not isinstance(key, str):
                raise DiscoveryError("JSON object keys must be strings.")
            _check_depth_and_values(value, depth + 1)
    elif isinstance(obj, list):
        if len(obj) > MAX_COLLECTION_ITEMS:
            raise DiscoveryError("JSON array size exceeded safety limit.")
        for item in obj:
            _check_depth_and_values(item, depth + 1)


def _require_keys(obj: dict[str, Any], allowed: frozenset[str], label: str) -> None:
    extra = set(obj.keys()) - allowed
    if extra:
        raise DiscoveryError(f"Unexpected field(s) in {label}.")


def _require_str(value: Any, label: str, allow_none: bool = False) -> str | None:
    if value is None and allow_none:
        return None
    if not isinstance(value, str):
        raise DiscoveryError(f"Invalid type for {label}.")
    return value


def _require_iso_timestamp(value: Any, label: str, allow_none: bool = False) -> str | None:
    text = _require_str(value, label, allow_none=allow_none)
    if text is None:
        return None
    try:
        datetime.fromisoformat(text)
    except ValueError:
        raise DiscoveryError(f"Invalid ISO-8601 timestamp for {label}.") from None
    return text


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

    _require_keys(record, _TOP_LEVEL_KEYS, "snapshot")
    schema = _require_str(record.get("schema_version"), "schema_version")
    if schema not in SUPPORTED_INPUT_SCHEMAS:
        raise DiscoveryError("Unsupported snapshot schema_version.")

    _require_str(record.get("tool_version"), "tool_version", allow_none=True)
    _require_str(record.get("rules_version"), "rules_version", allow_none=True)
    _require_iso_timestamp(record.get("observed_at"), "observed_at", allow_none=True)
    status = _require_str(record.get("status"), "status")
    if status not in {"observed", "partial", "error"}:
        raise DiscoveryError("Invalid observation status.")
    completeness = _require_str(
        record.get("observation_completeness"), "observation_completeness", allow_none=True
    )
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
        port = _require_int(source.get("port"), "source.port")
        if port is None or not 1 <= port <= 65535:
            raise DiscoveryError("Invalid source.port.")
        if source_type == "ssh_endpoint":
            _require_str(source.get("connected_address"), "source.connected_address", allow_none=True)

    # Reject contradictory source-specific sections.
    if source_type == "public_certificate_file":
        if record.get("negotiated_tls") is not None or record.get("ssh") is not None:
            raise DiscoveryError("Unexpected TLS/SSH fields on certificate file record.")
    elif source_type == "tls_endpoint":
        if record.get("ssh") is not None:
            raise DiscoveryError("Unexpected SSH fields on TLS endpoint record.")
    elif source_type == "ssh_endpoint":
        if record.get("certificate") is not None or record.get("negotiated_tls") is not None:
            raise DiscoveryError("Unexpected certificate/TLS fields on SSH endpoint record.")

    # Validate certificate section.
    cert = record.get("certificate")
    if cert is not None:
        if not isinstance(cert, dict):
            raise DiscoveryError("certificate must be a JSON object.")
        _require_keys(cert, _CERT_KEYS, "certificate")
        fp = _require_str(cert.get("fingerprint_sha256"), "certificate.fingerprint_sha256")
        if fp is None or not _HEX64_RE.fullmatch(fp):
            raise DiscoveryError("Invalid certificate SHA-256 fingerprint.")
        _require_iso_timestamp(cert.get("not_before"), "certificate.not_before", allow_none=True)
        _require_iso_timestamp(cert.get("not_after"), "certificate.not_after", allow_none=True)
        _require_str(cert.get("public_key_family"), "certificate.public_key_family")
        bits = _require_int(cert.get("public_key_bits"), "certificate.public_key_bits", allow_none=True)
        if bits is not None and not 1 <= bits <= MAX_KEY_BITS:
            raise DiscoveryError("Invalid certificate.public_key_bits.")
        _require_str(cert.get("signature_algorithm_oid"), "certificate.signature_algorithm_oid", allow_none=True)
        _require_str(cert.get("signature_hash"), "certificate.signature_hash", allow_none=True)
        _require_str(cert.get("pqc_public_key_signal"), "certificate.pqc_public_key_signal", allow_none=True)

    # Validate TLS section.
    tls = record.get("negotiated_tls")
    if tls is not None:
        if not isinstance(tls, dict):
            raise DiscoveryError("negotiated_tls must be a JSON object.")
        _require_keys(tls, _TLS_KEYS, "negotiated_tls")
        _require_str(tls.get("version"), "negotiated_tls.version", allow_none=True)
        _require_str(tls.get("cipher_suite"), "negotiated_tls.cipher_suite", allow_none=True)
        _require_str(tls.get("peer_validation"), "negotiated_tls.peer_validation", allow_none=True)

    # Validate SSH section.
    ssh = record.get("ssh")
    if ssh is not None:
        if not isinstance(ssh, dict):
            raise DiscoveryError("ssh must be a JSON object.")
        _require_keys(ssh, _SSH_KEYS, "ssh")
        _require_str(ssh.get("protocol_version"), "ssh.protocol_version")
        _require_int(ssh.get("pre_banner_lines_skipped"), "ssh.pre_banner_lines_skipped", allow_none=True)
        _require_bool(ssh.get("banner_included"), "ssh.banner_included", allow_none=True)
        _require_str(ssh.get("raw_banner"), "ssh.raw_banner", allow_none=True)
        _require_bool(ssh.get("first_kex_packet_follows"), "ssh.first_kex_packet_follows", allow_none=True)
        _require_str_list(ssh.get("languages_client_to_server"), "ssh.languages_client_to_server", allow_none=True)
        _require_str_list(ssh.get("languages_server_to_client"), "ssh.languages_server_to_client", allow_none=True)
        _require_str(ssh.get("host_key_sizes"), "ssh.host_key_sizes", allow_none=True)
        # Stage 1 invariant: negotiated_algorithms and verified_host_keys MUST be null.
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
                _require_str(ext.get("source_list"), "protocol_extension.source_list", allow_none=True)
                _require_str(ext.get("purpose"), "protocol_extension.purpose", allow_none=True)
                _require_str(ext.get("reference"), "protocol_extension.reference", allow_none=True)

    # Semantic completeness requirements for status == "observed".
    if status == "observed":
        if source_type == "public_certificate_file" and cert is None:
            raise DiscoveryError("Observed certificate file record must include certificate metadata.")
        if source_type == "tls_endpoint":
            if cert is None or tls is None or not tls.get("version") or not tls.get("cipher_suite"):
                raise DiscoveryError("Observed TLS record must include certificate and negotiated TLS evidence.")
        if source_type == "ssh_endpoint":
            if ssh is None or ssh.get("advertised_algorithms") is None:
                raise DiscoveryError("Observed SSH Stage 1 record must include advertised_algorithms evidence.")

    # Validate assessment section.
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
    """Atomic staging buffer so rejected records never partially mutate inventory."""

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
        key: str,
        value: dict[str, Any],
        label: str,
    ) -> str:
        # Check against both committed inventory and current staging batch.
        if key in existing_map:
            if canonical_json_bytes(existing_map[key]) != canonical_json_bytes(value):
                raise DiscoveryError(f"Conflicting {label} metadata detected.")
            return key
        return _put_unique(staged, key, value, label)

    def add_source(self, src_id: str, rec: dict[str, Any]) -> str:
        return self._stage_unique(self.sources, self.parent.sources, src_id, rec, "source")

    def add_asset(self, asset_id: str, rec: dict[str, Any]) -> str:
        return self._stage_unique(self.assets, self.parent.assets, asset_id, rec, "asset")

    def add_capability(self, cap_id: str, rec: dict[str, Any]) -> str:
        return self._stage_unique(self.capabilities, self.parent.capabilities, cap_id, rec, "capability")

    def add_observation(self, obs_id: str, rec: dict[str, Any]) -> str:
        return self._stage_unique(self.observations, self.parent.observations, obs_id, rec, "observation")

    def add_finding(self, fnd_id: str, rec: dict[str, Any]) -> str:
        return self._stage_unique(self.findings, self.parent.findings, fnd_id, rec, "finding")

    def add_relationship(self, rel_id: str, rec: dict[str, Any]) -> str:
        return self._stage_unique(self.relationships, self.parent.relationships, rel_id, rec, "relationship")

    def commit(self) -> None:
        if len(self.parent.assets) + len(set(self.assets) - set(self.parent.assets)) > MAX_TOTAL_ASSETS:
            raise DiscoveryError("Aggregate asset count exceeded safety limit.")
        if len(self.parent.capabilities) + len(set(self.capabilities) - set(self.parent.capabilities)) > MAX_TOTAL_CAPABILITIES:
            raise DiscoveryError("Aggregate capability count exceeded safety limit.")
        if len(self.parent.observations) + len(set(self.observations) - set(self.parent.observations)) > MAX_TOTAL_OBSERVATIONS:
            raise DiscoveryError("Aggregate observation count exceeded safety limit.")
        if len(self.parent.relationships) + len(set(self.relationships) - set(self.parent.relationships)) > MAX_TOTAL_RELATIONSHIPS:
            raise DiscoveryError("Aggregate relationship count exceeded safety limit.")
        self.parent.sources.update(self.sources)
        self.parent.assets.update(self.assets)
        self.parent.capabilities.update(self.capabilities)
        self.parent.observations.update(self.observations)
        self.parent.findings.update(self.findings)
        self.parent.relationships.update(self.relationships)


class InventoryBuilder:
    """Builds a deduplicated, provenance-preserving 0.2-inventory object."""

    def __init__(self, declared_scope: str | None = None) -> None:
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
        # Primary certificate identity is the complete SHA-256 fingerprint.
        # Policy-derived PQC assessments are stored on observations/relationships,
        # NOT inside the intrinsic certificate asset identity.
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
        # Reject contradictory intrinsic metadata associated with the same fingerprint.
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
        fnd_core: dict[str, Any] = {
            "observation_id": observation_id,
            "rule_id": raw_finding["rule_id"],
            "rules_version": rules_version,
            "category": raw_finding.get("category"),
            "reference_basis": reference_basis,
            "severity": raw_finding["severity"],
            "confidence": raw_finding.get("confidence"),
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

        # Deduplicate repeated evidence names to prevent excessive relationship links.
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
        """Validate, stage atomically, and ingest one collector record."""
        record = validate_snapshot_record(record)
        batch = _StagingBatch(self)

        if "schema_version" not in record:
            obs_id = self._ingest_legacy_error(batch, record, ingestion_method)
        else:
            source_type = record["source"]["type"]
            if source_type == "public_certificate_file":
                obs_id = self._ingest_certificate_file(batch, record, ingestion_method)
            elif source_type == "tls_endpoint":
                obs_id = self._ingest_tls(batch, record, ingestion_method)
            elif source_type == "ssh_endpoint":
                obs_id = self._ingest_ssh(batch, record, ingestion_method)
            else:
                raise DiscoveryError("Unsupported source.type.")

        # Commit ONLY if all validation & conflict checks succeeded.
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
        self, batch: _StagingBatch, record: dict[str, Any], ingestion_method: str
    ) -> str:
        cert_raw = record["certificate"]
        asset_id = self._add_certificate_asset(batch, cert_raw)

        source_label = record["source"].get("source_label")
        src_core: dict[str, Any] = {
            "source_type": "public_certificate_file",
            "host": None,
            "port": None,
            "source_label": source_label,
            "anonymous_evidence_binding": None if source_label else cert_raw["fingerprint_sha256"],
        }
        src_id = deterministic_id("source", src_core)
        batch.add_source(src_id, {"source_id": src_id, **src_core})

        is_offline_import = ingestion_method == "offline_json_file"
        ver_status = "imported_claim_unverified" if is_offline_import else "parsed_unverified"
        ver_context = "imported_collector_claim" if is_offline_import else "certificate_parsing"

        obs_core = {
            "source_id": src_id,
            "collector": "certificate_file",
            "originating_collector": "public_certificate_file",
            "ingestion_method": ingestion_method,
            "observed_at": record.get("observed_at"),
            "status": record["status"],
            "observation_completeness": record.get("observation_completeness") or "single_certificate",
            "independently_verified": False,
            "authenticated": False,
            "reported_peer_validation": None,
            "reported_server_identity_verified": False,
            "reported_client_authenticated": False,
            "verification_status": ver_status,
            "verification_context": ver_context,
            "confidence": "observed",
            "pqc_public_key_signal": cert_raw.get("pqc_public_key_signal", "unknown"),
            "connected_address": None,
            "raw_banner": None,
            "rules_version": record.get("rules_version"),
            "source_schema_version": record["schema_version"],
            "evidence_summary": {"certificate_fingerprint_sha256": cert_raw["fingerprint_sha256"]},
            "limitations": list(
                record.get("limitations")
                or ["Single public certificate file parsed locally; no chain or trust validation performed."]
            ),
        }
        obs_id = deterministic_id("observation", obs_core)
        batch.add_observation(obs_id, {"observation_id": obs_id, **obs_core})
        self._add_relationship(batch, obs_id, "observed_by", src_id, obs_id)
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
        for finding in record.get("findings") or []:
            self._add_finding(batch, finding, obs_id, "asset", asset_id, {}, ver_status)
        return obs_id

    def _ingest_tls(
        self, batch: _StagingBatch, record: dict[str, Any], ingestion_method: str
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
        reported_peer_validation = tls_raw.get("peer_validation")
        reported_server_verified = reported_peer_validation == "verified_by_runtime"
        is_offline_import = ingestion_method == "offline_json_file"

        # Offline JSON imports MUST NOT automatically receive independently
        # verified or authenticated status.
        if is_offline_import:
            ver_status = "imported_claim_unverified"
            ver_context = "imported_collector_claim"
            authenticated = False
        elif reported_server_verified:
            ver_status = "verified_by_runtime"
            ver_context = "tls_server_identity_verification"
            authenticated = False  # TLS server identity verification != client auth
        else:
            ver_status = "unknown"
            ver_context = "imported_collector_claim"
            authenticated = False

        obs_core = {
            "source_id": src_id,
            "collector": "tls_verified",
            "originating_collector": "tls_endpoint",
            "ingestion_method": ingestion_method,
            "observed_at": record.get("observed_at"),
            "status": record["status"],
            "observation_completeness": record.get("observation_completeness") or "leaf_and_negotiated_tls",
            "independently_verified": False,
            "authenticated": authenticated,
            "reported_peer_validation": reported_peer_validation,
            "reported_server_identity_verified": reported_server_verified,
            "reported_client_authenticated": False,
            "verification_status": ver_status,
            "verification_context": ver_context,
            "confidence": "observed",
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
            cap_ver = "imported_claim_unverified" if is_offline_import else (
                "verified_negotiated" if reported_server_verified else "unknown"
            )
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

    def _ingest_ssh(
        self, batch: _StagingBatch, record: dict[str, Any], ingestion_method: str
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
        rules_version = record.get("rules_version") or assessment.get("rules_version")
        adv = ssh_raw.get("advertised_algorithms")
        exts = ssh_raw.get("protocol_extensions") or []
        is_offline_import = ingestion_method == "offline_json_file"
        ver_status = "imported_claim_unverified" if is_offline_import else "unverified_advertised"
        ver_context = "imported_collector_claim" if is_offline_import else "ssh_advertised_capabilities"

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
            "status": record["status"],
            "observation_completeness": record.get("observation_completeness") or "identification_only",
            "independently_verified": False,
            "authenticated": False,
            "reported_peer_validation": None,
            "reported_server_identity_verified": False,
            "reported_client_authenticated": False,
            "verification_status": ver_status,
            "verification_context": ver_context,
            "confidence": "advertised" if adv is not None else "observed",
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
        return inventory


def _check_unique_ids(items: list[dict[str, Any]], id_field: str, allowed_prefixes: tuple[str, ...]) -> set[str]:
    ids: set[str] = set()
    for item in items:
        item_id = item.get(id_field)
        if not isinstance(item_id, str) or not any(item_id.startswith(p) for p in allowed_prefixes):
            raise DiscoveryError(f"Referential integrity error: invalid {id_field} prefix.")
        if item_id in ids:
            raise DiscoveryError(f"Referential integrity error: duplicate {id_field}.")
        ids.add(item_id)
    return ids


def verify_referential_integrity(inventory: dict[str, Any]) -> None:
    """Verify ID uniqueness, prefix types, and edge consistency across all 6 collections."""
    source_ids = _check_unique_ids(inventory["sources"], "source_id", ("source:",))
    asset_ids = _check_unique_ids(inventory["assets"], "asset_id", ("asset_cert:", "asset_proto:"))
    cap_ids = _check_unique_ids(inventory["capabilities"], "capability_id", ("capability:",))
    obs_ids = _check_unique_ids(inventory["observations"], "observation_id", ("observation:",))
    fnd_ids = _check_unique_ids(inventory["findings"], "finding_id", ("finding:",))
    _check_unique_ids(inventory["relationships"], "relationship_id", ("relationship:",))

    for obs in inventory["observations"]:
        if obs["source_id"] not in source_ids:
            raise DiscoveryError("Referential integrity error: missing observation source_id.")

    for fnd in inventory["findings"]:
        if fnd["observation_id"] not in obs_ids:
            raise DiscoveryError("Referential integrity error: missing finding observation_id.")
        ttype = fnd.get("target_type")
        tid = fnd.get("target_id")
        if ttype == "asset" and tid not in asset_ids:
            raise DiscoveryError("Referential integrity error: finding target asset missing.")
        elif ttype == "capability" and tid not in cap_ids:
            raise DiscoveryError("Referential integrity error: finding target capability missing.")
        elif ttype == "observation" and tid not in obs_ids:
            raise DiscoveryError("Referential integrity error: finding target observation missing.")
        elif ttype not in {"asset", "capability", "observation"}:
            raise DiscoveryError("Referential integrity error: invalid finding target_type.")

    for rel in inventory["relationships"]:
        if rel["observation_id"] not in obs_ids:
            raise DiscoveryError("Referential integrity error: missing relationship observation_id.")
        relation = rel["relation"]
        fid, tid = rel["from_id"], rel["to_id"]
        if relation == "observed_by":
            ok = fid in obs_ids and tid in source_ids
        elif relation in {"presents_certificate", "negotiates_protocol"}:
            ok = fid in source_ids and tid in asset_ids
        elif relation in {"advertises_capability", "negotiates_capability", "advertises_protocol_signal"}:
            ok = fid in source_ids and tid in cap_ids
        elif relation == "applies_to":
            ok = fid in fnd_ids and tid in (asset_ids | cap_ids | obs_ids)
        else:
            ok = False
        if not ok:
            raise DiscoveryError("Referential integrity error: invalid relationship edge or type.")


def _is_recognised_public_algorithm(name: str, protocol: str | None) -> bool:
    if protocol == "SSH":
        return name in _RECOGNISED_SSH_ALGORITHMS
    if protocol == "TLS":
        return bool(_SAFE_TLS_CIPHER_RE.fullmatch(name))
    return False


def export_inventory(inventory: dict[str, Any], profile: str = "local") -> dict[str, Any]:
    """Export inventory under 'local' or strict allowlisted 'shareable' profile.

    Never mutates the original inventory. Under 'shareable', builds brand-new
    allowlisted records with fresh random export-local IDs across ALL SIX
    collections (including capabilities). Unknown/vendor algorithm names are
    replaced with random export-local pseudonyms, free text/URLs/banners/IPs/
    hostnames/fingerprints/declared_scope are dropped, and the mapping is never
    exported.
    """
    if profile not in {"local", "shareable"}:
        raise DiscoveryError("Unsupported export profile.")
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

    # 1. Sources (allowlisted)
    out_sources: list[dict[str, Any]] = []
    for src in inventory["sources"]:
        out_sources.append({
            "source_id": rand_id(src["source_id"], "source"),
            "source_type": src["source_type"],
            "host": None,
            "port": src.get("port"),
            "source_label": None,
            "redacted": True,
        })

    # 2. Assets (allowlisted)
    out_assets: list[dict[str, Any]] = []
    for asset in inventory["assets"]:
        if asset["asset_type"] == "certificate":
            out_assets.append({
                "asset_id": rand_id(asset["asset_id"], "asset_cert"),
                "asset_type": "certificate",
                "fingerprint_sha256": None,
                "not_before": asset.get("not_before"),
                "not_after": asset.get("not_after"),
                "public_key_family": asset.get("public_key_family"),
                "public_key_bits": asset.get("public_key_bits"),
                "signature_algorithm_oid": asset.get("signature_algorithm_oid"),
                "signature_hash": asset.get("signature_hash"),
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

    # 3. Capabilities (allowlisted; fresh random IDs + unknown names pseudonymised)
    out_caps: list[dict[str, Any]] = []
    for cap in inventory["capabilities"]:
        proto = cap.get("protocol")
        safe_name, is_pseudonym = safe_algo_name(cap["name"], proto)
        cls = cap.get("classification")
        safe_cls = cls if cls in _VALID_CLASSIFICATIONS else "unknown"
        out_caps.append({
            "capability_id": rand_id(cap["capability_id"], "capability"),
            "kind": cap.get("kind"),
            "name": safe_name,
            "name_redacted": is_pseudonym,
            "protocol": proto if proto in {"TLS", "SSH"} else "other_redacted",
            "role": cap.get("role"),
            "direction": cap.get("direction"),
            "capability_state": cap.get("capability_state"),
            "verification_status": cap.get("verification_status"),
            "classification": safe_cls,
            "pqc_classification": cap.get("pqc_classification"),
            "rules_version": cap.get("rules_version"),
            "redacted": True,
        })

    # 4. Observations (allowlisted; no IPs, banners, free-text limitations, or evidence dicts)
    out_obs: list[dict[str, Any]] = []
    for obs in inventory["observations"]:
        out_obs.append({
            "observation_id": rand_id(obs["observation_id"], "observation"),
            "source_id": id_map[obs["source_id"]],
            "collector": obs.get("collector"),
            "originating_collector": obs.get("originating_collector"),
            "ingestion_method": obs.get("ingestion_method"),
            "observed_at": obs.get("observed_at"),
            "status": obs.get("status"),
            "observation_completeness": obs.get("observation_completeness"),
            "independently_verified": bool(obs.get("independently_verified", False)),
            "authenticated": bool(obs.get("authenticated", False)),
            "reported_peer_validation": obs.get("reported_peer_validation"),
            "reported_server_identity_verified": bool(obs.get("reported_server_identity_verified", False)),
            "reported_client_authenticated": bool(obs.get("reported_client_authenticated", False)),
            "verification_status": obs.get("verification_status"),
            "verification_context": obs.get("verification_context"),
            "confidence": obs.get("confidence"),
            "pqc_public_key_signal": obs.get("pqc_public_key_signal"),
            "rules_version": obs.get("rules_version"),
            "source_schema_version": obs.get("source_schema_version"),
            "limitations_count": len(obs.get("limitations") or []),
            "redacted": True,
        })

    # 5. Findings (allowlisted; no arbitrary free text, URLs, or internal references)
    out_findings: list[dict[str, Any]] = []
    for fnd in inventory["findings"]:
        rid = fnd.get("rule_id")
        cat = fnd.get("category")
        rb = fnd.get("reference_basis")
        sev = fnd.get("severity")
        conf = fnd.get("confidence")
        out_findings.append({
            "finding_id": rand_id(fnd["finding_id"], "finding"),
            "observation_id": id_map[fnd["observation_id"]],
            "target_type": fnd.get("target_type"),
            "target_id": id_map[fnd["target_id"]],
            "rule_id": rid if rid in _VALID_RULE_IDS else "redacted_custom_rule",
            "rules_version": fnd.get("rules_version"),
            "category": cat if cat in _VALID_CATEGORIES else None,
            "reference_basis": rb if rb in _VALID_REFERENCE_BASES else None,
            "severity": sev if sev in _VALID_SEVERITIES else "info",
            "confidence": conf if conf in _VALID_CONFIDENCES else "unknown",
            "verification_status": fnd.get("verification_status"),
            "missing_metadata": list(fnd.get("missing_metadata") or []),
            "detail": None,
            "evidence": None,
            "reference": None,
            "redacted": True,
        })

    # 6. Relationships (allowlisted; every reference rewritten)
    out_rels: list[dict[str, Any]] = []
    for rel in inventory["relationships"]:
        safe_ctx: dict[str, Any] | None = None
        if isinstance(rel.get("context"), dict):
            ctx = rel["context"]
            safe_ctx = {
                k: ctx[k]
                for k in (
                    "usage_role",
                    "verification_status",
                    "verification_context",
                    "reported_server_identity_verified",
                    "reported_client_authenticated",
                    "pqc_public_key_signal",
                )
                if k in ctx
            }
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

    cov = inventory["coverage_summary"]
    out_cov = {
        "declared_scope": None,
        "observations_by_status": dict(cov["observations_by_status"]),
        "sources_assessed": cov["sources_assessed"],
        "partial_observations": cov["partial_observations"],
        "failed_observations": cov["failed_observations"],
        "known_limitations": [],
        "known_limitations_count": len(cov.get("known_limitations") or []),
        "scope_completion_status": cov["scope_completion_status"],
        "organisation_inventory_complete": False,
        "security_conclusion": "not_assessed_no_findings_does_not_imply_security_or_compliance",
    }

    result = {
        "schema_version": INVENTORY_SCHEMA_VERSION,
        "tool_version": __version__,
        "generated_at": inventory.get("generated_at"),
        "redaction_profile": "shareable",
        "cbom_compliance_status": "not_validated",
        "privacy_notice": (
            "Shareable export uses an explicit allowlisted schema with random, "
            "export-specific pseudonyms across all six collections and omits "
            "hostnames, IPs, banners, fingerprints, free text, and internal "
            "references. Output remains potentially sensitive and is NOT "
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
