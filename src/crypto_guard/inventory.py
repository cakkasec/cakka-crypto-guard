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
import os
import re
import secrets
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .core import DiscoveryError
from .ssh import KNOWN_PROTOCOL_EXTENSIONS

INVENTORY_SCHEMA_VERSION = "0.2-inventory"
SUPPORTED_INPUT_SCHEMAS = frozenset({"0.1-prototype"})

MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024           # 2 MiB per file
MAX_CUMULATIVE_IMPORT_BYTES = 16 * 1024 * 1024  # 16 MiB total
MAX_IMPORT_FILES = 100
MAX_JSON_DEPTH = 16
MAX_COLLECTION_ITEMS = 1024

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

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


def _check_depth_and_size(obj: Any, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise DiscoveryError("JSON nesting depth exceeded safety limit.")
    if isinstance(obj, dict):
        if len(obj) > MAX_COLLECTION_ITEMS:
            raise DiscoveryError("JSON object size exceeded safety limit.")
        for key, value in obj.items():
            if not isinstance(key, str):
                raise DiscoveryError("JSON object keys must be strings.")
            _check_depth_and_size(value, depth + 1)
    elif isinstance(obj, list):
        if len(obj) > MAX_COLLECTION_ITEMS:
            raise DiscoveryError("JSON array size exceeded safety limit.")
        for item in obj:
            _check_depth_and_size(item, depth + 1)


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
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise DiscoveryError(f"Invalid string list for {label}.")
    return list(value)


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
    except (json.JSONDecodeError, ValueError):
        raise DiscoveryError("Malformed JSON snapshot.") from None
    if not isinstance(data, dict):
        raise DiscoveryError("Snapshot root must be a JSON object.")
    _check_depth_and_size(data)
    return validate_snapshot_record(data)


def validate_snapshot_record(record: dict[str, Any]) -> dict[str, Any]:
    """Validate a collector record dict against strict allowlisted schemas."""
    if not isinstance(record, dict):
        raise DiscoveryError("Snapshot record must be a JSON object.")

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
    _require_str(record.get("observed_at"), "observed_at", allow_none=True)
    status = _require_str(record.get("status"), "status")
    if status not in {"observed", "partial", "error"}:
        raise DiscoveryError("Invalid observation status.")
    _require_str(record.get("observation_completeness"), "observation_completeness", allow_none=True)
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
        _require_str(source.get("host"), "source.host")
        port = _require_int(source.get("port"), "source.port")
        if port is None or not 1 <= port <= 65535:
            raise DiscoveryError("Invalid source.port.")
        if source_type == "ssh_endpoint":
            _require_str(source.get("connected_address"), "source.connected_address", allow_none=True)

    if "certificate" in record and record["certificate"] is not None:
        cert = record["certificate"]
        if not isinstance(cert, dict):
            raise DiscoveryError("certificate must be a JSON object.")
        _require_keys(cert, _CERT_KEYS, "certificate")
        fp = _require_str(cert.get("fingerprint_sha256"), "certificate.fingerprint_sha256")
        if fp is None or not _HEX64_RE.fullmatch(fp):
            raise DiscoveryError("Invalid certificate SHA-256 fingerprint.")
        _require_str(cert.get("not_before"), "certificate.not_before", allow_none=True)
        _require_str(cert.get("not_after"), "certificate.not_after", allow_none=True)
        _require_str(cert.get("public_key_family"), "certificate.public_key_family")
        _require_int(cert.get("public_key_bits"), "certificate.public_key_bits", allow_none=True)
        _require_str(cert.get("signature_algorithm_oid"), "certificate.signature_algorithm_oid", allow_none=True)
        _require_str(cert.get("signature_hash"), "certificate.signature_hash", allow_none=True)
        _require_str(cert.get("pqc_public_key_signal"), "certificate.pqc_public_key_signal", allow_none=True)

    if "negotiated_tls" in record and record["negotiated_tls"] is not None:
        tls = record["negotiated_tls"]
        if not isinstance(tls, dict):
            raise DiscoveryError("negotiated_tls must be a JSON object.")
        _require_keys(tls, _TLS_KEYS, "negotiated_tls")
        _require_str(tls.get("version"), "negotiated_tls.version", allow_none=True)
        _require_str(tls.get("cipher_suite"), "negotiated_tls.cipher_suite", allow_none=True)
        _require_str(tls.get("peer_validation"), "negotiated_tls.peer_validation", allow_none=True)

    if "ssh" in record and record["ssh"] is not None:
        ssh = record["ssh"]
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
        adv = ssh.get("advertised_algorithms")
        if adv is not None:
            if not isinstance(adv, dict):
                raise DiscoveryError("ssh.advertised_algorithms must be a JSON object.")
            _require_keys(adv, _SSH_ADV_KEYS, "ssh.advertised_algorithms")
            for k in _SSH_ADV_KEYS:
                _require_str_list(adv.get(k), f"ssh.advertised_algorithms.{k}")
        exts = ssh.get("protocol_extensions")
        if exts is not None:
            if not isinstance(exts, list):
                raise DiscoveryError("ssh.protocol_extensions must be a list.")
            for ext in exts:
                if not isinstance(ext, dict):
                    raise DiscoveryError("protocol extension entry must be an object.")
                _require_keys(ext, _SSH_EXT_KEYS, "ssh.protocol_extensions[]")
                _require_str(ext.get("indicator"), "protocol_extension.indicator")
                _require_str(ext.get("source_list"), "protocol_extension.source_list", allow_none=True)
                _require_str(ext.get("purpose"), "protocol_extension.purpose", allow_none=True)
                _require_str(ext.get("reference"), "protocol_extension.reference", allow_none=True)

    if "assessment" in record and record["assessment"] is not None:
        assessment = record["assessment"]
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
                    if not isinstance(status_name, str):
                        raise DiscoveryError("Invalid classification key.")
                    _require_str_list(algo_names, f"algorithm_classifications.{group_name}.{status_name}")

    findings = record.get("findings")
    if findings is not None:
        if not isinstance(findings, list):
            raise DiscoveryError("findings must be a list.")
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
    """Build {group_name: {algo_name: status}} lookup from SSH assessment."""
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
        self, from_id: str, relation: str, to_id: str, observation_id: str, context: dict[str, Any] | None = None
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
        record = {"relationship_id": rel_id, **rel_core}
        return _put_unique(self.relationships, rel_id, record, "relationship")

    def _add_finding(
        self,
        raw_finding: dict[str, Any],
        observation_id: str,
        target_type: str,
        target_id: str,
        cap_ids_by_name: dict[str, list[str]],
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
            "target_type": target_type,
            "target_id": target_id,
            "detail": raw_finding["detail"],
            "evidence": list(evidence) if isinstance(evidence, list) else evidence,
            "reference": reference,
            "missing_metadata": missing_metadata,
        }
        fnd_id = deterministic_id("finding", fnd_core)
        record = {"finding_id": fnd_id, **fnd_core}
        _put_unique(self.findings, fnd_id, record, "finding")
        self._add_relationship(fnd_id, "applies_to", target_id, observation_id)

        # For multi-algorithm findings, also link to every matching capability
        # in the same observation without losing the original evidence group.
        ev_names = evidence if isinstance(evidence, list) else ([evidence] if isinstance(evidence, str) else [])
        for name in ev_names:
            for cap_id in cap_ids_by_name.get(name, []):
                self._add_relationship(fnd_id, "applies_to", cap_id, observation_id)
        return fnd_id

    def add_record(
        self,
        record: dict[str, Any],
        ingestion_method: str = "direct_adapter",
    ) -> str:
        """Validate and ingest one 0.1-prototype or legacy error record."""
        record = validate_snapshot_record(record)

        if "schema_version" not in record:
            return self._ingest_legacy_error(record, ingestion_method)

        source_raw = record["source"]
        source_type = source_raw["type"]
        if source_type == "public_certificate_file":
            return self._ingest_certificate_file(record, ingestion_method)
        if source_type == "tls_endpoint":
            return self._ingest_tls(record, ingestion_method)
        if source_type == "ssh_endpoint":
            return self._ingest_ssh(record, ingestion_method)
        raise DiscoveryError("Unsupported source.type.")

    def _ingest_legacy_error(self, record: dict[str, Any], ingestion_method: str) -> str:
        src_core = {
            "source_type": "unknown_legacy_error",
            "host": None,
            "port": None,
            "source_label": None,
        }
        src_id = deterministic_id("source", src_core)
        _put_unique(self.sources, src_id, {"source_id": src_id, **src_core}, "source")

        evidence_summary = {"message": record.get("message")}
        obs_core = {
            "source_id": src_id,
            "collector": "unknown_legacy_error",
            "originating_collector": "legacy_cli_error",
            "ingestion_method": ingestion_method,
            "observed_at": None,
            "status": "error",
            "observation_completeness": "failed",
            "authenticated": None,
            "verification_status": "unknown",
            "verification_context": "imported_collector_claim",
            "confidence": "unknown",
            "connected_address": None,
            "raw_banner": None,
            "rules_version": None,
            "source_schema_version": None,
            "evidence_summary": evidence_summary,
            "limitations": ["Legacy error record lacked source, schema_version, and timestamp."],
        }
        obs_id = deterministic_id("observation", obs_core)
        _put_unique(self.observations, obs_id, {"observation_id": obs_id, **obs_core}, "observation")
        self._add_relationship(obs_id, "observed_by", src_id, obs_id)
        return obs_id

    def _add_certificate_asset(self, cert_raw: dict[str, Any]) -> str:
        # Strictly intrinsic certificate properties only (no verification status,
        # role, source, or observation timestamp).
        asset_core = {
            "asset_type": "certificate",
            "fingerprint_sha256": cert_raw["fingerprint_sha256"],
            "not_before": cert_raw.get("not_before"),
            "not_after": cert_raw.get("not_after"),
            "public_key_family": cert_raw["public_key_family"],
            "public_key_bits": cert_raw.get("public_key_bits"),
            "signature_algorithm_oid": cert_raw.get("signature_algorithm_oid"),
            "signature_hash": cert_raw.get("signature_hash"),
            "pqc_public_key_signal": cert_raw.get("pqc_public_key_signal", "unknown"),
        }
        asset_id = deterministic_id("asset_cert", asset_core)
        _put_unique(self.assets, asset_id, {"asset_id": asset_id, **asset_core}, "asset")
        return asset_id

    def _ingest_certificate_file(self, record: dict[str, Any], ingestion_method: str) -> str:
        cert_raw = record.get("certificate")
        if not cert_raw:
            raise DiscoveryError("Certificate file observation is missing certificate metadata.")
        asset_id = self._add_certificate_asset(cert_raw)

        source_label = record["source"].get("source_label")
        # Without an explicit opaque source_label, bind to this observation's
        # certificate evidence so two anonymous records are not assumed to come
        # from the same physical file.
        src_core: dict[str, Any] = {
            "source_type": "public_certificate_file",
            "host": None,
            "port": None,
            "source_label": source_label,
            "anonymous_evidence_binding": None if source_label else cert_raw["fingerprint_sha256"],
        }
        src_id = deterministic_id("source", src_core)
        _put_unique(self.sources, src_id, {"source_id": src_id, **src_core}, "source")

        evidence_summary = {"certificate_fingerprint_sha256": cert_raw["fingerprint_sha256"]}
        obs_core = {
            "source_id": src_id,
            "collector": "certificate_file",
            "originating_collector": "public_certificate_file",
            "ingestion_method": ingestion_method,
            "observed_at": record.get("observed_at"),
            "status": record["status"],
            "observation_completeness": record.get("observation_completeness") or "single_certificate",
            "authenticated": False,
            "verification_status": "parsed_unverified",
            "verification_context": "certificate_parsing",
            "confidence": "observed",
            "connected_address": None,
            "raw_banner": None,
            "rules_version": record.get("rules_version"),
            "source_schema_version": record["schema_version"],
            "evidence_summary": evidence_summary,
            "limitations": list(
                record.get("limitations")
                or ["Single public certificate file parsed locally; no chain or trust validation performed."]
            ),
        }
        obs_id = deterministic_id("observation", obs_core)
        _put_unique(self.observations, obs_id, {"observation_id": obs_id, **obs_core}, "observation")
        self._add_relationship(obs_id, "observed_by", src_id, obs_id)
        self._add_relationship(
            src_id,
            "presents_certificate",
            asset_id,
            obs_id,
            context={
                "usage_role": "public_certificate_metadata",
                "verification_status": "parsed_unverified",
                "verification_context": "certificate_parsing",
            },
        )

        for finding in record.get("findings") or []:
            self._add_finding(finding, obs_id, "asset", asset_id, {})
        return obs_id

    def _ingest_tls(self, record: dict[str, Any], ingestion_method: str) -> str:
        source_raw = record["source"]
        src_core = {
            "source_type": "tls_endpoint",
            "host": source_raw["host"],
            "port": source_raw["port"],
            "source_label": None,
        }
        src_id = deterministic_id("source", src_core)
        _put_unique(self.sources, src_id, {"source_id": src_id, **src_core}, "source")

        cert_raw = record.get("certificate")
        tls_raw = record.get("negotiated_tls") or {}
        peer_validation = tls_raw.get("peer_validation")
        is_verified = peer_validation == "verified_by_runtime"
        ver_status = "verified_by_runtime" if is_verified else "unknown"
        ver_context = (
            "tls_server_identity_verification"
            if is_verified
            else "imported_collector_claim"
        )

        evidence_summary = {
            "certificate_fingerprint_sha256": cert_raw["fingerprint_sha256"] if cert_raw else None,
            "negotiated_version": tls_raw.get("version"),
            "negotiated_cipher_suite": tls_raw.get("cipher_suite"),
            "peer_validation": peer_validation,
        }
        obs_core = {
            "source_id": src_id,
            "collector": "tls_verified",
            "originating_collector": "tls_endpoint",
            "ingestion_method": ingestion_method,
            "observed_at": record.get("observed_at"),
            "status": record["status"],
            "observation_completeness": record.get("observation_completeness") or "leaf_and_negotiated_tls",
            "authenticated": is_verified,
            "verification_status": ver_status,
            "verification_context": ver_context,
            "confidence": "observed",
            "connected_address": None,
            "raw_banner": None,
            "rules_version": record.get("rules_version"),
            "source_schema_version": record["schema_version"],
            "evidence_summary": evidence_summary,
            "limitations": list(
                record.get("limitations")
                or [
                    "Single leaf certificate and negotiated TLS parameters only; no full protocol/cipher enumeration.",
                    "TLS server identity verification does not imply client authentication or organisation-wide trust.",
                ]
            ),
        }
        obs_id = deterministic_id("observation", obs_core)
        _put_unique(self.observations, obs_id, {"observation_id": obs_id, **obs_core}, "observation")
        self._add_relationship(obs_id, "observed_by", src_id, obs_id)

        primary_target_type = "observation"
        primary_target_id = obs_id

        if cert_raw:
            cert_asset_id = self._add_certificate_asset(cert_raw)
            self._add_relationship(
                src_id,
                "presents_certificate",
                cert_asset_id,
                obs_id,
                context={
                    "usage_role": "tls_server_leaf_certificate",
                    "verification_status": ver_status,
                    "verification_context": ver_context,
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
            _put_unique(self.assets, proto_id, {"asset_id": proto_id, **proto_core}, "asset")
            self._add_relationship(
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
            cap_core = {
                "kind": "algorithm",
                "name": tls_raw["cipher_suite"],
                "protocol": "TLS",
                "role": "cipher_suite",
                "direction": "bidirectional",
                "capability_state": "negotiated",
                "classification": "unknown",
                "pqc_classification": "unknown",
                "rules_version": record.get("rules_version"),
            }
            cap_id = deterministic_id("capability", cap_core)
            _put_unique(self.capabilities, cap_id, {"capability_id": cap_id, **cap_core}, "capability")
            cap_ids_by_name.setdefault(tls_raw["cipher_suite"], []).append(cap_id)
            self._add_relationship(
                src_id,
                "negotiates_capability",
                cap_id,
                obs_id,
                context={
                    "verification_status": "verified_negotiated" if is_verified else "unknown",
                    "verification_context": ver_context,
                },
            )

        for finding in record.get("findings") or []:
            self._add_finding(finding, obs_id, primary_target_type, primary_target_id, cap_ids_by_name)
        return obs_id

    def _ingest_ssh(self, record: dict[str, Any], ingestion_method: str) -> str:
        source_raw = record["source"]
        # Endpoint identity excludes connected_address so DNS changes preserve
        # historical observations on the same endpoint source.
        src_core = {
            "source_type": "ssh_endpoint",
            "host": source_raw["host"],
            "port": source_raw["port"],
            "source_label": None,
        }
        src_id = deterministic_id("source", src_core)
        _put_unique(self.sources, src_id, {"source_id": src_id, **src_core}, "source")

        ssh_raw = record.get("ssh") or {}
        assessment = record.get("assessment") or {}
        rules_version = record.get("rules_version") or assessment.get("rules_version")
        adv = ssh_raw.get("advertised_algorithms")
        exts = ssh_raw.get("protocol_extensions") or []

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
            "authenticated": False,
            "verification_status": "unverified_advertised",
            "verification_context": "ssh_advertised_capabilities",
            "confidence": "advertised" if adv is not None else "observed",
            "connected_address": source_raw.get("connected_address"),
            "raw_banner": ssh_raw.get("raw_banner"),
            "rules_version": rules_version,
            "source_schema_version": record["schema_version"],
            "evidence_summary": evidence_summary,
            "limitations": list(record.get("limitations") or []),
        }
        obs_id = deterministic_id("observation", obs_core)
        _put_unique(self.observations, obs_id, {"observation_id": obs_id, **obs_core}, "observation")
        self._add_relationship(obs_id, "observed_by", src_id, obs_id)

        # Unverified SSH protocol observations are NOT added as verified assets.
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
                for name in adv.get(field) or []:
                    classification = group_map.get(name, "unknown")
                    cap_core = {
                        "kind": "algorithm",
                        "name": name,
                        "protocol": "SSH",
                        "role": role,
                        "direction": direction,
                        "capability_state": "advertised",
                        "classification": classification,
                        "pqc_classification": "unknown",
                        "rules_version": rules_version,
                    }
                    cap_id = deterministic_id("capability", cap_core)
                    _put_unique(self.capabilities, cap_id, {"capability_id": cap_id, **cap_core}, "capability")
                    cap_ids_by_name.setdefault(name, []).append(cap_id)
                    self._add_relationship(
                        src_id,
                        "advertises_capability",
                        cap_id,
                        obs_id,
                        context={
                            "verification_status": "unverified_advertised",
                            "verification_context": "ssh_advertised_capabilities",
                        },
                    )

        for ext in exts:
            indicator = ext["indicator"]
            cap_core = {
                "kind": "protocol_extension",
                "name": indicator,
                "protocol": "SSH",
                "role": "extension_signal",
                "direction": "server_to_client",
                "capability_state": "advertised",
                "classification": "protocol_signal" if indicator in KNOWN_PROTOCOL_EXTENSIONS else "unknown",
                "pqc_classification": "not_applicable",
                "rules_version": rules_version,
            }
            cap_id = deterministic_id("capability", cap_core)
            _put_unique(self.capabilities, cap_id, {"capability_id": cap_id, **cap_core}, "capability")
            cap_ids_by_name.setdefault(indicator, []).append(cap_id)
            self._add_relationship(
                src_id,
                "advertises_protocol_signal",
                cap_id,
                obs_id,
                context={
                    "verification_status": "unverified_advertised",
                    "verification_context": "ssh_advertised_capabilities",
                },
            )

        for finding in record.get("findings") or []:
            self._add_finding(finding, obs_id, "observation", obs_id, cap_ids_by_name)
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


def verify_referential_integrity(inventory: dict[str, Any]) -> None:
    """Verify every foreign-key reference across all six inventory collections."""
    source_ids = {s["source_id"] for s in inventory["sources"]}
    asset_ids = {a["asset_id"] for a in inventory["assets"]}
    cap_ids = {c["capability_id"] for c in inventory["capabilities"]}
    obs_ids = {o["observation_id"] for o in inventory["observations"]}
    fnd_ids = {f["finding_id"] for f in inventory["findings"]}
    all_node_ids = source_ids | asset_ids | cap_ids | obs_ids | fnd_ids

    for obs in inventory["observations"]:
        if obs["source_id"] not in source_ids:
            raise DiscoveryError("Referential integrity error: missing observation source_id.")
    for fnd in inventory["findings"]:
        if fnd["observation_id"] not in obs_ids:
            raise DiscoveryError("Referential integrity error: missing finding observation_id.")
        if fnd["target_id"] not in all_node_ids:
            raise DiscoveryError("Referential integrity error: missing finding target_id.")
    for rel in inventory["relationships"]:
        if rel["from_id"] not in all_node_ids or rel["to_id"] not in all_node_ids:
            raise DiscoveryError("Referential integrity error: missing relationship endpoint.")
        if rel["observation_id"] not in obs_ids:
            raise DiscoveryError("Referential integrity error: missing relationship observation_id.")


def _scrub_text(text: str, secrets_to_remove: list[str]) -> str:
    cleaned = text
    for needle in secrets_to_remove:
        if needle and needle in cleaned:
            cleaned = cleaned.replace(needle, "[REDACTED]")
    return cleaned


def _scrub_value(value: Any, secrets_to_remove: list[str]) -> Any:
    if isinstance(value, str):
        return _scrub_text(value, secrets_to_remove)
    if isinstance(value, list):
        return [_scrub_value(x, secrets_to_remove) for x in value]
    if isinstance(value, dict):
        return {k: _scrub_value(v, secrets_to_remove) for k, v in value.items()}
    return value


def export_inventory(inventory: dict[str, Any], profile: str = "local") -> dict[str, Any]:
    """Export inventory under 'local' or 'shareable' privacy profile.

    Never mutates the original inventory. Under 'shareable', generates random
    export-specific pseudonyms (never exported), removes identifying metadata
    (hostnames, connected IPs, banners, full certificate fingerprints), scrubs
    free-text/structured evidence, and rewrites all graph references.
    """
    if profile not in {"local", "shareable"}:
        raise DiscoveryError("Unsupported export profile.")
    cloned = copy.deepcopy(inventory)
    if profile == "local":
        cloned["redaction_profile"] = "local"
        return cloned

    # Collect identifying values to scrub from free-text and structured fields.
    sensitive_tokens: list[str] = []
    id_map: dict[str, str] = {}

    def assign_random_id(old_id: str, prefix: str) -> str:
        new_id = f"{prefix}:redacted-{secrets.token_hex(16)}"
        id_map[old_id] = new_id
        return new_id

    for src in cloned["sources"]:
        for key in ("host", "source_label"):
            val = src.get(key)
            if isinstance(val, str) and val:
                sensitive_tokens.append(val)
        old = src["source_id"]
        sensitive_tokens.append(old)
        src["source_id"] = assign_random_id(old, "source")
        src["host"] = None
        src["source_label"] = None
        if "anonymous_evidence_binding" in src:
            if isinstance(src["anonymous_evidence_binding"], str):
                sensitive_tokens.append(src["anonymous_evidence_binding"])
            src["anonymous_evidence_binding"] = None
        src["redacted"] = True

    for asset in cloned["assets"]:
        old = asset["asset_id"]
        sensitive_tokens.append(old)
        if asset["asset_type"] == "certificate":
            fp = asset.get("fingerprint_sha256")
            if isinstance(fp, str) and fp:
                sensitive_tokens.append(fp)
            asset["fingerprint_sha256"] = None
            asset["asset_id"] = assign_random_id(old, "asset_cert")
            asset["redacted"] = True
        else:
            asset["asset_id"] = assign_random_id(old, "asset_proto")

    for obs in cloned["observations"]:
        for key in ("connected_address", "raw_banner"):
            val = obs.get(key)
            if isinstance(val, str) and val:
                sensitive_tokens.append(val)
        old = obs["observation_id"]
        sensitive_tokens.append(old)
        obs["observation_id"] = assign_random_id(old, "observation")

    for fnd in cloned["findings"]:
        old = fnd["finding_id"]
        sensitive_tokens.append(old)
        fnd["finding_id"] = assign_random_id(old, "finding")

    for rel in cloned["relationships"]:
        old = rel["relationship_id"]
        sensitive_tokens.append(old)
        rel["relationship_id"] = assign_random_id(old, "relationship")

    # Sort longest-first so full IDs/strings scrub cleanly before substrings.
    sensitive_tokens = sorted(set(sensitive_tokens), key=len, reverse=True)

    # Rewrite graph references and scrub fields.
    for obs in cloned["observations"]:
        obs["source_id"] = id_map[obs["source_id"]]
        obs["connected_address"] = None
        obs["raw_banner"] = None
        obs["evidence_summary"] = _scrub_value(obs.get("evidence_summary"), sensitive_tokens)
        obs["limitations"] = _scrub_value(obs.get("limitations"), sensitive_tokens)
        obs["redacted"] = True

    for fnd in cloned["findings"]:
        fnd["observation_id"] = id_map[fnd["observation_id"]]
        fnd["target_id"] = id_map.get(fnd["target_id"], fnd["target_id"])
        fnd["detail"] = _scrub_value(fnd.get("detail"), sensitive_tokens)
        fnd["evidence"] = _scrub_value(fnd.get("evidence"), sensitive_tokens)

    for rel in cloned["relationships"]:
        rel["from_id"] = id_map.get(rel["from_id"], rel["from_id"])
        rel["to_id"] = id_map.get(rel["to_id"], rel["to_id"])
        rel["observation_id"] = id_map[rel["observation_id"]]

    cloned["coverage_summary"] = _scrub_value(cloned["coverage_summary"], sensitive_tokens)
    cloned["redaction_profile"] = "shareable"
    cloned["privacy_notice"] = (
        "Shareable export uses random, export-specific pseudonyms and removes known "
        "identifying fields. Output remains potentially sensitive and is NOT "
        "guaranteed anonymous; review manually before external sharing."
    )
    verify_referential_integrity(cloned)
    return cloned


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
