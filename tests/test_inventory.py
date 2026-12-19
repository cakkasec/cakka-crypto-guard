"""Comprehensive tests for Phase 1D Unified Cryptographic Inventory Model."""
from __future__ import annotations

import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path

from crypto_guard.cli import main
from crypto_guard.core import DiscoveryError
from crypto_guard.inventory import (
    INVENTORY_SCHEMA_VERSION,
    MAX_JSON_DEPTH,
    MAX_SNAPSHOT_BYTES,
    InventoryBuilder,
    _put_unique,
    export_inventory,
    import_snapshot_files,
    parse_snapshot_json,
    verify_referential_integrity,
)

FP_A = "a" * 64
FP_B = "b" * 64


def sample_cert_record(fp=FP_A, observed_at="2026-12-19T10:00:00+00:00", findings=None):
    return {
        "schema_version": "0.1-prototype",
        "tool_version": "0.1.0.dev0",
        "observed_at": observed_at,
        "source": {"type": "public_certificate_file"},
        "status": "observed",
        "coverage": "one public leaf certificate",
        "certificate": {
            "fingerprint_sha256": fp,
            "not_before": "2026-01-01T00:00:00+00:00",
            "not_after": "2027-01-01T00:00:00+00:00",
            "public_key_family": "RSA",
            "public_key_bits": 2048,
            "signature_algorithm_oid": "1.2.840.113549.1.1.11",
            "signature_hash": "sha256",
            "pqc_public_key_signal": "classical_quantum_vulnerable",
        },
        "findings": findings if findings is not None else [],
    }


def sample_tls_record(
    host="app.example.invalid",
    port=443,
    fp=FP_A,
    observed_at="2026-12-19T10:05:00+00:00",
    peer_validation="verified_by_runtime",
):
    return {
        "schema_version": "0.1-prototype",
        "tool_version": "0.1.0.dev0",
        "observed_at": observed_at,
        "source": {"type": "tls_endpoint", "host": host, "port": port},
        "status": "observed",
        "coverage": "one public leaf certificate",
        "certificate": {
            "fingerprint_sha256": fp,
            "not_before": "2026-01-01T00:00:00+00:00",
            "not_after": "2027-01-01T00:00:00+00:00",
            "public_key_family": "RSA",
            "public_key_bits": 2048,
            "signature_algorithm_oid": "1.2.840.113549.1.1.11",
            "signature_hash": "sha256",
            "pqc_public_key_signal": "classical_quantum_vulnerable",
        },
        "negotiated_tls": {
            "version": "TLSv1.3",
            "cipher_suite": "TLS_AES_256_GCM_SHA384",
            "peer_validation": peer_validation,
        },
        "findings": [],
    }


def sample_ssh_record(
    host="ssh.example.invalid",
    port=22,
    connected_address="198.51.100.10",
    observed_at="2026-12-19T10:10:00+00:00",
    status="observed",
    include_kex=True,
    raw_banner=None,
):
    adv = (
        {
            "kex_algorithms": ["mlkem768x25519-sha256", "vendor-unknown-kex@example.invalid"],
            "server_host_key_algorithms": ["ssh-ed25519"],
            "encryption_algorithms_client_to_server": ["chacha20-poly1305@openssh.com"],
            "encryption_algorithms_server_to_client": ["aes256-gcm@openssh.com"],
            "mac_algorithms_client_to_server": ["hmac-sha1"],
            "mac_algorithms_server_to_client": ["hmac-sha2-256-etm@openssh.com"],
            "compression_algorithms_client_to_server": ["none"],
            "compression_algorithms_server_to_client": ["none"],
        }
        if include_kex
        else None
    )
    exts = (
        [
            {
                "indicator": "kex-strict-s-v00@openssh.com",
                "source_list": "kex_algorithms",
                "purpose": "OpenSSH strict KEX indicator",
                "reference": "OpenSSH strict-kex / CVE-2023-48795",
            }
        ]
        if include_kex
        else None
    )
    findings = (
        [
            {
                "rule_id": "SSH_ADV_LEGACY_MAC_POLICY",
                "rules_version": "2026.12.2",
                "category": "policy_recommendation",
                "reference_basis": "cakka_security_policy",
                "severity": "medium",
                "confidence": "advertised",
                "detail": f"Peer {host} ({connected_address}) advertised hmac-sha1.",
                "evidence": ["hmac-sha1"],
                "reference": "Cakka Security policy / RFC 6668",
            }
        ]
        if include_kex
        else []
    )
    return {
        "schema_version": "0.1-prototype",
        "tool_version": "0.1.0.dev0",
        "rules_version": "2026.12.2",
        "observed_at": observed_at,
        "source": {
            "type": "ssh_endpoint",
            "host": host,
            "port": port,
            "connected_address": connected_address,
        },
        "status": status,
        "observation_completeness": "banner_and_kexinit" if include_kex else "identification_only",
        "authenticated": False,
        "coverage": "Stage 1 SSH",
        "limitations": [f"Connected to {connected_address}"],
        "ssh": {
            "protocol_version": "2.0",
            "pre_banner_lines_skipped": 0,
            "banner_included": raw_banner is not None,
            "raw_banner": raw_banner,
            "advertised_algorithms": adv,
            "languages_client_to_server": [] if include_kex else None,
            "languages_server_to_client": [] if include_kex else None,
            "protocol_extensions": exts,
            "first_kex_packet_follows": False if include_kex else None,
            "negotiated_algorithms": None,
            "verified_host_keys": None,
            "host_key_sizes": "unknown_not_probed",
        },
        "assessment": {
            "rules_version": "2026.12.2",
            "algorithm_classifications": {
                "kex_algorithms": {
                    "recommended_hybrid_pqc": ["mlkem768x25519-sha256"],
                    "unknown": ["vendor-unknown-kex@example.invalid"],
                },
                "mac_algorithms": {"legacy_migration_recommended": ["hmac-sha1"]},
            }
            if include_kex
            else None,
            "pqc_kex_signal": "hybrid_pqc_advertised" if include_kex else "unknown",
        },
        "findings": findings,
    }


class InventoryTest(unittest.TestCase):
    def test_1_same_cert_file_and_tls_deduplicates_with_separate_evidence(self):
        b = InventoryBuilder()
        b.add_record(sample_cert_record())
        b.add_record(sample_tls_record())
        inv = b.build()

        self.assertEqual(inv["schema_version"], INVENTORY_SCHEMA_VERSION)
        self.assertEqual(inv["cbom_compliance_status"], "not_validated")
        certs = [a for a in inv["assets"] if a["asset_type"] == "certificate"]
        self.assertEqual(len(certs), 1)
        # Intrinsic certificate asset must NOT carry contextual verification/source fields.
        self.assertNotIn("verification_status", certs[0])
        self.assertNotIn("observed_at", certs[0])
        self.assertNotIn("source_id", certs[0])
        # Full-length SHA-256 ID (64 hex chars after prefix).
        prefix, digest = certs[0]["asset_id"].split(":", 1)
        self.assertEqual(prefix, "asset_cert")
        self.assertEqual(len(digest), 64)

        self.assertEqual(len(inv["sources"]), 2)
        self.assertEqual(len(inv["observations"]), 2)
        presents = [r for r in inv["relationships"] if r["relation"] == "presents_certificate"]
        self.assertEqual(len(presents), 2)
        contexts = {r["context"]["verification_status"] for r in presents}
        self.assertEqual(contexts, {"parsed_unverified", "verified_by_runtime"})

    def test_2_reversing_import_order_preserves_identity_and_provenance(self):
        b1 = InventoryBuilder()
        b1.add_record(sample_cert_record())
        b1.add_record(sample_tls_record())
        inv1 = b1.build()

        b2 = InventoryBuilder()
        b2.add_record(sample_tls_record())
        b2.add_record(sample_cert_record())
        inv2 = b2.build()

        self.assertEqual(inv1["assets"], inv2["assets"])
        self.assertEqual(inv1["sources"], inv2["sources"])
        self.assertEqual(inv1["observations"], inv2["observations"])
        self.assertEqual(inv1["relationships"], inv2["relationships"])

    def test_3_repeated_import_is_idempotent(self):
        rec = sample_tls_record()
        b = InventoryBuilder()
        id1 = b.add_record(rec)
        id2 = b.add_record(copy.deepcopy(rec))
        inv = b.build()
        self.assertEqual(id1, id2)
        self.assertEqual(len(inv["observations"]), 1)
        self.assertEqual(len(inv["assets"]), 2)  # cert + TLS protocol

    def test_4_distinct_records_same_timestamp_do_not_overwrite(self):
        ts = "2026-12-19T12:00:00+00:00"
        b = InventoryBuilder()
        id1 = b.add_record(sample_cert_record(fp=FP_A, observed_at=ts))
        id2 = b.add_record(sample_cert_record(fp=FP_B, observed_at=ts))
        inv = b.build()
        self.assertNotEqual(id1, id2)
        self.assertEqual(len(inv["observations"]), 2)
        self.assertEqual(len(inv["assets"]), 2)
        self.assertEqual(len(inv["sources"]), 2)

    def test_5_changed_connected_ip_preserves_historical_evidence(self):
        b = InventoryBuilder()
        b.add_record(sample_ssh_record(connected_address="198.51.100.10", observed_at="2026-12-19T10:00:00+00:00"))
        b.add_record(sample_ssh_record(connected_address="203.0.113.20", observed_at="2026-12-19T11:00:00+00:00"))
        inv = b.build()
        # Same endpoint source, two historical observations with distinct IPs.
        self.assertEqual(len(inv["sources"]), 1)
        self.assertEqual(len(inv["observations"]), 2)
        ips = {o["connected_address"] for o in inv["observations"]}
        self.assertEqual(ips, {"198.51.100.10", "203.0.113.20"})

    def test_6_unknown_and_advertised_capabilities_distinct_from_verified_assets(self):
        b = InventoryBuilder()
        b.add_record(sample_ssh_record())
        inv = b.build()
        # Unverified SSH observation MUST NOT create verified cryptographic assets.
        self.assertEqual(inv["assets"], [])
        caps = inv["capabilities"]
        self.assertTrue(any(c["name"] == "vendor-unknown-kex@example.invalid" and c["classification"] == "unknown" for c in caps))
        self.assertTrue(any(c["name"] == "kex-strict-s-v00@openssh.com" and c["kind"] == "protocol_extension" and c["pqc_classification"] == "not_applicable" for c in caps))
        self.assertTrue(all(c["capability_state"] == "advertised" for c in caps))
        # Multi-algorithm finding links to both observation and matching capability.
        fnd = inv["findings"][0]
        self.assertEqual(fnd["evidence"], ["hmac-sha1"])
        applies = [r for r in inv["relationships"] if r["from_id"] == fnd["finding_id"] and r["relation"] == "applies_to"]
        self.assertGreaterEqual(len(applies), 2)

    def test_7_8_9_shareable_redaction_preserves_integrity_and_original(self):
        b = InventoryBuilder(declared_scope="Pilot scope")
        b.add_record(sample_tls_record(host="secret-app.internal.invalid", fp=FP_A))
        b.add_record(
            sample_ssh_record(
                host="secret-ssh.internal.invalid",
                connected_address="198.51.100.77",
                raw_banner="SSH-2.0-InternalCustom_9.1",
            )
        )
        original = b.build()
        snapshot_before = copy.deepcopy(original)

        redacted = export_inventory(original, profile="shareable")
        dumped = json.dumps(redacted)

        # 7. No original identifying values or original IDs leaked.
        for forbidden in (
            "secret-app.internal.invalid",
            "secret-ssh.internal.invalid",
            "198.51.100.77",
            "SSH-2.0-InternalCustom_9.1",
            FP_A,
            original["sources"][0]["source_id"],
            original["observations"][0]["observation_id"],
            original["findings"][0]["finding_id"],
        ):
            self.assertNotIn(forbidden, dumped)
        self.assertEqual(redacted["redaction_profile"], "shareable")
        self.assertIn("privacy_notice", redacted)

        # 8. Graph referential integrity remains valid.
        verify_referential_integrity(redacted)

        # 9. Original inventory is untouched.
        self.assertEqual(original, snapshot_before)

    def test_10_untrusted_json_inputs_fail_safely(self):
        bad_payloads = [
            b"",
            b"not json",
            b"\xff\xfe",
            b'{"status": "observed", "status": "error"}',  # duplicate key
            b'{"x": NaN}',                                # non-finite
            b'{"schema_version": "9.9-unknown"}',         # unsupported schema
            b'{"schema_version": "0.1-prototype", "extra": 1, "status": "observed", "source": {"type": "public_certificate_file"}}',
            b"[" * (MAX_JSON_DEPTH + 2) + b"]" * (MAX_JSON_DEPTH + 2),
            b" " * (MAX_SNAPSHOT_BYTES + 1),
        ]
        for raw in bad_payloads:
            with self.assertRaises(DiscoveryError):
                parse_snapshot_json(raw)

    def test_11_legacy_findings_do_not_gain_fabricated_references(self):
        legacy_finding = {
            "rule_id": "CERT_EXPIRING",
            "severity": "medium",
            "detail": "Certificate expires within 30 days.",
        }
        b = InventoryBuilder()
        b.add_record(sample_cert_record(findings=[legacy_finding]))
        inv = b.build()
        fnd = inv["findings"][0]
        self.assertIsNone(fnd["rules_version"])
        self.assertIsNone(fnd["reference_basis"])
        self.assertIsNone(fnd["reference"])
        self.assertEqual(sorted(fnd["missing_metadata"]), ["reference", "reference_basis", "rules_version"])

    def test_12_successful_observations_never_imply_complete_org_inventory(self):
        b = InventoryBuilder(declared_scope="One test endpoint")
        b.add_record(sample_tls_record())
        inv = b.build()
        cov = inv["coverage_summary"]
        self.assertEqual(cov["scope_completion_status"], "all_supplied_records_observed")
        self.assertFalse(cov["organisation_inventory_complete"])
        self.assertIn("does_not_imply_security_or_compliance", cov["security_conclusion"])

        # Partial observation marks scope incomplete.
        b.add_record(sample_ssh_record(status="partial", include_kex=False))
        inv2 = b.build()
        self.assertEqual(inv2["coverage_summary"]["scope_completion_status"], "incomplete")
        self.assertEqual(inv2["coverage_summary"]["partial_observations"], 1)

    def test_legacy_error_record_and_cli_inventory(self):
        b = InventoryBuilder()
        b.add_record({"status": "error", "message": "Observation failed."})
        inv = b.build()
        self.assertEqual(inv["coverage_summary"]["failed_observations"], 1)
        self.assertIsNone(inv["observations"][0]["observed_at"])

        with tempfile.TemporaryDirectory() as td:
            f1 = Path(td) / "cert.json"
            f2 = Path(td) / "tls.json"
            f1.write_text(json.dumps(sample_cert_record()), encoding="utf-8")
            f2.write_text(json.dumps(sample_tls_record()), encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = main(["inventory", str(f1), str(f2), "--profile", "shareable", "--scope", "local test"])
            self.assertEqual(rc, 0)
            parsed = json.loads(out.getvalue())
            self.assertEqual(parsed["redaction_profile"], "shareable")
            verify_referential_integrity(parsed)
            # Direct library call produces valid local inventory.
            local_inv = import_snapshot_files([f1, f2], declared_scope="local test", profile="local")
            self.assertEqual(local_inv["redaction_profile"], "local")

    def test_collision_conflict_detection(self):
        reg: dict[str, dict] = {}
        _put_unique(reg, "id:1", {"a": 1}, "test")
        with self.assertRaises(DiscoveryError):
            _put_unique(reg, "id:1", {"a": 2}, "test")


if __name__ == "__main__":
    unittest.main()
