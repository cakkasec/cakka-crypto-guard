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
    _TRUSTED_RUNTIME_TOKEN,
    InventoryBuilder,
    _put_unique,
    export_inventory,
    import_snapshot_files,
    parse_snapshot_json,
    verify_referential_integrity,
)

FP_A = "a" * 64
FP_B = "b" * 64


def sample_cert_record(
    fp=FP_A,
    observed_at="2026-12-19T10:00:00+00:00",
    bits=2048,
    pqc_signal="classical_quantum_vulnerable",
    findings=None,
):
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
            "public_key_bits": bits,
            "signature_algorithm_oid": "1.2.840.113549.1.1.11",
            "signature_hash": "sha256",
            "pqc_public_key_signal": pqc_signal,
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
    kex_list=None,
    detail_override=None,
    reference_override=None,
    limitations_override=None,
    evidence_override=None,
):
    adv = (
        {
            "kex_algorithms": (
                kex_list
                if kex_list is not None
                else ["mlkem768x25519-sha256", "vendor-unknown-kex@example.invalid"]
            ),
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
                "detail": detail_override or f"Peer {host} ({connected_address}) advertised hmac-sha1.",
                "evidence": evidence_override if evidence_override is not None else ["hmac-sha1"],
                "reference": reference_override or "Cakka Security policy / RFC 6668",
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
        "limitations": (
            limitations_override
            if limitations_override is not None
            else [f"Connected to {connected_address}"]
        ),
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
            if (include_kex and kex_list is None)
            else None,
            "pqc_kex_signal": "hybrid_pqc_advertised" if include_kex else "unknown",
        },
        "findings": findings,
    }


class InventoryTest(unittest.TestCase):
    def test_1_same_cert_file_and_tls_deduplicates_with_separate_evidence(self):
        b = InventoryBuilder()
        b._add_trusted_runtime_record(sample_cert_record(), _TRUSTED_RUNTIME_TOKEN)
        b._add_trusted_runtime_record(sample_tls_record(), _TRUSTED_RUNTIME_TOKEN)
        inv = b.build()

        self.assertEqual(inv["schema_version"], INVENTORY_SCHEMA_VERSION)
        self.assertEqual(inv["cbom_compliance_status"], "not_validated")
        certs = [a for a in inv["assets"] if a["asset_type"] == "certificate"]
        self.assertEqual(len(certs), 1)
        self.assertEqual(certs[0]["asset_id"], f"asset_cert:{FP_A}")
        self.assertNotIn("verification_status", certs[0])
        self.assertNotIn("observed_at", certs[0])
        self.assertNotIn("source_id", certs[0])
        self.assertNotIn("pqc_public_key_signal", certs[0])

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
        self.assertEqual(len(inv["assets"]), 2)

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
        self.assertEqual(len(inv["sources"]), 1)
        self.assertEqual(len(inv["observations"]), 2)
        ips = {o["connected_address"] for o in inv["observations"]}
        self.assertEqual(ips, {"198.51.100.10", "203.0.113.20"})

    def test_6_unknown_and_advertised_capabilities_distinct_from_verified_assets(self):
        b = InventoryBuilder()
        b.add_record(sample_ssh_record())
        inv = b.build()
        self.assertEqual(inv["assets"], [])
        caps = inv["capabilities"]
        self.assertTrue(any(c["name"] == "vendor-unknown-kex@example.invalid" and c["classification"] == "unknown" for c in caps))
        self.assertTrue(any(c["name"] == "kex-strict-s-v00@openssh.com" and c["kind"] == "protocol_extension" and c["pqc_classification"] == "not_applicable" for c in caps))
        self.assertTrue(all(c["capability_state"] == "advertised" for c in caps))

    def test_7_8_9_allowlisted_shareable_export_no_leakage_all_6_ids_randomised(self):
        b = InventoryBuilder(declared_scope="Customer SECRET-CORP Pilot Scope")
        b.add_record(sample_tls_record(host="secret-app.internal.invalid", fp=FP_A))
        b.add_record(
            sample_ssh_record(
                host="secret-ssh.internal.invalid",
                connected_address="198.51.100.77",
                raw_banner="SSH-2.0-InternalCustom_9.1",
                kex_list=["mlkem768x25519-sha256", "kex@secret-corp.internal.invalid"],
                detail_override="Observed on SECRET-APP.INTERNAL.INVALID internal-ticket-9988",
                reference_override="https://wiki.secret-corp.internal.invalid/ssh",
                limitations_override=["Internal note: token-xyz-123"],
            )
        )
        original = b.build()
        snapshot_before = copy.deepcopy(original)

        redacted = export_inventory(original, profile="shareable")
        dumped = json.dumps(redacted)
        dumped_lower = dumped.lower()

        # No original hostnames, mixed-case variants, vendor algo names, URLs,
        # free text, declared scope, IPs, banners, or fingerprints.
        for forbidden in (
            "secret-app.internal.invalid",
            "secret-ssh.internal.invalid",
            "secret-corp.internal.invalid",
            "kex@secret-corp.internal.invalid",
            "wiki.secret-corp.internal.invalid",
            "internal-ticket-9988",
            "token-xyz-123",
            "customer secret-corp pilot scope",
            "198.51.100.77",
            "ssh-2.0-internalcustom_9.1",
            FP_A.lower(),
        ):
            self.assertNotIn(forbidden, dumped_lower)

        # ALL SIX collection identifiers must be freshly randomised.
        for coll, field in (
            ("sources", "source_id"),
            ("assets", "asset_id"),
            ("capabilities", "capability_id"),
            ("observations", "observation_id"),
            ("findings", "finding_id"),
            ("relationships", "relationship_id"),
        ):
            orig_ids = {item[field] for item in original[coll]}
            red_ids = {item[field] for item in redacted[coll]}
            self.assertTrue(orig_ids.isdisjoint(red_ids), f"{coll}.{field} was not randomised")

        # Recognised public algorithm names are preserved; unknown pseudonymised.
        cap_names = {c["name"] for c in redacted["capabilities"]}
        self.assertIn("mlkem768x25519-sha256", cap_names)
        self.assertTrue(any(n.startswith("unknown-alg-") for n in cap_names))

        # Graph integrity holds after redaction and original is unchanged.
        verify_referential_integrity(redacted)
        self.assertEqual(original, snapshot_before)
        self.assertIn("privacy_notice", redacted)

    def test_shareable_order_uses_only_new_ids_and_omits_times_ports(self):
        from unittest.mock import patch
        b = InventoryBuilder()
        b.add_record(sample_cert_record(fp=FP_A, bits=2048))
        b.add_record(sample_cert_record(fp=FP_B, bits=4096))
        b.add_record(sample_tls_record(fp=FP_A))
        b.add_record(sample_ssh_record())
        original = b.build()
        # Force descending random replacements, then require ascending output.
        # Unlike a probabilistic test this fails deterministically on the old code.
        counter = iter(range(10000, 0, -1))
        with patch("crypto_guard.inventory.secrets.token_hex", side_effect=lambda n: f"{next(counter):0{2*n}x}"):
            redacted = export_inventory(original, profile="shareable")
        for coll, field in (
            ("sources", "source_id"), ("assets", "asset_id"),
            ("capabilities", "capability_id"), ("observations", "observation_id"),
            ("findings", "finding_id"), ("relationships", "relationship_id"),
        ):
            ids = [row[field] for row in redacted[coll]]
            self.assertEqual(ids, sorted(ids))
        orig_certs = [a["public_key_bits"] for a in original["assets"] if a["asset_type"] == "certificate"]
        out_certs = [a["public_key_bits"] for a in redacted["assets"] if a["asset_type"] == "certificate"]
        self.assertEqual(out_certs, list(reversed(orig_certs)))
        self.assertTrue(all(row["port"] is None for row in redacted["sources"]))
        self.assertTrue(all(row["observed_at"] is None for row in redacted["observations"]))
        self.assertIsNone(redacted["generated_at"])
        for asset in redacted["assets"]:
            if asset["asset_type"] == "certificate":
                self.assertIsNone(asset["not_before"])
                self.assertIsNone(asset["not_after"])
        self.assertNotIn(FP_A, json.dumps(redacted))
        self.assertNotIn(FP_B, json.dumps(redacted))
        verify_referential_integrity(redacted)

    def test_shareable_coverage_is_recomputed_not_copied(self):
        b = InventoryBuilder(declared_scope="Synthetic scope")
        b.add_record(sample_tls_record())
        original = b.build()
        tampered = copy.deepcopy(original)
        cov = tampered["coverage_summary"]
        cov["observations_by_status"] = {
            "observed": "SYNTHETIC-COVERAGE-SENTINEL",
            "partial": {"secret": "SYNTHETIC-COVERAGE-SENTINEL"},
        }
        cov["sources_assessed"] = "SYNTHETIC-COVERAGE-SENTINEL"
        cov["partial_observations"] = ["SYNTHETIC-COVERAGE-SENTINEL"]
        cov["failed_observations"] = "SYNTHETIC-COVERAGE-SENTINEL"
        cov["known_limitations"] = ["SYNTHETIC-COVERAGE-SENTINEL"]
        cov["scope_completion_status"] = "incomplete"
        result = export_inventory(tampered, profile="shareable")
        result_cov = result["coverage_summary"]
        self.assertNotIn("SYNTHETIC-COVERAGE-SENTINEL", json.dumps(result))
        for field in ("observations_by_status", "sources_assessed",
                      "partial_observations", "failed_observations",
                      "scope_completion_status"):
            self.assertEqual(result_cov[field], original["coverage_summary"][field])
        self.assertIsNone(result_cov["declared_scope"])
        self.assertFalse(result_cov["organisation_inventory_complete"])

    def test_imported_claim_confidence_and_defensive_copy(self):
        record = sample_ssh_record()
        b = InventoryBuilder()
        b.add_record(record)
        first = b.build()
        record["ssh"]["advertised_algorithms"]["kex_algorithms"].append("mutated")
        first["observations"][0]["evidence_summary"]["advertised_algorithms"]["kex_algorithms"].append("changed")
        second = b.build()
        self.assertNotIn("mutated", json.dumps(second))
        self.assertNotIn("changed", json.dumps(second))
        self.assertEqual(second["observations"][0]["confidence"], "imported_claim")
        self.assertEqual(second["findings"][0]["confidence"], "imported_claim")
        shared = export_inventory(second, profile="shareable")
        self.assertEqual(shared["findings"][0]["confidence"], "imported_claim")
        self.assertEqual(shared["findings"][0]["verification_status"], "imported_claim_unverified")

    def test_invalid_export_and_scope(self):
        with self.assertRaises(DiscoveryError):
            export_inventory({}, profile="shareable")
        with self.assertRaises(DiscoveryError):
            InventoryBuilder(declared_scope="a" * 1025)
        b = InventoryBuilder()
        b.add_record(sample_tls_record())
        bad = b.build()
        bad["observations"][0]["source_id"] = "source:missing"
        with self.assertRaises(DiscoveryError):
            export_inventory(bad, profile="shareable")

    def test_timestamp_normalises_before_identity_generation(self):
        b = InventoryBuilder()
        a = sample_cert_record(observed_at="2026-12-19T10:00:00+00:00")
        c = sample_cert_record(observed_at="2026-12-19T12:00:00+02:00")
        self.assertEqual(b.add_record(a), b.add_record(c))
        c["observed_at"] = "2026-12-19T12:00:00"
        with self.assertRaises(DiscoveryError):
            b.add_record(c)

    def test_untrusted_offline_tls_import_is_not_verified_or_authenticated(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "tls.json"
            f.write_text(json.dumps(sample_tls_record(peer_validation="verified_by_runtime")), encoding="utf-8")
            inv = import_snapshot_files([f], profile="local")
        obs = inv["observations"][0]
        self.assertEqual(obs["verification_status"], "imported_claim_unverified")
        self.assertEqual(obs["verification_context"], "imported_collector_claim")
        self.assertFalse(obs["independently_verified"])
        self.assertFalse(obs["authenticated"])
        self.assertEqual(obs["reported_peer_validation"], "verified_by_runtime")
        self.assertTrue(obs["reported_server_identity_verified"])
        self.assertFalse(obs["reported_client_authenticated"])
        cap = inv["capabilities"][0]
        self.assertEqual(cap["verification_status"], "imported_claim_unverified")

    def test_conflicting_cert_metadata_rejected_atomically(self):
        b = InventoryBuilder()
        b.add_record(sample_cert_record(fp=FP_A, bits=2048))
        before = copy.deepcopy(b.build())
        before_counts = (len(b.sources), len(b.assets), len(b.observations), len(b.relationships))

        with self.assertRaises(DiscoveryError):
            b.add_record(sample_cert_record(fp=FP_A, bits=4096, observed_at="2026-12-19T11:00:00+00:00"))

        after_counts = (len(b.sources), len(b.assets), len(b.observations), len(b.relationships))
        self.assertEqual(before_counts, after_counts)
        self.assertEqual(before["assets"], b.build()["assets"])

    def test_empty_tls_and_contradictory_records_rejected(self):
        # Empty TLS observation (missing cert and negotiated_tls)
        empty_tls = {
            "schema_version": "0.1-prototype",
            "source": {"type": "tls_endpoint", "host": "a.invalid", "port": 443},
            "status": "observed",
            "findings": [],
        }
        with self.assertRaises(DiscoveryError):
            InventoryBuilder().add_record(empty_tls)

        # Invalid SSH Stage 1 non-null negotiated_algorithms
        bad_ssh_neg = sample_ssh_record()
        bad_ssh_neg["ssh"]["negotiated_algorithms"] = {"kex": "curve25519-sha256"}
        with self.assertRaises(DiscoveryError):
            InventoryBuilder().add_record(bad_ssh_neg)

        # Invalid SSH Stage 1 non-null verified_host_keys
        bad_ssh_hk = sample_ssh_record()
        bad_ssh_hk["ssh"]["verified_host_keys"] = ["ssh-ed25519"]
        with self.assertRaises(DiscoveryError):
            InventoryBuilder().add_record(bad_ssh_hk)

        # Contradictory source-specific section (ssh inside tls_endpoint)
        mixed = sample_tls_record()
        mixed["ssh"] = {"protocol_version": "2.0"}
        with self.assertRaises(DiscoveryError):
            InventoryBuilder().add_record(mixed)

        # Partial record claiming complete observation_completeness
        bad_partial = sample_ssh_record(status="partial", include_kex=False)
        bad_partial["observation_completeness"] = "banner_and_kexinit"
        with self.assertRaises(DiscoveryError):
            InventoryBuilder().add_record(bad_partial)

    def test_10_untrusted_json_inputs_recursion_and_exponent_overflow(self):
        bad_payloads = [
            b"",
            b"not json",
            b"\xff\xfe",
            b'{"status": "observed", "status": "error"}',
            b'{"x": NaN}',
            b'{"x": 1e309}',
            b'{"x": -1e309}',
            b'{"schema_version": "9.9-unknown"}',
            b'{"schema_version": "0.1-prototype", "extra": 1, "status": "observed", "source": {"type": "public_certificate_file"}}',
            b"[" * (MAX_JSON_DEPTH + 2) + b"]" * (MAX_JSON_DEPTH + 2),
            b"[" * 1500 + b"]" * 1500,  # RecursionError handled safely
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

        b.add_record(sample_ssh_record(status="partial", include_kex=False))
        inv2 = b.build()
        self.assertEqual(inv2["coverage_summary"]["scope_completion_status"], "incomplete")
        self.assertEqual(inv2["coverage_summary"]["partial_observations"], 1)

    def test_repeated_evidence_deduplicated_in_relationships(self):
        b = InventoryBuilder()
        b.add_record(sample_ssh_record(evidence_override=["hmac-sha1", "hmac-sha1", "hmac-sha1"]))
        inv = b.build()
        fnd = inv["findings"][0]
        applies = [r for r in inv["relationships"] if r["from_id"] == fnd["finding_id"] and r["relation"] == "applies_to"]
        # One link to observation + one link to hmac-sha1 capability (not 3 duplicates).
        self.assertEqual(len(applies), 2)

    def test_graph_integrity_rejects_duplicate_and_mismatched_edges(self):
        b = InventoryBuilder()
        b.add_record(sample_tls_record())
        inv = b.build()
        dup = copy.deepcopy(inv)
        dup["sources"].append(copy.deepcopy(dup["sources"][0]))
        with self.assertRaises(DiscoveryError):
            verify_referential_integrity(dup)

        bad_edge = copy.deepcopy(inv)
        bad_edge["relationships"][0]["from_id"] = bad_edge["assets"][0]["asset_id"]
        with self.assertRaises(DiscoveryError):
            verify_referential_integrity(bad_edge)

        # Cross-source observed_by mismatch
        b2 = InventoryBuilder()
        b2.add_record(sample_cert_record(fp=FP_A))
        b2.add_record(sample_tls_record(fp=FP_B))
        inv2 = b2.build()
        bad_obs_by = copy.deepcopy(inv2)
        src_ids = [s["source_id"] for s in bad_obs_by["sources"]]
        for rel in bad_obs_by["relationships"]:
            if rel["relation"] == "observed_by":
                rel["to_id"] = [s for s in src_ids if s != rel["to_id"]][0]
                break
        with self.assertRaises(DiscoveryError):
            verify_referential_integrity(bad_obs_by)

        # presents_certificate targeting protocol asset instead of certificate
        bad_cert_type = copy.deepcopy(inv)
        proto_id = [a["asset_id"] for a in bad_cert_type["assets"] if a["asset_type"] == "protocol"][0]
        for rel in bad_cert_type["relationships"]:
            if rel["relation"] == "presents_certificate":
                rel["to_id"] = proto_id
                break
        with self.assertRaises(DiscoveryError):
            verify_referential_integrity(bad_cert_type)

    def test_shareable_export_value_allowlists_and_tls_cipher_secret(self):
        sentinel = "SENTINEL-SECRET-TOKEN-99"
        tls_rec = sample_tls_record()
        tls_rec["rules_version"] = sentinel
        tls_rec["certificate"]["signature_algorithm_oid"] = sentinel
        tls_rec["certificate"]["signature_hash"] = sentinel
        tls_rec["certificate"]["pqc_public_key_signal"] = sentinel
        tls_rec["negotiated_tls"]["cipher_suite"] = "ECDHE-PRIVATE-CLIENT-SECRET"

        b = InventoryBuilder()
        b.add_record(tls_rec)
        inv = b.build()
        # Inject sentinel into relationship context as well.
        inv["observations"][0]["observation_completeness"] = sentinel
        cert = next(a for a in inv["assets"] if a["asset_type"] == "certificate")
        cert["public_key_family"] = sentinel
        ctx = next(r["context"] for r in inv["relationships"] if r.get("context"))
        for field in ("usage_role", "verification_status", "verification_context", "pqc_public_key_signal"):
            ctx[field] = sentinel

        redacted = export_inventory(inv, profile="shareable")
        dumped = json.dumps(redacted)
        self.assertNotIn(sentinel, dumped)
        self.assertNotIn("ECDHE-PRIVATE-CLIENT-SECRET", dumped)
        self.assertTrue(redacted["capabilities"][0]["name"].startswith("unknown-alg-"))
        self.assertTrue(redacted["capabilities"][0]["name_redacted"])

    def test_failed_cert_and_partial_tls_completeness_defaults(self):
        failed_cert = {
            "schema_version": "0.1-prototype",
            "source": {"type": "public_certificate_file"},
            "status": "error",
            "observed_at": "2026-12-19T10:00:00+00:00",
            "findings": [],
        }
        partial_tls = {
            "schema_version": "0.1-prototype",
            "source": {"type": "tls_endpoint", "host": "a.invalid", "port": 443},
            "status": "partial",
            "observed_at": "2026-12-19T10:01:00+00:00",
            "findings": [],
        }
        b = InventoryBuilder()
        b.add_record(failed_cert)
        b.add_record(partial_tls)
        inv = b.build()
        self.assertEqual(inv["coverage_summary"]["failed_observations"], 1)
        self.assertEqual(inv["coverage_summary"]["partial_observations"], 1)
        self.assertEqual(inv["coverage_summary"]["scope_completion_status"], "incomplete")
        by_type = {o["originating_collector"]: o["observation_completeness"] for o in inv["observations"]}
        self.assertEqual(by_type["public_certificate_file"], "failed")
        self.assertEqual(by_type["tls_endpoint"], "incomplete")

    def test_direct_add_record_never_trusts_caller_verified_claims(self):
        b = InventoryBuilder()
        # Even passing ingestion_method="trusted_runtime" must NOT grant runtime verification.
        b.add_record(sample_tls_record(peer_validation="verified_by_runtime"), ingestion_method="trusted_runtime")
        inv = b.build()
        obs = inv["observations"][0]
        self.assertEqual(obs["verification_status"], "imported_claim_unverified")
        self.assertEqual(obs["verification_context"], "imported_collector_claim")
        self.assertFalse(obs["independently_verified"])
        self.assertFalse(obs["authenticated"])
        self.assertTrue(obs["reported_server_identity_verified"])
        self.assertFalse(obs["reported_client_authenticated"])

    def test_staging_limit_enforced_atomically(self):
        from unittest.mock import patch
        b = InventoryBuilder()
        b.add_record(sample_cert_record(fp=FP_A))
        before_count = len(b.assets)
        with patch("crypto_guard.inventory.MAX_TOTAL_ASSETS", 1):
            with self.assertRaises(DiscoveryError):
                b.add_record(sample_cert_record(fp=FP_B))
        self.assertEqual(len(b.assets), before_count)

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

    def test_collision_conflict_detection(self):
        reg: dict[str, dict] = {}
        _put_unique(reg, "id:1", {"a": 1}, "test")
        with self.assertRaises(DiscoveryError):
            _put_unique(reg, "id:1", {"a": 2}, "test")


if __name__ == "__main__":
    unittest.main()
