"""Cross-platform parser, schema, inventory and privacy tests for Phase 1C-A1."""
from __future__ import annotations

import contextlib
import copy
import io
import json
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from crypto_guard.cli import main
from crypto_guard.core import DiscoveryError
from crypto_guard.inventory import (
    _TRUSTED_RUNTIME_TOKEN,
    InventoryBuilder,
    export_inventory,
    verify_referential_integrity,
)
from crypto_guard.local_certificates import (
    ENTRY_OUTCOMES,
    LOCAL_CERTS_SCHEMA_VERSION,
    MAX_CERTS_PER_BUNDLE,
    _safe_relative_path,
    discover_local_certificates,
    parse_certificate_bundle,
)


def synthetic_cert_and_key(cn="synthetic.invalid"):
    now = datetime.now(timezone.utc)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=90))
        .sign(key, hashes.SHA256())
    )
    return cert, key


def _empty_counts():
    return {k: 0 for k in ENTRY_OUTCOMES}


def sample_local_snapshot(include_paths=False, rel_path=None):
    oc = _empty_counts()
    oc["observed"] = 1
    return {
        "schema_version": LOCAL_CERTS_SCHEMA_VERSION,
        "tool_version": "0.1.0.dev0",
        "observed_at": "2026-12-19T12:00:00+00:00",
        "source": {
            "type": "local_certificate_directory",
            "scan_id": "00000000000000000000000000000001",
            "platform": "linux",
        },
        "status": "observed",
        "observation_completeness": "selected_scope_enumerated",
        "authenticated": False,
        "scope": {"recursive": False, "include_paths": include_paths, "local_confirmed": True},
        "coverage": {
            "stop_reason": "finished",
            "entries_examined": 1,
            "candidate_open_attempts": 1,
            "bytes_read": 800,
            "certificate_parse_attempts": 1,
            "certificate_occurrences": 1,
            "outcome_counts": oc,
        },
        "entries": [
            {
                "entry_id": 1,
                "depth": 1,
                "outcome": "observed",
                "relative_path": rel_path if include_paths else None,
                "candidate_open_attempted": True,
                "bytes_read": 800,
                "certificate_parse_attempts": 1,
                "certificates": [
                    {
                        "certificate": {
                            "fingerprint_sha256": "a" * 64,
                            "not_before": "2026-01-01T00:00:00+00:00",
                            "not_after": "2028-01-01T00:00:00+00:00",
                            "public_key_family": "RSA",
                            "public_key_bits": 2048,
                            "signature_algorithm_oid": "1.2.840.113549.1.1.11",
                            "signature_hash": "sha256",
                            "pqc_public_key_signal": "classical_quantum_vulnerable",
                        },
                        "findings": [],
                    }
                ],
            }
        ],
    }


class LocalCertificatesTest(unittest.TestCase):
    def test_strict_pem_bundle_parsing_and_rejection(self):
        cert, key = synthetic_cert_and_key()
        pem = cert.public_bytes(serialization.Encoding.PEM)
        der = cert.public_bytes(serialization.Encoding.DER)
        priv = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

        # Single PEM, valid multi-cert PEM bundle, and DER accepted.
        self.assertEqual(len(parse_certificate_bundle(pem)), 1)
        self.assertEqual(len(parse_certificate_bundle(pem + b"\n  \r\n" + pem)), 2)
        self.assertEqual(len(parse_certificate_bundle(der)), 1)

        # Reject private key, mixed PEM, unknown label, trailing junk, and >100 blocks.
        for bad in (
            priv,
            pem + priv,
            b"junk\n" + pem,
            pem + b"\ntrailing",
            b"-----BEGIN UNKNOWN-----\nAAAA\n-----END UNKNOWN-----\n",
            pem * (MAX_CERTS_PER_BUNDLE + 1),
            b"",
        ):
            with self.assertRaises(DiscoveryError):
                parse_certificate_bundle(bad)

    def test_safe_relative_path_validation(self):
        self.assertEqual(_safe_relative_path(("certs", "leaf.pem")), "certs/leaf.pem")
        for bad in (
            (),
            ("..", "a.pem"),
            (".", "a.pem"),
            ("a\\b.pem",),
            ("C:a.pem",),
            ("a\x00b.pem",),
            ("a" * 600,),
        ):
            self.assertIsNone(_safe_relative_path(bad))

    def test_unsupported_platform_refuses_before_traversal(self):
        with patch("crypto_guard.local_certificates.sys.platform", "win32"):
            with self.assertRaisesRegex(DiscoveryError, "Linux and macOS only"):
                discover_local_certificates(Path("."))

    def test_cli_requires_both_authorized_and_confirm_local(self):
        with patch("crypto_guard.cli.discover_local_certificates") as col, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                main(["certificates-local", ".", "--authorized"])
            col.assert_not_called()
        with patch("crypto_guard.cli.discover_local_certificates") as col, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                main(["certificates-local", ".", "--confirm-local"])
            col.assert_not_called()

    def test_inventory_integration_idempotency_and_shareable_redaction(self):
        snap_with_path = sample_local_snapshot(include_paths=True, rel_path="secret-dir/internal-host.pem")
        snap_no_path = sample_local_snapshot(include_paths=False, rel_path=None)

        # Untrusted public add_record stays imported_claim_unverified.
        b = InventoryBuilder()
        id1 = b.add_record(snap_with_path)
        id2 = b.add_record(snap_no_path)
        # Same scan evidence with/without optional path is idempotent.
        self.assertEqual(id1, id2)
        inv = b.build()
        verify_referential_integrity(inv)
        self.assertNotIn("secret-dir/internal-host.pem", json.dumps(inv))

        # Contains exactly 1 contains_public_certificate edge (not presents_certificate).
        cp_edges = [r for r in inv["relationships"] if r["relation"] == "contains_public_certificate"]
        self.assertEqual(len(cp_edges), 1)
        self.assertFalse(any(r["relation"] == "presents_certificate" for r in inv["relationships"]))
        self.assertTrue(all(o["verification_status"] == "imported_claim_unverified" for o in inv["observations"]))

        # Shareable export drops scan_id, digest, paths, fingerprints and remaps all IDs.
        shareable = export_inventory(inv, profile="shareable")
        verify_referential_integrity(shareable)
        dumped = json.dumps(shareable)
        self.assertNotIn("00000000000000000000000000000001", dumped)
        self.assertNotIn("a" * 64, dumped)
        self.assertNotIn("secret-dir", dumped)

        # Trusted runtime path marks parsed_unverified / certificate_parsing.
        bt = InventoryBuilder()
        bt._add_trusted_runtime_record(snap_no_path, _TRUSTED_RUNTIME_TOKEN)
        invt = bt.build()
        occ_obs = [o for o in invt["observations"] if o["certificate_asset_id"] is not None][0]
        self.assertEqual(occ_obs["verification_status"], "parsed_unverified")
        self.assertEqual(occ_obs["verification_context"], "certificate_parsing")

    def test_inventory_rejects_contradictory_local_certificates_snapshots(self):
        cases = []
        # Bad scan_id
        r = sample_local_snapshot(); r["source"]["scan_id"] = "not-hex"; cases.append(r)
        # Wrong authenticated=True
        r = sample_local_snapshot(); r["authenticated"] = True; cases.append(r)
        # Wrong local_confirmed=False
        r = sample_local_snapshot(); r["scope"]["local_confirmed"] = False; cases.append(r)
        # Counter mismatch
        r = sample_local_snapshot(); r["coverage"]["bytes_read"] = 999; cases.append(r)
        # Non-empty relative_path when include_paths=False
        r = sample_local_snapshot(include_paths=False); r["entries"][0]["relative_path"] = "a.pem"; cases.append(r)
        # Bad status vs stop_reason
        r = sample_local_snapshot(); r["status"] = "partial"; cases.append(r)
        # Bad finding detail
        r = sample_local_snapshot()
        r["entries"][0]["certificates"][0]["findings"] = [{"rule_id": "CERT_EXPIRED", "severity": "high", "detail": "tampered"}]
        cases.append(r)

        for bad in cases:
            b = InventoryBuilder()
            with self.assertRaises(DiscoveryError):
                b.add_record(bad)
            self.assertEqual(len(b.observations), 0)

        # Cross-check verify_referential_integrity rejects mismatched certificate_asset_id.
        b_ok = InventoryBuilder()
        b_ok.add_record(sample_local_snapshot())
        inv_bad = copy.deepcopy(b_ok.build())
        for o in inv_bad["observations"]:
            if o["certificate_asset_id"] is not None:
                o["certificate_asset_id"] = "asset_cert:" + "f" * 64
        with self.assertRaises(DiscoveryError):
            verify_referential_integrity(inv_bad)

    def test_strict_validation_types_required_keys_and_edge_removal(self):
        # 1. Malformed platform list must raise DiscoveryError, never TypeError.
        r = sample_local_snapshot()
        r["source"]["platform"] = []
        with self.assertRaises(DiscoveryError):
            InventoryBuilder().add_record(r)

        # 2. Missing required field rejected.
        r2 = sample_local_snapshot()
        del r2["scope"]["local_confirmed"]
        with self.assertRaises(DiscoveryError):
            InventoryBuilder().add_record(r2)

        # 3. Arbitrary public_key_family rejected.
        r3 = sample_local_snapshot()
        r3["entries"][0]["certificates"][0]["certificate"]["public_key_family"] = "FAKE"
        with self.assertRaises(DiscoveryError):
            InventoryBuilder().add_record(r3)

        # 4. directory_opened claiming file open/read/parse work rejected.
        r4 = sample_local_snapshot()
        r4["entries"][0].update({
            "outcome": "directory_opened",
            "candidate_open_attempted": True,
            "bytes_read": 10,
            "certificate_parse_attempts": 1,
            "certificates": [],
        })
        r4["coverage"]["outcome_counts"]["observed"] = 0
        r4["coverage"]["outcome_counts"]["directory_opened"] = 1
        r4["coverage"]["bytes_read"] = 10
        r4["coverage"]["certificate_occurrences"] = 0
        with self.assertRaises(DiscoveryError):
            InventoryBuilder().add_record(r4)

        # 5. Non-UTC timestamp rejected; not_after < not_before rejected.
        r5 = sample_local_snapshot()
        r5["observed_at"] = "2026-12-19T12:00:00"
        with self.assertRaises(DiscoveryError):
            InventoryBuilder().add_record(r5)

        r6 = sample_local_snapshot()
        r6["entries"][0]["certificates"][0]["certificate"]["not_before"] = "2029-01-01T00:00:00+00:00"
        with self.assertRaises(DiscoveryError):
            InventoryBuilder().add_record(r6)

        # 6. Removing required contains_public_certificate edge fails integrity (local & shareable).
        b_ok = InventoryBuilder()
        b_ok.add_record(sample_local_snapshot())
        inv_ok = b_ok.build()
        for graph in (inv_ok, export_inventory(inv_ok, profile="shareable")):
            missing_edge = copy.deepcopy(graph)
            missing_edge["relationships"] = [
                rel for rel in missing_edge["relationships"] if rel["relation"] != "contains_public_certificate"
            ]
            with self.assertRaises(DiscoveryError):
                verify_referential_integrity(missing_edge)

    def test_root_directory_restrictions(self):
        from crypto_guard.local_certificates import _validate_raw_root_path

        for bad in (
            "",
            "relative/path",
            "./certs",
            "/tmp/./certs",
            "/tmp/../certs",
            "//network/share",
            "/tmp/" + "a" * 4100,
            "/" + "/".join(f"d{i}" for i in range(35)),
            "/tmp/a\x00b",
        ):
            with self.assertRaises(DiscoveryError):
                _validate_raw_root_path(bad)
        self.assertEqual(_validate_raw_root_path("/tmp/certs/"), ["tmp", "certs"])

    def test_contradictory_work_counters_and_stripped_occurrence_binding(self):
        # 1. candidate_open_attempted=False with bytes_read > 0 rejected.
        r1 = sample_local_snapshot()
        r1["entries"][0].update({
            "outcome": "inaccessible",
            "candidate_open_attempted": False,
            "bytes_read": 5,
            "certificate_parse_attempts": 0,
            "certificates": [],
        })
        r1["coverage"]["outcome_counts"]["observed"] = 0
        r1["coverage"]["outcome_counts"]["inaccessible"] = 1
        r1["coverage"]["candidate_open_attempts"] = 0
        r1["coverage"]["bytes_read"] = 5
        r1["coverage"]["certificate_parse_attempts"] = 0
        r1["coverage"]["certificate_occurrences"] = 0
        r1["status"] = "partial"
        r1["observation_completeness"] = "incomplete"
        with self.assertRaises(DiscoveryError):
            InventoryBuilder().add_record(r1)

        # 2. certificate_parse_attempts > 0 with bytes_read == 0 rejected.
        r2 = sample_local_snapshot()
        r2["entries"][0].update({
            "outcome": "invalid_format",
            "candidate_open_attempted": True,
            "bytes_read": 0,
            "certificate_parse_attempts": 1,
            "certificates": [],
        })
        r2["coverage"]["outcome_counts"]["observed"] = 0
        r2["coverage"]["outcome_counts"]["invalid_format"] = 1
        r2["coverage"]["bytes_read"] = 0
        r2["coverage"]["certificate_parse_attempts"] = 1
        r2["coverage"]["certificate_occurrences"] = 0
        r2["status"] = "partial"
        r2["observation_completeness"] = "incomplete"
        with self.assertRaises(DiscoveryError):
            InventoryBuilder().add_record(r2)

        # 3. Removing BOTH certificate_asset_id AND contains_public_certificate edge
        # must fail integrity on BOTH local and shareable graphs.
        b_ok = InventoryBuilder()
        b_ok.add_record(sample_local_snapshot())
        inv_ok = b_ok.build()
        for graph in (inv_ok, export_inventory(inv_ok, profile="shareable")):
            tampered = copy.deepcopy(graph)
            for o in tampered["observations"]:
                if o.get("observation_completeness") == "single_certificate":
                    o["certificate_asset_id"] = None
            tampered["relationships"] = [
                rel for rel in tampered["relationships"] if rel["relation"] != "contains_public_certificate"
            ]
            with self.assertRaises(DiscoveryError):
                verify_referential_integrity(tampered)


if __name__ == "__main__":
    unittest.main()
