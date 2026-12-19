"""Unit and controlled loopback regression tests for Phase 1B extended TLS."""
from __future__ import annotations

import contextlib
import io
import ipaddress
import json
import socket
import ssl
import tempfile
import threading
import time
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
from crypto_guard.tls_extended import (
    MAX_CHAIN_CERTS,
    MAX_TOTAL_CONNECT_ATTEMPTS,
    MAX_TOTAL_PROBES,
    TLS_EXTENDED_SCHEMA_VERSION,
    _extract_chain_metadata,
    inspect_tls_extended,
)


def _synthetic_cert_and_key(common_name="localhost", ip="127.0.0.1"):
    now = datetime.now(timezone.utc)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(ip))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return cert, key


def _start_loopback_tls_server(cert_path: Path, key_path: Path, max_conns: int = 12):
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    server_ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    server_ctx.load_cert_chain(cert_path, key_path)

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(max_conns)
    listener.settimeout(5)
    port = listener.getsockname()[1]
    stop = threading.Event()

    def serve():
        handled = 0
        try:
            while not stop.is_set() and handled < max_conns:
                try:
                    raw, _ = listener.accept()
                except OSError:
                    break
                handled += 1
                try:
                    raw.settimeout(3)
                    with server_ctx.wrap_socket(raw, server_side=True):
                        pass
                except OSError:
                    pass
                finally:
                    try:
                        raw.close()
                    except OSError:
                        pass
        finally:
            listener.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return port, stop, thread


class TLSExtendedTest(unittest.TestCase):
    def test_loopback_extended_tls_and_inventory_integration(self):
        cert, key = _synthetic_cert_and_key()
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            cert_path, key_path = base / "leaf.crt", base / "leaf.key"
            cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            key_path.write_bytes(key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ))
            key_path.chmod(0o600)
            port, stop, thread = _start_loopback_tls_server(cert_path, key_path, max_conns=15)
            try:
                res = inspect_tls_extended(
                    "127.0.0.1",
                    port,
                    timeout=5.0,
                    probe_versions=True,
                    probe_ciphers=True,
                    _context_factory=lambda: ssl.create_default_context(cafile=str(cert_path)),
                )
            finally:
                stop.set()
                thread.join(5)

        self.assertEqual(res["schema_version"], TLS_EXTENDED_SCHEMA_VERSION)
        self.assertFalse(res["authenticated"])
        self.assertFalse(res["policy_notes"]["tls10_tls11_probed"])
        self.assertFalse(res["policy_notes"]["insecure_fallback_allowed"])
        self.assertLessEqual(res["probe_budget"]["tcp_attempts_used"], MAX_TOTAL_CONNECT_ATTEMPTS)
        self.assertLessEqual(len(res["probes"]), MAX_TOTAL_PROBES)

        by_id = {p["probe_id"]: p for p in res["probes"]}
        self.assertEqual(by_id["baseline"]["outcome"], "supported_verified")
        self.assertEqual(by_id["baseline"]["negotiated"]["protocol_version"], "TLSv1.2")
        self.assertEqual(by_id["baseline"]["negotiated"]["key_exchange_group"], "unknown_not_exposed_by_runtime")
        self.assertEqual(by_id["baseline"]["pqc_key_establishment_signal"], "unknown")
        self.assertEqual(by_id["version:TLSv1.2"]["outcome"], "supported_verified")
        self.assertIn(by_id["version:TLSv1.3"]["outcome"], {"handshake_failed", "unavailable_in_local_runtime"})

        # Privacy check: no subject CN or raw PEM leaked.
        dumped = json.dumps(res)
        self.assertNotIn("BEGIN CERTIFICATE", dumped)

        # Integrate into 0.2-inventory via untrusted add_record (must stay unverified).
        b_untrusted = InventoryBuilder()
        b_untrusted.add_record(res)
        inv_untrusted = b_untrusted.build()
        verify_referential_integrity(inv_untrusted)
        self.assertTrue(all(o["verification_status"] == "imported_claim_unverified" for o in inv_untrusted["observations"]))
        self.assertTrue(all(not o["authenticated"] for o in inv_untrusted["observations"]))

        # Shareable export omits connected_address and fingerprints cleanly.
        shareable = export_inventory(inv_untrusted, profile="shareable")
        verify_referential_integrity(shareable)
        self.assertNotIn("127.0.0.1", json.dumps(shareable))

        # Trusted runtime path records verified_by_runtime while still distinguishing server != client auth.
        b_trusted = InventoryBuilder()
        b_trusted._add_trusted_runtime_record(res, _TRUSTED_RUNTIME_TOKEN)
        inv_trusted = b_trusted.build()
        verify_referential_integrity(inv_trusted)
        base_obs = [o for o in inv_trusted["observations"] if o["evidence_summary"]["probe_id"] == "baseline"][0]
        self.assertEqual(base_obs["verification_status"], "verified_by_runtime")
        self.assertFalse(base_obs["authenticated"])

    def test_baseline_verification_failure_stops_all_optional_probes(self):
        cert, key = _synthetic_cert_and_key()
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            cert_path, key_path = base / "leaf.crt", base / "leaf.key"
            cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            key_path.write_bytes(key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ))
            key_path.chmod(0o600)
            port, stop, thread = _start_loopback_tls_server(cert_path, key_path, max_conns=5)
            try:
                # Default trust store will NOT trust the synthetic self-signed cert.
                res = inspect_tls_extended(
                    "127.0.0.1",
                    port,
                    timeout=3.0,
                    probe_versions=True,
                    probe_ciphers=True,
                )
            finally:
                stop.set()
                thread.join(5)

        self.assertEqual(res["status"], "error")
        self.assertEqual(res["observation_completeness"], "failed")
        self.assertEqual(len(res["probes"]), 1)
        self.assertEqual(res["probes"][0]["outcome"], "verification_failed")
        self.assertEqual(res["probe_budget"]["tcp_attempts_used"], 1)

    def test_dns_pinned_once_and_sni_preserved(self):
        fake_addrs = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.1", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.2", 443)),
        ]
        seen_addrs = []
        seen_snis = []

        def fake_handshake(**kwargs):
            seen_addrs.append(kwargs["sockaddr"][0])
            seen_snis.append(kwargs["server_hostname"])
            return {
                "probe_id": kwargs["probe_id"],
                "probe_kind": kwargs["probe_kind"],
                "requested": {"protocol_version": kwargs["requested_version"], "cipher_suite": kwargs["requested_cipher"]},
                "negotiated": {"protocol_version": "TLSv1.2", "cipher_suite": "ECDHE-RSA-AES128-GCM-SHA256", "reported_cipher_secret_bits": 128, "key_exchange_group": "unknown_not_exposed_by_runtime"},
                "outcome": "supported_verified",
                "status": "observed",
                "observation_completeness": "leaf_and_negotiated_tls",
                "observed_at": "2026-12-19T12:00:00+00:00",
                "connected_address": kwargs["sockaddr"][0],
                "peer_validation": "verified_by_runtime",
                "certificate": None,
                "chain_status": "chain_unavailable_on_runtime",
                "chain_certificates": [],
                "pqc_key_establishment_signal": "unknown",
                "limitations": [],
                "findings": [],
            }

        with (
            patch("crypto_guard.tls_extended.socket.getaddrinfo", return_value=fake_addrs) as mock_dns,
            patch("crypto_guard.tls_extended._single_tls_handshake", side_effect=fake_handshake),
        ):
            res = inspect_tls_extended("app.example.invalid", 443, probe_versions=True)

        # DNS resolved exactly ONCE; all probes pinned to first address with original SNI.
        mock_dns.assert_called_once()
        self.assertEqual(set(seen_addrs), {"198.51.100.1"})
        self.assertEqual(set(seen_snis), {"app.example.invalid"})
        self.assertEqual(len(res["probes"]), 3)

    def test_shared_deadline_exhaustion_marks_remaining_timed_out(self):
        fake_addrs = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.1", 443))]
        clock = {"now": 100.0}

        def fake_handshake(**kwargs):
            clock["now"] += 0.6  # exhaust 0.5s deadline after baseline
            return {
                "probe_id": kwargs["probe_id"],
                "probe_kind": kwargs["probe_kind"],
                "requested": {"protocol_version": kwargs["requested_version"], "cipher_suite": kwargs["requested_cipher"]},
                "negotiated": {"protocol_version": "TLSv1.2", "cipher_suite": "ECDHE-RSA-AES128-GCM-SHA256", "reported_cipher_secret_bits": 128, "key_exchange_group": "unknown_not_exposed_by_runtime"},
                "outcome": "supported_verified",
                "status": "observed",
                "observation_completeness": "leaf_and_negotiated_tls",
                "observed_at": "2026-12-19T12:00:00+00:00",
                "connected_address": "198.51.100.1",
                "peer_validation": "verified_by_runtime",
                "certificate": None,
                "chain_status": "chain_unavailable_on_runtime",
                "chain_certificates": [],
                "pqc_key_establishment_signal": "unknown",
                "limitations": [],
                "findings": [],
            }

        with (
            patch("crypto_guard.tls_extended.socket.getaddrinfo", return_value=fake_addrs),
            patch("crypto_guard.tls_extended._single_tls_handshake", side_effect=fake_handshake),
            patch("crypto_guard.tls_extended.time.monotonic", side_effect=lambda: clock["now"]),
        ):
            res = inspect_tls_extended("app.example.invalid", 443, timeout=0.5, probe_versions=True)

        self.assertEqual(res["probes"][1]["outcome"], "timed_out")
        self.assertEqual(res["probes"][2]["outcome"], "timed_out")

    def test_chain_truncation_and_provenance(self):
        cert, _ = _synthetic_cert_and_key()
        der = cert.public_bytes(serialization.Encoding.DER)

        class FakeTLS:
            def get_verified_chain(self):
                return [der] * (MAX_CHAIN_CERTS + 3)

        status, members, limits = _extract_chain_metadata(FakeTLS(), datetime.now(timezone.utc))
        self.assertEqual(status, "truncated")
        self.assertEqual(len(members), MAX_CHAIN_CERTS)
        self.assertEqual(members[0]["provenance"], "peer_leaf_presented")
        self.assertEqual(members[1]["provenance"], "runtime_validated_chain_member")
        self.assertTrue(any("truncated" in x for x in limits))

    def test_extended_schema_validation_and_different_certs_per_probe(self):
        cert_a, _ = _synthetic_cert_and_key(ip="127.0.0.1")
        cert_b, _ = _synthetic_cert_and_key(ip="127.0.0.1")
        from crypto_guard.core import certificate_inventory
        now = datetime.now(timezone.utc)
        ca = certificate_inventory(cert_a, now)["certificate"]
        cb = certificate_inventory(cert_b, now)["certificate"]

        rec = {
            "schema_version": TLS_EXTENDED_SCHEMA_VERSION,
            "tool_version": "0.1.0.dev0",
            "rules_version": "2026.12.1",
            "observed_at": now.isoformat(),
            "source": {"type": "tls_endpoint", "host": "a.invalid", "port": 443, "connected_address": "198.51.100.1"},
            "status": "observed",
            "observation_completeness": "leaf_and_negotiated_tls",
            "authenticated": False,
            "probes": [
                {
                    "probe_id": "baseline",
                    "probe_kind": "baseline",
                    "requested": {"protocol_version": None, "cipher_suite": None},
                    "negotiated": {"protocol_version": "TLSv1.3", "cipher_suite": "TLS_AES_256_GCM_SHA384", "reported_cipher_secret_bits": 256, "key_exchange_group": "unknown_not_exposed_by_runtime"},
                    "outcome": "supported_verified",
                    "status": "observed",
                    "observation_completeness": "leaf_and_negotiated_tls",
                    "observed_at": now.isoformat(),
                    "connected_address": "198.51.100.1",
                    "peer_validation": "verified_by_runtime",
                    "certificate": ca,
                    "chain_status": "complete_runtime_chain",
                    "chain_certificates": [
                        {"chain_position": 0, "provenance": "peer_leaf_presented", "usage_role": "tls_server_leaf_certificate", "certificate": ca},
                        {"chain_position": 1, "provenance": "runtime_validated_chain_member", "usage_role": "runtime_validated_chain_certificate", "certificate": cb},
                    ],
                    "pqc_key_establishment_signal": "unknown",
                    "limitations": [],
                    "findings": [],
                },
                {
                    "probe_id": "cipher:TLSv1.2:ECDHE-RSA-AES128-GCM-SHA256",
                    "probe_kind": "tls12_cipher",
                    "requested": {"protocol_version": "TLSv1.2", "cipher_suite": "ECDHE-RSA-AES128-GCM-SHA256"},
                    "negotiated": {"protocol_version": "TLSv1.2", "cipher_suite": "ECDHE-RSA-AES128-GCM-SHA256", "reported_cipher_secret_bits": 128, "key_exchange_group": "unknown_not_exposed_by_runtime"},
                    "outcome": "supported_verified",
                    "status": "observed",
                    "observation_completeness": "leaf_and_negotiated_tls",
                    "observed_at": now.isoformat(),
                    "connected_address": "198.51.100.1",
                    "peer_validation": "verified_by_runtime",
                    "certificate": cb,
                    "chain_status": "chain_unavailable_on_runtime",
                    "chain_certificates": [],
                    "pqc_key_establishment_signal": "unknown",
                    "limitations": [],
                    "findings": [],
                },
            ],
            "findings": [],
        }

        b = InventoryBuilder()
        b.add_record(rec)
        inv = b.build()
        verify_referential_integrity(inv)
        # Both cert_a and cert_b deduplicated cleanly into 2 certificate assets.
        cert_assets = [a for a in inv["assets"] if a["asset_type"] == "certificate"]
        self.assertEqual(len(cert_assets), 2)
        chain_rels = [r for r in inv["relationships"] if r["relation"] == "validates_chain_member"]
        self.assertEqual(len(chain_rels), 1)
        self.assertEqual(chain_rels[0]["context"]["chain_provenance"], "runtime_validated_chain_member")
        probed_rels = [r for r in inv["relationships"] if r["relation"] == "supports_probed_capability"]
        self.assertEqual(len(probed_rels), 1)

        # Contradictory tls12_cipher probe (negotiated != requested) must be rejected.
        bad = json.loads(json.dumps(rec))
        bad["probes"][1]["negotiated"]["cipher_suite"] = "ECDHE-RSA-AES256-GCM-SHA384"
        with self.assertRaises(DiscoveryError):
            InventoryBuilder().add_record(bad)

        # Partial probe claiming complete observation_completeness must be rejected.
        bad2 = json.loads(json.dumps(rec))
        bad2["probes"][1]["status"] = "partial"
        with self.assertRaises(DiscoveryError):
            InventoryBuilder().add_record(bad2)

    def test_cli_tls_extended_authorization_required(self):
        with patch("crypto_guard.cli.inspect_tls_extended") as collector, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                main(["tls-extended", "example.com"])
            collector.assert_not_called()

    def test_tls13_only_policy_skips_all_tls12_probes(self):
        fake_addrs = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.1", 443))]

        def tls13_only_ctx():
            ctx = ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.maximum_version = ssl.TLSVersion.TLSv1_3
            return ctx

        def fake_handshake(**kwargs):
            return {
                "probe_id": kwargs["probe_id"],
                "probe_kind": kwargs["probe_kind"],
                "requested": {"protocol_version": kwargs["requested_version"], "cipher_suite": kwargs["requested_cipher"]},
                "negotiated": {"protocol_version": "TLSv1.3", "cipher_suite": "TLS_AES_256_GCM_SHA384", "reported_cipher_secret_bits": 256, "key_exchange_group": "unknown_not_exposed_by_runtime"},
                "outcome": "supported_verified",
                "status": "observed",
                "observation_completeness": "leaf_and_negotiated_tls",
                "observed_at": "2026-12-19T12:00:00+00:00",
                "connected_address": "198.51.100.1",
                "peer_validation": "verified_by_runtime",
                "certificate": None,
                "chain_status": "chain_unavailable_on_runtime",
                "chain_certificates": [],
                "pqc_key_establishment_signal": "unknown",
                "limitations": [],
                "findings": [],
            }

        with (
            patch("crypto_guard.tls_extended.socket.getaddrinfo", return_value=fake_addrs),
            patch("crypto_guard.tls_extended._single_tls_handshake", side_effect=fake_handshake) as mock_hs,
        ):
            res = inspect_tls_extended(
                "app.example.invalid",
                443,
                probe_versions=True,
                probe_ciphers=True,
                _context_factory=tls13_only_ctx,
            )

        by_id = {p["probe_id"]: p for p in res["probes"]}
        # Only baseline + TLSv1.3 attempted; TLSv1.2 version and ALL TLSv1.2 ciphers skipped.
        self.assertEqual(mock_hs.call_count, 2)
        self.assertEqual(by_id["version:TLSv1.2"]["outcome"], "not_probed_policy")
        for p in res["probes"]:
            if p["probe_kind"] == "tls12_cipher":
                self.assertEqual(p["outcome"], "not_probed_policy")

    def test_sslkeylogfile_and_ctx_keylog_fail_closed_without_leaking_path(self):
        secret_path = "/tmp/synthetic-secret-keylog-9876.log"
        with patch.dict("os.environ", {"SSLKEYLOGFILE": secret_path}, clear=False):
            with self.assertRaises(DiscoveryError) as exc_info:
                inspect_tls_extended("127.0.0.1", 443)
            self.assertNotIn(secret_path, str(exc_info.exception))

        class KeylogCtx:
            keylog_filename = secret_path
            verify_mode = ssl.CERT_REQUIRED
            check_hostname = True
            minimum_version = ssl.TLSVersion.TLSv1_2
            maximum_version = ssl.TLSVersion.TLSv1_3
            options = 0

        fake_addrs = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
        with (
            patch("crypto_guard.tls_extended.socket.getaddrinfo", return_value=fake_addrs),
            patch.dict("os.environ", {"SSLKEYLOGFILE": ""}, clear=False),
        ):
            with self.assertRaises(DiscoveryError) as exc_info2:
                inspect_tls_extended("127.0.0.1", 443, _context_factory=KeylogCtx)
            self.assertNotIn(secret_path, str(exc_info2.exception))

    def test_version_probe_cipher_is_negotiated_and_distinct_chains_get_distinct_obs_ids(self):
        cert_a, _ = _synthetic_cert_and_key()
        cert_b, _ = _synthetic_cert_and_key()
        from crypto_guard.core import certificate_inventory
        now = datetime.now(timezone.utc).isoformat()
        ca = certificate_inventory(cert_a)["certificate"]
        cb = certificate_inventory(cert_b)["certificate"]

        def make_rec(chain_certs, chain_status):
            return {
                "schema_version": TLS_EXTENDED_SCHEMA_VERSION,
                "tool_version": "0.1.0.dev0",
                "rules_version": "2026.12.1",
                "observed_at": now,
                "source": {"type": "tls_endpoint", "host": "a.invalid", "port": 443, "connected_address": "198.51.100.1"},
                "status": "observed",
                "observation_completeness": "leaf_and_negotiated_tls",
                "authenticated": False,
                "probes": [
                    {
                        "probe_id": "baseline",
                        "probe_kind": "baseline",
                        "requested": {"protocol_version": None, "cipher_suite": None},
                        "negotiated": {"protocol_version": "TLSv1.2", "cipher_suite": "ECDHE-RSA-AES128-GCM-SHA256", "reported_cipher_secret_bits": 128, "key_exchange_group": "unknown_not_exposed_by_runtime"},
                        "outcome": "supported_verified",
                        "status": "observed",
                        "observation_completeness": "leaf_and_negotiated_tls",
                        "observed_at": now,
                        "connected_address": "198.51.100.1",
                        "peer_validation": "verified_by_runtime",
                        "certificate": ca,
                        "chain_status": chain_status,
                        "chain_certificates": chain_certs,
                        "pqc_key_establishment_signal": "unknown",
                        "limitations": [],
                        "findings": [],
                    },
                    {
                        "probe_id": "version:TLSv1.2",
                        "probe_kind": "protocol_version",
                        "requested": {"protocol_version": "TLSv1.2", "cipher_suite": None},
                        "negotiated": {"protocol_version": "TLSv1.2", "cipher_suite": "ECDHE-RSA-AES256-GCM-SHA384", "reported_cipher_secret_bits": 256, "key_exchange_group": "unknown_not_exposed_by_runtime"},
                        "outcome": "supported_verified",
                        "status": "observed",
                        "observation_completeness": "leaf_and_negotiated_tls",
                        "observed_at": now,
                        "connected_address": "198.51.100.1",
                        "peer_validation": "verified_by_runtime",
                        "certificate": ca,
                        "chain_status": "chain_unavailable_on_runtime",
                        "chain_certificates": [],
                        "pqc_key_establishment_signal": "unknown",
                        "limitations": [],
                        "findings": [],
                    },
                ],
                "findings": [],
            }

        chain_1 = [{"chain_position": 0, "provenance": "peer_leaf_presented", "usage_role": "tls_server_leaf_certificate", "certificate": ca}]
        chain_2 = [
            {"chain_position": 0, "provenance": "peer_leaf_presented", "usage_role": "tls_server_leaf_certificate", "certificate": ca},
            {"chain_position": 1, "provenance": "runtime_validated_chain_member", "usage_role": "runtime_validated_chain_certificate", "certificate": cb},
        ]
        b = InventoryBuilder()
        id1 = b.add_record(make_rec(chain_1, "complete_runtime_chain"))
        id2 = b.add_record(make_rec(chain_2, "complete_runtime_chain"))
        self.assertNotEqual(id1, id2)
        inv = b.build()
        # Version-only probe cipher MUST be 'negotiated', NOT 'probed_supported'.
        self.assertTrue(all(c["capability_state"] == "negotiated" for c in inv["capabilities"]))
        self.assertFalse(any(r["relation"] == "supports_probed_capability" for r in inv["relationships"]))

    def test_strict_extended_semantic_validation_rejections(self):
        cert_a, _ = _synthetic_cert_and_key()
        cert_b, _ = _synthetic_cert_and_key()
        from crypto_guard.core import certificate_inventory
        now = datetime.now(timezone.utc).isoformat()
        ca = certificate_inventory(cert_a)["certificate"]
        cb = certificate_inventory(cert_b)["certificate"]

        def base_rec():
            return {
                "schema_version": TLS_EXTENDED_SCHEMA_VERSION,
                "tool_version": "0.1.0.dev0",
                "rules_version": "2026.12.1",
                "observed_at": now,
                "source": {"type": "tls_endpoint", "host": "a.invalid", "port": 443, "connected_address": "198.51.100.1"},
                "status": "observed",
                "observation_completeness": "leaf_and_negotiated_tls",
                "authenticated": False,
                "probe_budget": {
                    "max_baseline_connect_attempts": 4,
                    "max_total_connect_attempts": 12,
                    "max_total_probes": 12,
                    "tcp_attempts_used": 2,
                    "probes_recorded": 2,
                },
                "probes": [
                    {
                        "probe_id": "baseline",
                        "probe_kind": "baseline",
                        "requested": {"protocol_version": None, "cipher_suite": None},
                        "negotiated": {"protocol_version": "TLSv1.2", "cipher_suite": "ECDHE-RSA-AES128-GCM-SHA256", "reported_cipher_secret_bits": 128, "key_exchange_group": "unknown_not_exposed_by_runtime"},
                        "outcome": "supported_verified",
                        "status": "observed",
                        "observation_completeness": "leaf_and_negotiated_tls",
                        "observed_at": now,
                        "connected_address": "198.51.100.1",
                        "peer_validation": "verified_by_runtime",
                        "certificate": ca,
                        "chain_status": "complete_runtime_chain",
                        "chain_certificates": [
                            {"chain_position": 0, "provenance": "peer_leaf_presented", "usage_role": "tls_server_leaf_certificate", "certificate": ca},
                        ],
                        "pqc_key_establishment_signal": "unknown",
                        "limitations": [],
                        "findings": [],
                    },
                    {
                        "probe_id": "version:TLSv1.2",
                        "probe_kind": "protocol_version",
                        "requested": {"protocol_version": "TLSv1.2", "cipher_suite": None},
                        "negotiated": {"protocol_version": "TLSv1.2", "cipher_suite": "ECDHE-RSA-AES128-GCM-SHA256", "reported_cipher_secret_bits": 128, "key_exchange_group": "unknown_not_exposed_by_runtime"},
                        "outcome": "supported_verified",
                        "status": "observed",
                        "observation_completeness": "leaf_and_negotiated_tls",
                        "observed_at": now,
                        "connected_address": "198.51.100.1",
                        "peer_validation": "verified_by_runtime",
                        "certificate": ca,
                        "chain_status": "chain_unavailable_on_runtime",
                        "chain_certificates": [],
                        "pqc_key_establishment_signal": "unknown",
                        "limitations": [],
                        "findings": [],
                    },
                ],
                "findings": [],
            }

        cases = []
        # Missing baseline first
        r = base_rec(); r["probes"].reverse(); cases.append(r)
        # Duplicate probe_id
        r = base_rec(); r["probes"][1]["probe_id"] = "baseline"; cases.append(r)
        # Successful probe after failed baseline
        r = base_rec(); r["probes"][0]["outcome"] = "verification_failed"; r["probes"][0]["status"] = "error"; r["probes"][0]["observation_completeness"] = "failed"; r["probes"][0]["peer_validation"] = "failed"; r["status"] = "error"; cases.append(r)
        # Mismatched connected_address on second probe
        r = base_rec(); r["probes"][1]["connected_address"] = "203.0.113.9"; cases.append(r)
        # Contradictory top-level status
        r = base_rec(); r["status"] = "partial"; cases.append(r)
        # Wrong probes_recorded count
        r = base_rec(); r["probe_budget"]["probes_recorded"] = 5; cases.append(r)
        # Impossible cipher secret bits
        r = base_rec(); r["probes"][0]["negotiated"]["reported_cipher_secret_bits"] = 0; cases.append(r)
        r = base_rec(); r["probes"][0]["negotiated"]["reported_cipher_secret_bits"] = 99999; cases.append(r)
        # Chain position 0 mismatch with leaf certificate
        r = base_rec(); r["probes"][0]["chain_certificates"][0]["certificate"] = cb; cases.append(r)
        # Contradictory chain_status empty with non-empty list
        r = base_rec(); r["probes"][0]["chain_status"] = "empty"; cases.append(r)
        # Invalid optional finding field
        r = base_rec(); r["findings"] = [{"rule_id": "R1", "severity": "info", "detail": "d", "reference": 123}]; cases.append(r)

        for bad in cases:
            with self.assertRaises(DiscoveryError):
                InventoryBuilder().add_record(bad)

    def test_fresh_context_policy_change_and_empty_cipher_allowlist(self):
        fake_addrs = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.1", 443))]

        def fake_hs(**kwargs):
            return {
                "probe_id": kwargs["probe_id"],
                "probe_kind": kwargs["probe_kind"],
                "requested": {"protocol_version": kwargs["requested_version"], "cipher_suite": kwargs["requested_cipher"]},
                "negotiated": {"protocol_version": "TLSv1.3", "cipher_suite": "TLS_AES_256_GCM_SHA384", "reported_cipher_secret_bits": 256, "key_exchange_group": "unknown_not_exposed_by_runtime"},
                "outcome": "supported_verified",
                "status": "observed",
                "observation_completeness": "leaf_and_negotiated_tls",
                "observed_at": "2026-12-19T12:00:00+00:00",
                "connected_address": "198.51.100.1",
                "peer_validation": "verified_by_runtime",
                "certificate": None,
                "chain_status": "chain_unavailable_on_runtime",
                "chain_certificates": [],
                "pqc_key_establishment_signal": "unknown",
                "limitations": [],
                "findings": [],
            }

        # Case A: baseline allows TLS 1.2+1.3, subsequent fresh contexts restrict to TLS 1.3 only.
        calls = {"n": 0}
        def tightening_version_ctx():
            ctx = ssl.create_default_context()
            calls["n"] += 1
            if calls["n"] == 1:
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                ctx.maximum_version = ssl.TLSVersion.TLSv1_3
            else:
                ctx.minimum_version = ssl.TLSVersion.TLSv1_3
                ctx.maximum_version = ssl.TLSVersion.TLSv1_3
            return ctx

        with (
            patch("crypto_guard.tls_extended.socket.getaddrinfo", return_value=fake_addrs),
            patch("crypto_guard.tls_extended._single_tls_handshake", side_effect=fake_hs) as mock_hs,
        ):
            res = inspect_tls_extended(
                "app.example.invalid", 443, probe_versions=True, probe_ciphers=True,
                _context_factory=tightening_version_ctx,
            )
        by_id = {p["probe_id"]: p for p in res["probes"]}
        self.assertEqual(mock_hs.call_count, 2)  # baseline + TLSv1.3 only
        self.assertEqual(by_id["version:TLSv1.2"]["outcome"], "not_probed_policy")
        for p in res["probes"]:
            if p["probe_kind"] == "tls12_cipher":
                self.assertEqual(p["outcome"], "not_probed_policy")

        # Case B: empty/unavailable cipher allowlist on baseline fails closed (never unrestricted).
        with (
            patch("crypto_guard.tls_extended.socket.getaddrinfo", return_value=fake_addrs),
            patch("crypto_guard.tls_extended._single_tls_handshake", side_effect=fake_hs) as mock_hs,
            patch("crypto_guard.tls_extended._permitted_tls12_ciphers", return_value=set()),
        ):
            res_empty = inspect_tls_extended(
                "app.example.invalid", 443, probe_versions=False, probe_ciphers=True,
            )
        self.assertEqual(mock_hs.call_count, 1)  # baseline only
        for p in res_empty["probes"]:
            if p["probe_kind"] == "tls12_cipher":
                self.assertEqual(p["outcome"], "not_probed_policy")

        # Case C: fresh context drops cipher allowlist after baseline allowed it.
        cipher_calls = {"n": 0}
        def tightening_ciphers(_ctx):
            cipher_calls["n"] += 1
            return {"ECDHE-RSA-AES128-GCM-SHA256"} if cipher_calls["n"] == 1 else set()

        with (
            patch("crypto_guard.tls_extended.socket.getaddrinfo", return_value=fake_addrs),
            patch("crypto_guard.tls_extended._single_tls_handshake", side_effect=fake_hs) as mock_hs,
            patch("crypto_guard.tls_extended._permitted_tls12_ciphers", side_effect=tightening_ciphers),
        ):
            res_fresh = inspect_tls_extended(
                "app.example.invalid", 443, probe_versions=False, probe_ciphers=True,
            )
        self.assertEqual(mock_hs.call_count, 1)  # baseline only
        for p in res_fresh["probes"]:
            if p["probe_kind"] == "tls12_cipher":
                self.assertEqual(p["outcome"], "not_probed_policy")

    def test_outcome_consistency_and_unknown_kex_pqc_enforced(self):
        cert_a, _ = _synthetic_cert_and_key()
        from crypto_guard.core import certificate_inventory
        now = datetime.now(timezone.utc).isoformat()
        ca = certificate_inventory(cert_a)["certificate"]

        def make_rec(probe_override):
            probe = {
                "probe_id": "version:TLSv1.3",
                "probe_kind": "protocol_version",
                "requested": {"protocol_version": "TLSv1.3", "cipher_suite": None},
                "negotiated": None,
                "outcome": "handshake_failed",
                "status": "partial",
                "observation_completeness": "incomplete",
                "observed_at": now,
                "connected_address": "198.51.100.1",
                "peer_validation": "unverified",
                "certificate": None,
                "chain_status": "unavailable",
                "chain_certificates": [],
                "pqc_key_establishment_signal": "unknown",
                "limitations": [],
                "findings": [],
            }
            probe.update(probe_override)
            return {
                "schema_version": TLS_EXTENDED_SCHEMA_VERSION,
                "tool_version": "0.1.0.dev0",
                "rules_version": "2026.12.1",
                "observed_at": now,
                "source": {"type": "tls_endpoint", "host": "a.invalid", "port": 443, "connected_address": "198.51.100.1"},
                "status": "partial",
                "observation_completeness": "incomplete",
                "authenticated": False,
                "probes": [
                    {
                        "probe_id": "baseline",
                        "probe_kind": "baseline",
                        "requested": {"protocol_version": None, "cipher_suite": None},
                        "negotiated": {"protocol_version": "TLSv1.2", "cipher_suite": "ECDHE-RSA-AES128-GCM-SHA256", "reported_cipher_secret_bits": 128, "key_exchange_group": "unknown_not_exposed_by_runtime"},
                        "outcome": "supported_verified",
                        "status": "observed",
                        "observation_completeness": "leaf_and_negotiated_tls",
                        "observed_at": now,
                        "connected_address": "198.51.100.1",
                        "peer_validation": "verified_by_runtime",
                        "certificate": ca,
                        "chain_status": "chain_unavailable_on_runtime",
                        "chain_certificates": [],
                        "pqc_key_establishment_signal": "unknown",
                        "limitations": [],
                        "findings": [],
                    },
                    probe,
                ],
                "findings": [],
            }

        # Legitimate partial handshake_failed is accepted.
        b_ok = InventoryBuilder()
        b_ok.add_record(make_rec({}))
        self.assertEqual(len(b_ok.build()["observations"]), 2)

        # Reject handshake_failed / timed_out claiming observed or complete coverage.
        bad_cases = [
            {"outcome": "handshake_failed", "status": "observed", "observation_completeness": "incomplete"},
            {"outcome": "handshake_failed", "status": "partial", "observation_completeness": "leaf_and_negotiated_tls"},
            {"outcome": "timed_out", "status": "observed", "observation_completeness": "incomplete"},
            {"outcome": "timed_out", "status": "partial", "observation_completeness": "leaf_and_negotiated_tls"},
            # Reject unsupported pqc_key_establishment_signal
            {"pqc_key_establishment_signal": "hybrid_pqc"},
            # Reject unsupported key_exchange_group
            {
                "negotiated": {
                    "protocol_version": "TLSv1.3",
                    "cipher_suite": "TLS_AES_256_GCM_SHA384",
                    "reported_cipher_secret_bits": 256,
                    "key_exchange_group": "X25519MLKEM768",
                }
            },
        ]
        for override in bad_cases:
            b = InventoryBuilder()
            with self.assertRaises(DiscoveryError):
                b.add_record(make_rec(override))
            self.assertEqual(len(b.observations), 0)  # atomic rollback preserved


if __name__ == "__main__":
    unittest.main()
