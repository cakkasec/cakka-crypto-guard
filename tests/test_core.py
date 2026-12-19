import contextlib
import io
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from crypto_guard.cli import main
from crypto_guard.core import (
    DiscoveryError, MAX_CERT_BYTES, certificate_inventory, inspect_file,
    parse_certificate, validate_host, inspect_tls,
)

NOW = datetime.now(timezone.utc)


def synthetic_certificate(days=90, bits=2048):
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "synthetic.invalid")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(NOW - timedelta(days=100))
            .not_valid_after(NOW + timedelta(days=days))
            .sign(key, hashes.SHA256()))
    return cert, key


class CoreTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cert, cls.key = synthetic_certificate()
        cls.pem = cls.cert.public_bytes(serialization.Encoding.PEM)

    def test_pem_der(self):
        for data in (self.pem, self.cert.public_bytes(serialization.Encoding.DER)):
            actual = certificate_inventory(parse_certificate(data), NOW)
            self.assertEqual(actual["certificate"]["public_key_family"], "RSA")
            self.assertEqual(actual["certificate"]["public_key_bits"], 2048)
            self.assertEqual(actual["certificate"]["pqc_public_key_signal"], "classical_quantum_vulnerable")
            self.assertEqual(actual["findings"], [])
            self.assertNotIn("synthetic.invalid", json.dumps(actual))

    def test_expiry(self):
        for days, expected in ((-1, "CERT_EXPIRED"), (7, "CERT_EXPIRING")):
            cert, _ = synthetic_certificate(days)
            self.assertIn(expected, [f["rule_id"] for f in certificate_inventory(cert, NOW)["findings"]])

    def test_noncertificate_and_mixed_rejected(self):
        # Ephemeral test key exists only in memory. Do not persist it.
        key_bytes = self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        for data in (key_bytes, key_bytes + self.pem, self.pem * 2, b"garbage", b"x" * (MAX_CERT_BYTES + 1)):
            with self.assertRaises(DiscoveryError):
                parse_certificate(data)

    def test_path_not_reported(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "sensitive-filename.crt"
            path.write_bytes(self.pem)
            result = inspect_file(path)
            self.assertEqual(result["status"], "observed")
            self.assertNotIn(str(path), json.dumps(result))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(["certificate", str(path)]), 0)
            self.assertEqual(json.loads(out.getvalue())["status"], "observed")

    def test_host_scope(self):
        for host in ("https://example.com", "*", "10.0.0.0/24", "host a", "host:443"):
            with self.assertRaises(DiscoveryError):
                validate_host(host)
        self.assertEqual(validate_host("example.com"), "example.com")
        self.assertEqual(validate_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(validate_host("::1"), "::1")

    def test_tls_authorization_REQUIRED(self):
        with patch("crypto_guard.cli.inspect_tls") as collector, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                main(["tls", "example.com"])
            collector.assert_not_called()

    def test_basic_tls_keylog_fails_before_network(self):
        import os
        import ssl
        with patch.dict(os.environ, {"SSLKEYLOGFILE": "synthetic-keylog-path"}), patch("crypto_guard.core.socket.getaddrinfo") as resolve, patch("crypto_guard.core.ssl.create_default_context") as context:
            with self.assertRaises(DiscoveryError):
                inspect_tls("synthetic.invalid", 443)
            context.assert_not_called()
            resolve.assert_not_called()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        with patch.dict(os.environ, {}, clear=True), patch("crypto_guard.core.ssl.create_default_context", return_value=context), patch("crypto_guard.core.socket.getaddrinfo") as resolve, patch.object(ssl.SSLContext, "keylog_filename", "configured"):
            with self.assertRaises(DiscoveryError):
                inspect_tls("synthetic.invalid", 443)
            resolve.assert_not_called()

    def test_basic_tls_attempt_budget(self):
        import socket
        from unittest.mock import MagicMock
        addresses = [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("127.0.0.1", 443))] * 8
        sock = MagicMock()
        sock.connect.side_effect = OSError("synthetic failure")
        with patch("crypto_guard.core.socket.getaddrinfo", return_value=addresses), patch("crypto_guard.core.socket.socket", return_value=sock) as connect:
            with self.assertRaises(DiscoveryError):
                inspect_tls("synthetic.invalid", 443)
            self.assertEqual(connect.call_count, 4)
            self.assertEqual(sock.close.call_count, 4)

    def test_certificate_key_families_short_rsa_and_future_validity(self):
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "synthetic.invalid")])
        for key, expected, algorithm in (
            (ec.generate_private_key(ec.SECP256R1()), "EC", hashes.SHA256()),
            (ed25519.Ed25519PrivateKey.generate(), "Ed25519", None),
            (rsa.generate_private_key(public_exponent=65537, key_size=1024), "RSA", hashes.SHA256()),
        ):
            cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                    .public_key(key.public_key()).serial_number(x509.random_serial_number())
                    .not_valid_before(NOW + timedelta(days=1))
                    .not_valid_after(NOW + timedelta(days=90)).sign(key, algorithm))
            result = certificate_inventory(cert, NOW)
            self.assertEqual(result["certificate"]["public_key_family"], expected)
            rules = {f["rule_id"] for f in result["findings"]}
            self.assertIn("CERT_NOT_YET_VALID", rules)
            if expected == "RSA":
                self.assertIn("RSA_SHORT_KEY", rules)

    def test_sha1_finding_from_mocked_legacy_certificate(self):
        from unittest.mock import Mock
        # Modern cryptography refuses SHA-1 signing. Exercise the collector's
        # legacy hash classification with synthetic certificate metadata only.
        legacy = Mock(wraps=self.cert)
        legacy.signature_hash_algorithm = hashes.SHA1()
        legacy.not_valid_before_utc = self.cert.not_valid_before_utc
        legacy.not_valid_after_utc = self.cert.not_valid_after_utc
        legacy.signature_algorithm_oid = self.cert.signature_algorithm_oid
        findings = certificate_inventory(legacy, NOW)["findings"]
        self.assertIn("LEGACY_CERT_HASH", {f["rule_id"] for f in findings})

    def test_cli_version_and_help(self):
        from crypto_guard import __version__
        for flag, text in (("--version", __version__), ("--help", "inventory")):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as exc:
                main([flag])
            self.assertEqual(exc.exception.code, 0)
            self.assertIn(text, out.getvalue())

    def test_tls_failure(self):
        with patch("crypto_guard.core.socket.getaddrinfo", side_effect=OSError("sensitive info")):
            with self.assertRaisesRegex(DiscoveryError, "TLS connection or certificate verification failed"):
                inspect_tls("synthetic.invalid", 443)


if __name__ == "__main__":
    unittest.main()
