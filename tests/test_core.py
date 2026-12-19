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

    def test_tls_failure(self):
        with patch("crypto_guard.core.socket.create_connection", side_effect=OSError("sensitive info")):
            with self.assertRaisesRegex(DiscoveryError, "TLS connection or certificate verification failed"):
                inspect_tls("example.com", 443)


if __name__ == "__main__":
    unittest.main()
