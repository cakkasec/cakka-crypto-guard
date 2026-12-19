"""Controlled TLS handshake test. No public target is contacted."""
import ipaddress
import socket
import ssl
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from crypto_guard.core import inspect_tls


class LocalTLSTest(unittest.TestCase):
    def test_verified_loopback_tls(self):
        self._verified_loopback_tls(ssl.TLSVersion.TLSv1_2, "TLSv1.2")

    @unittest.skipUnless(ssl.HAS_TLSv1_3, "TLS 1.3 unavailable on runtime")
    def test_verified_loopback_tls13(self):
        self._verified_loopback_tls(ssl.TLSVersion.TLSv1_3, "TLSv1.3")

    def _verified_loopback_tls(self, version, expected):
        now = datetime.now(timezone.utc)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        cert = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .sign(key, hashes.SHA256())
        )
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            cert_path, key_path = base / "test.crt", base / "test.key"
            cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            # Generated solely for this test, temporary, not a real service key.
            key_path.write_bytes(key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()))
            key_path.chmod(0o600)
            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            # Pin the loopback server version and avoid post-handshake tickets.
            server_context.minimum_version = version
            server_context.maximum_version = version
            if version == ssl.TLSVersion.TLSv1_3:
                server_context.num_tickets = 0
            server_context.load_cert_chain(cert_path, key_path)
            client_context = ssl.create_default_context(cafile=str(cert_path))
            errors = []
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                listener.settimeout(5)
                port = listener.getsockname()[1]

                def serve():
                    try:
                        with listener.accept()[0] as raw:
                            raw.settimeout(5)
                            with server_context.wrap_socket(raw, server_side=True):
                                pass
                    except Exception as exc:
                        errors.append(exc)

                thread = threading.Thread(target=serve, daemon=True)
                thread.start()
                try:
                    with patch("crypto_guard.core.ssl.create_default_context", return_value=client_context):
                        result = inspect_tls("127.0.0.1", port)
                    self.assertEqual(result["status"], "observed")
                    self.assertEqual(result["negotiated_tls"]["peer_validation"], "verified_by_runtime")
                    self.assertEqual(result["negotiated_tls"]["version"], expected)
                    self.assertEqual(result["certificate"]["public_key_family"], "RSA")
                finally:
                    thread.join(6)
                self.assertFalse(thread.is_alive())
                self.assertFalse(errors)


if __name__ == "__main__":
    unittest.main()
