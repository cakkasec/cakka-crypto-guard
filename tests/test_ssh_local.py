"""Controlled loopback SSH protocol fixture tests. No public targets contacted."""
from __future__ import annotations

import json
import socket
import threading
import time
import unittest

from crypto_guard.core import DiscoveryError
from crypto_guard.ssh import SSH_MSG_DISCONNECT, inspect_ssh
from test_ssh import build_kexinit_payload, frame_ssh_packet


def _run_fixture(handler):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(5)
    port = listener.getsockname()[1]
    errors = []

    def serve():
        try:
            with listener.accept()[0] as conn:
                conn.settimeout(5)
                handler(conn)
        except Exception as exc:
            errors.append(exc)
        finally:
            listener.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return port, thread, errors


class LocalSSHFixtureTest(unittest.TestCase):
    def test_full_stage1_observation_and_banner_privacy(self):
        kexinit = build_kexinit_payload(
            kex=["curve25519-sha256", "ext-info-s", "kex-strict-s-v00@openssh.com"],
            host_keys=["ssh-ed25519"],
            enc_c2s=["chacha20-poly1305@openssh.com"],
            enc_s2c=["aes256-gcm@openssh.com"],
            mac_c2s=["hmac-sha2-256-etm@openssh.com"],
            mac_s2c=["hmac-sha2-512-etm@openssh.com"],
            comp_c2s=["none"],
            comp_s2c=["none"],
        )

        def handler(conn):
            conn.sendall(b"Synthetic pre-banner notice\r\n")
            conn.sendall(b"SSH-2.0-PrivateVendorBuild_9.9 secret-banner-tag\r\n")
            conn.recv(256)  # read client identification
            conn.sendall(frame_ssh_packet(kexinit))

        port, thread, errors = _run_fixture(handler)
        try:
            res = inspect_ssh("127.0.0.1", port, timeout=3.0)
        finally:
            thread.join(5)
        self.assertFalse(errors)
        self.assertEqual(res["source"]["connected_address"], "127.0.0.1")
        self.assertEqual(res["status"], "observed")
        self.assertEqual(res["observation_completeness"], "banner_and_kexinit")
        self.assertEqual(res["ssh"]["protocol_version"], "2.0")
        self.assertEqual(res["ssh"]["pre_banner_lines_skipped"], 1)
        self.assertFalse(res["ssh"]["banner_included"])
        self.assertIsNone(res["ssh"]["raw_banner"])
        self.assertNotIn("PrivateVendorBuild_9.9", json.dumps(res))
        self.assertNotIn("secret-banner-tag", json.dumps(res))
        self.assertEqual(res["ssh"]["host_key_sizes"], "unknown_not_probed")
        self.assertIsNone(res["ssh"]["negotiated_algorithms"])
        self.assertEqual(
            res["ssh"]["advertised_algorithms"]["encryption_algorithms_client_to_server"],
            ["chacha20-poly1305@openssh.com"],
        )
        self.assertEqual(
            res["ssh"]["advertised_algorithms"]["encryption_algorithms_server_to_client"],
            ["aes256-gcm@openssh.com"],
        )

    def test_include_banner_opt_in(self):
        kexinit = build_kexinit_payload()

        def handler(conn):
            conn.sendall(b"SSH-2.0-SyntheticSSH_2.1\r\n")
            conn.recv(256)
            conn.sendall(frame_ssh_packet(kexinit))

        port, thread, errors = _run_fixture(handler)
        try:
            res = inspect_ssh("127.0.0.1", port, timeout=3.0, include_banner=True)
        finally:
            thread.join(5)
        self.assertFalse(errors)
        self.assertTrue(res["ssh"]["banner_included"])
        self.assertEqual(res["ssh"]["raw_banner"], "SSH-2.0-SyntheticSSH_2.1")

    def test_partial_observation_on_disconnect(self):
        def handler(conn):
            conn.sendall(b"SSH-2.0-SyntheticSSH_2.1\r\n")
            conn.recv(256)
            conn.sendall(frame_ssh_packet(bytes([SSH_MSG_DISCONNECT]) + b"\x00" * 8))

        port, thread, errors = _run_fixture(handler)
        try:
            res = inspect_ssh("127.0.0.1", port, timeout=3.0)
        finally:
            thread.join(5)
        self.assertFalse(errors)
        self.assertEqual(res["status"], "partial")
        self.assertEqual(res["observation_completeness"], "identification_only")
        self.assertFalse(res["authenticated"])
        self.assertIn("INCOMPLETE", res["coverage"])
        self.assertIsNone(res["ssh"]["advertised_algorithms"])

    def test_partial_observation_on_unexpected_message(self):
        def handler(conn):
            conn.sendall(b"SSH-2.0-SyntheticSSH_2.1\r\n")
            conn.recv(256)
            conn.sendall(frame_ssh_packet(bytes([99]) + b"unexpected"))

        port, thread, errors = _run_fixture(handler)
        try:
            res = inspect_ssh("127.0.0.1", port, timeout=3.0)
        finally:
            thread.join(5)
        self.assertFalse(errors)
        self.assertEqual(res["status"], "partial")
        self.assertTrue(any("unexpected SSH message type (99)" in lim for lim in res["limitations"]))

    def test_partial_observation_on_unsupported_protocol_version(self):
        def handler(conn):
            conn.sendall(b"SSH-3.0-FutureProto\r\n")

        port, thread, errors = _run_fixture(handler)
        try:
            res = inspect_ssh("127.0.0.1", port, timeout=3.0)
        finally:
            thread.join(5)
        self.assertFalse(errors)
        self.assertEqual(res["status"], "partial")
        self.assertEqual(res["observation_completeness"], "identification_only")
        self.assertFalse(res["authenticated"])
        self.assertIsNone(res["ssh"]["advertised_algorithms"])
        self.assertIn("SSH_PROTOCOL_UNSUPPORTED_VERSION", [f["rule_id"] for f in res["findings"]])

    def test_partial_observation_on_ssh1_only(self):
        def handler(conn):
            conn.sendall(b"SSH-1.5-LegacyDevice\r\n")

        port, thread, errors = _run_fixture(handler)
        try:
            res = inspect_ssh("127.0.0.1", port, timeout=3.0)
        finally:
            thread.join(5)
        self.assertFalse(errors)
        self.assertEqual(res["status"], "partial")
        self.assertEqual(res["ssh"]["protocol_version"], "1.5")
        self.assertIn("SSH_PROTOCOL_V1", [f["rule_id"] for f in res["findings"]])

    def test_too_many_pre_banner_lines_rejected(self):
        def handler(conn):
            for i in range(10):
                conn.sendall(f"Notice {i}\r\n".encode("ascii"))
            conn.sendall(b"SSH-2.0-TooLate\r\n")

        port, thread, _errors = _run_fixture(handler)
        try:
            with self.assertRaises(DiscoveryError):
                inspect_ssh("127.0.0.1", port, timeout=3.0)
        finally:
            thread.join(5)

    def test_timeout_on_stalled_peer(self):
        stop = threading.Event()

        def handler(_conn):
            stop.wait(2.5)

        port, thread, _errors = _run_fixture(handler)
        start = time.monotonic()
        try:
            with self.assertRaises(DiscoveryError):
                inspect_ssh("127.0.0.1", port, timeout=0.6)
            elapsed = time.monotonic() - start
            self.assertLess(elapsed, 2.0)
        finally:
            stop.set()
            thread.join(5)


if __name__ == "__main__":
    unittest.main()
