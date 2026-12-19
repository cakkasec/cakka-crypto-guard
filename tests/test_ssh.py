"""Unit and adversarial tests for Stage 1 SSH transport metadata discovery."""
from __future__ import annotations

import contextlib
import io
import json
import socket
import struct
import time
import unittest
from unittest.mock import patch

from crypto_guard.cli import main
from crypto_guard.core import DiscoveryError
from crypto_guard.ssh import (
    MAX_ALGORITHM_NAME_BYTES,
    MAX_CONNECT_ATTEMPTS,
    MAX_ID_LINE_BYTES,
    MAX_SSH_PACKET_BYTES,
    SSH_MSG_KEXINIT,
    SSH_RULES_VERSION,
    _connect_with_deadline,
    assess_ssh_observation,
    inspect_ssh,
    parse_identification_line,
    parse_kexinit,
    read_ssh_packet,
    validate_port,
    validate_timeout,
)


def _name_list(items: list[str]) -> bytes:
    data = ",".join(items).encode("ascii")
    return struct.pack(">I", len(data)) + data


def build_kexinit_payload(
    kex: list[str] | None = None,
    host_keys: list[str] | None = None,
    enc_c2s: list[str] | None = None,
    enc_s2c: list[str] | None = None,
    mac_c2s: list[str] | None = None,
    mac_s2c: list[str] | None = None,
    comp_c2s: list[str] | None = None,
    comp_s2c: list[str] | None = None,
    lang_c2s: list[str] | None = None,
    lang_s2c: list[str] | None = None,
    first_kex_follows: bool = False,
    reserved: int = 0,
    trailing: bytes = b"",
) -> bytes:
    kex = ["curve25519-sha256", "ext-info-s", "kex-strict-s-v00@openssh.com"] if kex is None else kex
    host_keys = ["ssh-ed25519", "rsa-sha2-256"] if host_keys is None else host_keys
    enc_c2s = ["chacha20-poly1305@openssh.com"] if enc_c2s is None else enc_c2s
    enc_s2c = ["aes256-gcm@openssh.com"] if enc_s2c is None else enc_s2c
    mac_c2s = ["hmac-sha2-256-etm@openssh.com"] if mac_c2s is None else mac_c2s
    mac_s2c = ["hmac-sha2-512-etm@openssh.com"] if mac_s2c is None else mac_s2c
    comp_c2s = ["none"] if comp_c2s is None else comp_c2s
    comp_s2c = ["none"] if comp_s2c is None else comp_s2c
    lang_c2s = [] if lang_c2s is None else lang_c2s
    lang_s2c = [] if lang_s2c is None else lang_s2c

    parts = [bytes([SSH_MSG_KEXINIT]), b"\xAA" * 16]
    for lst in (
        kex,
        host_keys,
        enc_c2s,
        enc_s2c,
        mac_c2s,
        mac_s2c,
        comp_c2s,
        comp_s2c,
        lang_c2s,
        lang_s2c,
    ):
        parts.append(_name_list(lst))
    parts.append(bytes([1 if first_kex_follows else 0]))
    parts.append(struct.pack(">I", reserved))
    parts.append(trailing)
    return b"".join(parts)


def frame_ssh_packet(payload: bytes) -> bytes:
    # Align (4 + packet_length) to multiple of 8 with padding_length >= 4.
    base = 1 + len(payload)
    padding_length = 8 - ((4 + base) % 8)
    if padding_length < 4:
        padding_length += 8
    packet_length = base + padding_length
    return struct.pack(">IB", packet_length, padding_length) + payload + (b"\x00" * padding_length)


class FakeSocket:
    def __init__(self, data: bytes):
        self._buf = bytearray(data)

    def settimeout(self, _timeout: float) -> None:
        pass

    def recv(self, n: int) -> bytes:
        chunk = bytes(self._buf[:n])
        del self._buf[:n]
        return chunk


class SSHParserTest(unittest.TestCase):
    def test_valid_identification_lines(self):
        parsed = parse_identification_line(b"SSH-2.0-SyntheticSSH_1.0 test comment\r\n")
        self.assertEqual(parsed["protocol_version"], "2.0")
        self.assertEqual(parsed["software_version"], "SyntheticSSH_1.0")
        self.assertEqual(parsed["comments"], "test comment")

        compat = parse_identification_line(b"SSH-1.99-LegacyBox\n")
        self.assertEqual(compat["protocol_version"], "1.99")

    def test_malformed_and_oversized_identification(self):
        cases = [
            b"",
            b"HTTP/1.1 200 OK\r\n",
            b"SSH-2.0-MissingNewline",
            b"SSH-2-NoMinor\r\n",
            b"SSH-2.0-Bad\x07Char\r\n",
            b"SSH-2.0-" + b"A" * MAX_ID_LINE_BYTES + b"\r\n",
        ]
        for raw in cases:
            with self.assertRaises(DiscoveryError):
                parse_identification_line(raw)

    def test_packet_validation_bounds_and_padding(self):
        deadline = time.monotonic() + 5.0
        # Valid packet
        msg_type, payload = read_ssh_packet(FakeSocket(frame_ssh_packet(b"\x14abc")), deadline)
        self.assertEqual(msg_type, 20)
        self.assertEqual(payload, b"\x14abc")

        # Truncated header
        with self.assertRaises(EOFError):
            read_ssh_packet(FakeSocket(b"\x00\x01"), deadline)

        # Oversized packet_length
        oversized = struct.pack(">I", MAX_SSH_PACKET_BYTES + 8)
        with self.assertRaises(DiscoveryError):
            read_ssh_packet(FakeSocket(oversized), deadline)

        # Misaligned packet_length
        misaligned = struct.pack(">I", 11) + b"\x04" + b"\x14" * 10
        with self.assertRaises(DiscoveryError):
            read_ssh_packet(FakeSocket(misaligned), deadline)

        # Padding too short (< 4)
        bad_pad_short = struct.pack(">IB", 12, 2) + b"\x14" * 11
        with self.assertRaises(DiscoveryError):
            read_ssh_packet(FakeSocket(bad_pad_short), deadline)

        # Padding consumes entire packet (no payload)
        bad_pad_full = struct.pack(">IB", 12, 11) + b"\x00" * 11
        with self.assertRaises(DiscoveryError):
            read_ssh_packet(FakeSocket(bad_pad_full), deadline)

    def test_parse_kexinit_separates_extensions_and_directions(self):
        payload = build_kexinit_payload(
            kex=["curve25519-sha256", "vendor-unknown-kex@example.invalid", "ext-info-s", "kex-strict-s-v00@openssh.com"],
            host_keys=["ssh-ed25519", "unknown-hostkey"],
            enc_c2s=["aes128-ctr"],
            enc_s2c=["chacha20-poly1305@openssh.com"],
            mac_c2s=["hmac-sha2-256"],
            mac_s2c=["hmac-sha2-512-etm@openssh.com"],
            comp_c2s=["none"],
            comp_s2c=["zlib@openssh.com"],
        )
        parsed = parse_kexinit(payload)
        adv = parsed["advertised_algorithms"]
        self.assertEqual(adv["kex_algorithms"], ["curve25519-sha256", "vendor-unknown-kex@example.invalid"])
        self.assertEqual([e["indicator"] for e in parsed["protocol_extensions"]], ["ext-info-s", "kex-strict-s-v00@openssh.com"])
        self.assertEqual(adv["encryption_algorithms_client_to_server"], ["aes128-ctr"])
        self.assertEqual(adv["encryption_algorithms_server_to_client"], ["chacha20-poly1305@openssh.com"])
        self.assertEqual(adv["mac_algorithms_client_to_server"], ["hmac-sha2-256"])
        self.assertEqual(adv["mac_algorithms_server_to_client"], ["hmac-sha2-512-etm@openssh.com"])
        self.assertEqual(adv["compression_algorithms_client_to_server"], ["none"])
        self.assertEqual(adv["compression_algorithms_server_to_client"], ["zlib@openssh.com"])

    def test_parse_kexinit_rejects_malformed_inputs(self):
        # Truncated payload
        with self.assertRaises(DiscoveryError):
            parse_kexinit(b"\x14" + b"\x00" * 10)
        # Wrong message type
        with self.assertRaises(DiscoveryError):
            parse_kexinit(b"\x15" + build_kexinit_payload()[1:])
        # Trailing garbage bytes
        with self.assertRaises(DiscoveryError):
            parse_kexinit(build_kexinit_payload(trailing=b"\x01"))
        # Non-zero reserved field
        with self.assertRaises(DiscoveryError):
            parse_kexinit(build_kexinit_payload(reserved=1))
        # Empty entry in name-list
        with self.assertRaises(DiscoveryError):
            parse_kexinit(build_kexinit_payload(kex=["curve25519-sha256", ""]))
        # Control character / whitespace in algorithm name
        with self.assertRaises(DiscoveryError):
            parse_kexinit(build_kexinit_payload(kex=["bad algo"]))

    def test_kexinit_semantic_rules_and_rfc4251_name_length(self):
        # Empty mandatory lists must be rejected.
        mandatory_kwargs = (
            "kex",
            "host_keys",
            "enc_c2s",
            "enc_s2c",
            "mac_c2s",
            "mac_s2c",
            "comp_c2s",
            "comp_s2c",
        )
        for field in mandatory_kwargs:
            with self.subTest(empty_field=field):
                with self.assertRaises(DiscoveryError):
                    parse_kexinit(build_kexinit_payload(**{field: []}))

        # KEX list containing ONLY protocol extension indicators must be rejected.
        with self.assertRaises(DiscoveryError):
            parse_kexinit(build_kexinit_payload(kex=["ext-info-s", "kex-strict-s-v00@openssh.com"]))

        # Empty language lists are permitted.
        parsed_empty_lang = parse_kexinit(build_kexinit_payload(lang_c2s=[], lang_s2c=[]))
        self.assertEqual(parsed_empty_lang["languages_client_to_server"], [])
        self.assertEqual(parsed_empty_lang["languages_server_to_client"], [])

        # RFC 4251 §6: max algorithm identifier length is 64 chars.
        self.assertEqual(MAX_ALGORITHM_NAME_BYTES, 64)
        valid_64 = "a" * 64
        parsed_64 = parse_kexinit(build_kexinit_payload(kex=[valid_64]))
        self.assertEqual(parsed_64["advertised_algorithms"]["kex_algorithms"], [valid_64])
        invalid_65 = "a" * 65
        with self.assertRaises(DiscoveryError):
            parse_kexinit(build_kexinit_payload(kex=[invalid_65]))

    def test_deprecated_only_classical_kex_is_classical_only_not_unknown(self):
        payload = build_kexinit_payload(
            kex=["diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1"],
            host_keys=["ssh-rsa"],
            enc_c2s=["aes256-ctr"],
            enc_s2c=["aes256-ctr"],
            mac_c2s=["hmac-sha2-256"],
            mac_s2c=["hmac-sha2-256"],
            comp_c2s=["none"],
            comp_s2c=["none"],
        )
        findings, assessment = assess_ssh_observation("2.0", parse_kexinit(payload))
        self.assertEqual(assessment["pqc_kex_signal"], "classical_only_advertised")
        by_id = {f["rule_id"]: f for f in findings}
        self.assertIn("SSH_ADV_WEAK_KEX", by_id)
        self.assertIn("SSH_ADV_LEGACY_KEX", by_id)
        self.assertIn("SSH_PQC_NO_HYBRID_KEX_ADVERTISED", by_id)

    def test_unknown_kex_without_hybrid_remains_unknown(self):
        payload = build_kexinit_payload(
            kex=["curve25519-sha256", "vendor-future-kex@example.invalid"],
        )
        _findings, assessment = assess_ssh_observation("2.0", parse_kexinit(payload))
        self.assertEqual(assessment["pqc_kex_signal"], "unknown")

    def test_assessment_distinguishes_weakness_pqc_extension_and_unknown(self):
        payload = build_kexinit_payload(
            kex=["diffie-hellman-group1-sha1", "mlkem768x25519-sha256", "mystery-kex@example.invalid", "kex-strict-s-v00@openssh.com"],
            host_keys=["ssh-dss", "ssh-rsa", "mystery-hk"],
            enc_c2s=["3des-cbc", "aes256-cbc"],
            enc_s2c=["aes256-gcm@openssh.com"],
            mac_c2s=["hmac-md5", "hmac-sha1"],
            mac_s2c=["hmac-sha2-256-etm@openssh.com"],
            comp_c2s=["zlib"],
            comp_s2c=["none"],
        )
        kexinit = parse_kexinit(payload)
        findings, assessment = assess_ssh_observation("2.0", kexinit)
        by_id = {f["rule_id"]: f for f in findings}

        self.assertEqual(assessment["rules_version"], SSH_RULES_VERSION)
        self.assertIn("SSH_ADV_WEAK_KEX", by_id)
        self.assertEqual(by_id["SSH_ADV_WEAK_KEX"]["category"], "current_weakness")
        self.assertEqual(by_id["SSH_ADV_WEAK_KEX"]["confidence"], "advertised")
        self.assertIn("SSH_ADV_WEAK_HOST_KEY_ALG", by_id)
        self.assertIn("SSH_ADV_LEGACY_HOST_KEY_ALG", by_id)
        self.assertIn("SSH_ADV_WEAK_CIPHER", by_id)
        self.assertIn("SSH_ADV_LEGACY_CBC_CIPHER", by_id)
        self.assertIn("SSH_ADV_WEAK_MAC", by_id)
        self.assertIn("RFC 6151", by_id["SSH_ADV_WEAK_MAC"]["reference"])
        self.assertNotIn("RFC 8758", by_id["SSH_ADV_WEAK_MAC"]["reference"])
        self.assertIn("SSH_ADV_LEGACY_MAC_POLICY", by_id)
        self.assertEqual(by_id["SSH_ADV_LEGACY_MAC_POLICY"]["reference_basis"], "cakka_security_policy")
        self.assertIn("do not represent a demonstrated break of HMAC-SHA1", by_id["SSH_ADV_LEGACY_MAC_POLICY"]["detail"])
        self.assertIn("RFC 8758", by_id["SSH_ADV_WEAK_CIPHER"]["reference"])
        self.assertIn("SSH_ADV_PREAUTH_COMPRESSION", by_id)
        self.assertIn("SSH_EXT_STRICT_KEX_PRESENT", by_id)
        self.assertEqual(by_id["SSH_EXT_STRICT_KEX_PRESENT"]["category"], "protocol_signal")
        self.assertIn("does not verify", by_id["SSH_EXT_STRICT_KEX_PRESENT"]["detail"])
        self.assertIn("SSH_PQC_HYBRID_KEX_ADVERTISED", by_id)
        self.assertEqual(by_id["SSH_PQC_HYBRID_KEX_ADVERTISED"]["category"], "pqc_consideration")
        self.assertIn("RFC 10042", by_id["SSH_PQC_HYBRID_KEX_ADVERTISED"]["reference"])
        self.assertEqual(assessment["algorithm_classifications"]["kex_algorithms"]["unknown"], ["mystery-kex@example.invalid"])
        self.assertEqual(assessment["algorithm_classifications"]["server_host_key_algorithms"]["unknown"], ["mystery-hk"])

    def test_classical_only_not_marked_currently_insecure(self):
        payload = build_kexinit_payload(
            kex=["curve25519-sha256", "diffie-hellman-group14-sha256"],
            host_keys=["ssh-ed25519"],
            enc_c2s=["chacha20-poly1305@openssh.com"],
            enc_s2c=["chacha20-poly1305@openssh.com"],
            mac_c2s=["hmac-sha2-256-etm@openssh.com"],
            mac_s2c=["hmac-sha2-256-etm@openssh.com"],
            comp_c2s=["none"],
            comp_s2c=["none"],
        )
        findings, assessment = assess_ssh_observation("2.0", parse_kexinit(payload))
        self.assertEqual(assessment["pqc_kex_signal"], "classical_only_advertised")
        categories = {f["category"] for f in findings}
        self.assertNotIn("current_weakness", categories)
        self.assertIn("pqc_consideration", categories)
        by_id = {f["rule_id"]: f for f in findings}
        self.assertIn("SSH_EXT_STRICT_KEX_ABSENT", by_id)
        self.assertIn("does not establish Terrapin exploitability", by_id["SSH_EXT_STRICT_KEX_ABSENT"]["detail"])

    def test_validate_port_and_timeout(self):
        self.assertEqual(validate_port(22), 22)
        for bad in (0, 65536, -1, True):
            with self.assertRaises(DiscoveryError):
                validate_port(bad)
        self.assertEqual(validate_timeout(5), 5.0)
        for bad_t in (0.1, 60.0, float("nan"), False):
            with self.assertRaises(DiscoveryError):
                validate_timeout(bad_t)

    def test_cli_ssh_authorization_required(self):
        with patch("crypto_guard.cli.inspect_ssh") as collector, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                main(["ssh", "example.com"])
            collector.assert_not_called()

    def test_connection_failure_is_safe(self):
        with patch("crypto_guard.ssh.socket.getaddrinfo", side_effect=OSError("secret host detail")):
            with self.assertRaisesRegex(DiscoveryError, "SSH connection failed"):
                inspect_ssh("example.com", 22)

    def test_multi_address_shared_deadline_and_attempt_cap(self):
        fake_addrs = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (f"198.51.100.{i}", 22))
            for i in range(1, 7)
        ]
        clock = {"now": 100.0}
        timeouts_seen: list[float] = []

        class SlowFailSocket:
            def __init__(self, *_args):
                self._timeout = None

            def settimeout(self, t):
                self._timeout = t
                timeouts_seen.append(t)

            def connect(self, _addr):
                # Simulate spending 0.3s per connect attempt.
                clock["now"] += 0.3
                raise OSError("timed out")

            def close(self):
                pass

        with (
            patch("crypto_guard.ssh.socket.getaddrinfo", return_value=fake_addrs),
            patch("crypto_guard.ssh.socket.socket", side_effect=SlowFailSocket),
            patch("crypto_guard.ssh.time.monotonic", side_effect=lambda: clock["now"]),
        ):
            with self.assertRaises(DiscoveryError):
                _connect_with_deadline("example.com", 22, clock["now"] + 0.5)

        # At 0.3s per attempt with 0.5s deadline, only 2 attempts occur:
        # 1st with 0.5s remaining, 2nd with ~0.2s remaining, 3rd skipped.
        self.assertEqual(len(timeouts_seen), 2)
        self.assertAlmostEqual(timeouts_seen[0], 0.5, places=3)
        self.assertAlmostEqual(timeouts_seen[1], 0.2, places=3)

        # Also verify MAX_CONNECT_ATTEMPTS cap when attempts fail immediately.
        fast_attempts = 0

        class FastFailSocket:
            def __init__(self, *_args):
                pass

            def settimeout(self, _t):
                pass

            def connect(self, _addr):
                nonlocal fast_attempts
                fast_attempts += 1
                raise OSError("refused")

            def close(self):
                pass

        with (
            patch("crypto_guard.ssh.socket.getaddrinfo", return_value=fake_addrs),
            patch("crypto_guard.ssh.socket.socket", side_effect=FastFailSocket),
        ):
            with self.assertRaises(DiscoveryError):
                _connect_with_deadline("example.com", 22, time.monotonic() + 5.0)
        self.assertEqual(fast_attempts, MAX_CONNECT_ATTEMPTS)

    def test_cli_ssh_error_does_not_leak_details(self):
        stderr = io.StringIO()
        with patch("crypto_guard.cli.inspect_ssh", side_effect=DiscoveryError("internal secret")):
            with contextlib.redirect_stderr(stderr):
                rc = main(["ssh", "example.com", "--authorized"])
        self.assertEqual(rc, 2)
        parsed = json.loads(stderr.getvalue())
        self.assertEqual(parsed["status"], "error")
        self.assertNotIn("internal secret", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
