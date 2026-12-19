"""POSIX descriptor-based filesystem tests for Phase 1C-A1.

Skipped on Windows because Phase 1C-A1 supports Linux and macOS only.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization

from crypto_guard.core import DiscoveryError
from crypto_guard.inventory import InventoryBuilder, verify_referential_integrity
from crypto_guard.local_certificates import discover_local_certificates
from test_local_certificates import synthetic_cert_and_key


@unittest.skipIf(sys.platform == "win32", "Phase 1C-A1 directory traversal is POSIX-only (Linux/macOS).")
class LocalCertificatesFSTest(unittest.TestCase):
    def setUp(self):
        self.cert, self.key = synthetic_cert_and_key()
        self.pem = self.cert.public_bytes(serialization.Encoding.PEM)
        self.der = self.cert.public_bytes(serialization.Encoding.DER)
        self.priv = self.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    def test_nonrecursive_discovery_exclusions_and_privacy(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            (root / "valid.pem").write_bytes(self.pem)
            (root / "valid.der").write_bytes(self.der)
            (root / "bundle.crt").write_bytes(self.pem + b"\n" + self.pem)
            (root / "mixed.pem").write_bytes(self.pem + self.priv)
            (root / "note.txt").write_bytes(b"hello")
            (root / ".hidden.pem").write_bytes(self.pem)
            sub = root / "sub"
            sub.mkdir()
            (sub / "nested.pem").write_bytes(self.pem)
            os.symlink(root / "valid.pem", root / "link.pem")
            os.link(root / "valid.pem", root / "hard.pem")
            os.mkfifo(root / "pipe.pem")

            snap = discover_local_certificates(root, recursive=False, include_paths=False)
            self.assertEqual(snap["status"], "partial")  # mixed.pem is invalid_format
            self.assertEqual(snap["observation_completeness"], "incomplete")
            oc = snap["coverage"]["outcome_counts"]
            # valid.pem had a hardlink created against it, so both are excluded_hardlink.
            self.assertEqual(oc["excluded_hardlink"], 2)
            self.assertEqual(oc["observed"], 2)  # valid.der + bundle.crt
            self.assertEqual(oc["invalid_format"], 1)  # mixed.pem
            self.assertEqual(oc["excluded_extension"], 1)  # note.txt
            self.assertEqual(oc["excluded_hidden"], 1)  # .hidden.pem
            self.assertEqual(oc["excluded_nonrecursive"], 1)  # sub
            self.assertEqual(oc["excluded_symlink_or_reparse"], 1)  # link.pem
            self.assertEqual(oc["excluded_special_file"], 1)  # pipe.pem

            # Root path and private key material must never appear in output.
            dumped = json.dumps(snap)
            self.assertNotIn(str(root), dumped)
            self.assertNotIn("PRIVATE KEY", dumped)
            self.assertNotIn("synthetic.invalid", dumped)

            # Snapshot must be directly importable into 0.2-inventory.
            b = InventoryBuilder()
            b.add_record(snap)
            inv = b.build()
            verify_referential_integrity(inv)
            # Duplicate cert occurrences (der + 2-cert bundle = 3) deduplicate to 1 asset.
            cert_assets = [a for a in inv["assets"] if a["asset_type"] == "certificate"]
            self.assertEqual(len(cert_assets), 1)
            self.assertEqual(snap["coverage"]["certificate_occurrences"], 3)

    def test_recursive_depth_limit_and_symlink_root_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            cur = root
            for i in range(5):
                cur = cur / f"d{i}"
                cur.mkdir()
            (cur / "deep.pem").write_bytes(self.pem)
            (root / "d0" / "ok.pem").write_bytes(self.pem)

            snap = discover_local_certificates(root, recursive=True, include_paths=True)
            oc = snap["coverage"]["outcome_counts"]
            self.assertEqual(oc["observed"], 1)
            self.assertGreaterEqual(oc["excluded_depth"], 1)
            self.assertEqual(snap["status"], "observed")
            self.assertEqual(snap["observation_completeness"], "selected_scope_enumerated")

            # Root symlink must be refused safely.
            sym_root = root / "symroot"
            os.symlink(root / "d0", sym_root)
            with self.assertRaises(DiscoveryError):
                discover_local_certificates(sym_root)

    def test_entry_limit_stops_with_partial_coverage(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            for i in range(5):
                (root / f"f{i}.txt").write_bytes(b"x")
            with patch("crypto_guard.local_certificates.MAX_ENTRIES_EXAMINED", 3):
                snap = discover_local_certificates(root)
            self.assertEqual(snap["coverage"]["stop_reason"], "entry_limit")
            self.assertEqual(snap["coverage"]["entries_examined"], 3)
            self.assertEqual(snap["status"], "partial")
            self.assertEqual(snap["observation_completeness"], "incomplete")

    def test_empty_directory_is_selected_scope_enumerated(self):
        with tempfile.TemporaryDirectory() as d:
            snap = discover_local_certificates(Path(d).resolve())
            self.assertEqual(snap["status"], "observed")
            self.assertEqual(snap["observation_completeness"], "selected_scope_enumerated")
            self.assertEqual(snap["coverage"]["entries_examined"], 0)
            self.assertEqual(snap["coverage"]["stop_reason"], "finished")
            b = InventoryBuilder()
            b.add_record(snap)
            inv = b.build()
            verify_referential_integrity(inv)
            self.assertFalse(inv["coverage_summary"]["organisation_inventory_complete"])

    def test_bounded_incremental_scandir_stops_early_and_closes(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            for i in range(10):
                (root / f"f{i}.txt").write_bytes(b"x")

            real_scandir = os.scandir
            state = {"yielded": 0, "closed": False}

            class CountingScandir:
                def __init__(self, fd):
                    self._it = real_scandir(fd)

                def __enter__(self):
                    return self

                def __exit__(self, *exc):
                    state["closed"] = True
                    return self._it.__exit__(*exc)

                def __iter__(self):
                    return self

                def __next__(self):
                    item = next(self._it)
                    state["yielded"] += 1
                    return item

            with (
                patch("crypto_guard.local_certificates.MAX_ENTRIES_EXAMINED", 3),
                patch("crypto_guard.local_certificates.os.scandir", side_effect=CountingScandir),
                patch("crypto_guard.local_certificates._detect_supported_platform", return_value="macos"),
            ):
                snap = discover_local_certificates(root)

            self.assertEqual(snap["coverage"]["stop_reason"], "entry_limit")
            self.assertEqual(snap["coverage"]["entries_examined"], 3)
            self.assertEqual(state["yielded"], 3)
            self.assertTrue(state["closed"])

    def test_file_growth_between_stat_and_open_respects_byte_budget(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            p = root / "grow.pem"
            p.write_bytes(self.pem)
            with patch("crypto_guard.local_certificates.MAX_TOTAL_BYTES_READ", len(self.pem) - 10):
                snap = discover_local_certificates(root)
            self.assertEqual(snap["coverage"]["stop_reason"], "byte_limit")
            self.assertLessEqual(snap["coverage"]["bytes_read"], len(self.pem) - 10)
            self.assertEqual(snap["status"], "partial")
            InventoryBuilder().add_record(snap)

    def test_output_budget_omission_and_post_read_stat_failure_are_self_importable(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            (root / "valid.pem").write_bytes(self.pem)
            # Case A: simulated output-budget omission.
            with patch("crypto_guard.local_certificates.MAX_SERIALIZED_BYTES", 2048):
                snap_out = discover_local_certificates(root)
            self.assertEqual(snap_out["coverage"]["stop_reason"], "output_limit")
            self.assertEqual(snap_out["coverage"]["outcome_counts"]["omitted_output_budget"], 1)
            self.assertEqual(snap_out["coverage"]["certificate_occurrences"], 0)
            self.assertEqual(snap_out["coverage"]["certificate_parse_attempts"], 1)
            b1 = InventoryBuilder()
            b1.add_record(snap_out)
            verify_referential_integrity(b1.build())

            # Case B: post-read parent stat fails (file disappeared right after read).
            real_stat = os.stat
            calls = {"n": 0}

            def flaky_stat(path, *args, **kwargs):
                if path == "valid.pem" and kwargs.get("dir_fd") is not None:
                    calls["n"] += 1
                    if calls["n"] >= 2:
                        raise FileNotFoundError("vanished")
                return real_stat(path, *args, **kwargs)

            with (
                patch("crypto_guard.local_certificates.os.stat", side_effect=flaky_stat),
                patch("crypto_guard.local_certificates._detect_supported_platform", return_value="macos"),
            ):
                snap_vanished = discover_local_certificates(root)
            self.assertEqual(snap_vanished["status"], "partial")
            self.assertEqual(snap_vanished["coverage"]["outcome_counts"]["changed_during_read"], 1)
            self.assertEqual(snap_vanished["coverage"]["bytes_read"], len(self.pem))
            b2 = InventoryBuilder()
            b2.add_record(snap_vanished)
            verify_referential_integrity(b2.build())

    def test_unbuffered_os_read_never_reads_past_cap_when_file_grows(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            p = root / "grow.pem"
            p.write_bytes(b"A")  # 1 byte at pre-open/initial fstat

            real_read = os.read
            consumed = {"bytes": 0, "grew": False}

            def growing_read(fd, n):
                if not consumed["grew"]:
                    consumed["grew"] = True
                    # Grow file to 64 bytes immediately before os.read()!
                    p.write_bytes(b"A" * 64)
                chunk = real_read(fd, n)
                consumed["bytes"] += len(chunk)
                return chunk

            with (
                patch("crypto_guard.local_certificates.MAX_TOTAL_BYTES_READ", 8),
                patch("crypto_guard.local_certificates.os.read", side_effect=growing_read),
            ):
                snap = discover_local_certificates(root)

            # read_cap = min(1 + 1, MAX_FILE_BYTES + 1) = 2; unbuffered os.read()
            # MUST consume at most 2 bytes (and strictly <= budget of 8), never 64.
            self.assertLessEqual(consumed["bytes"], 2)
            self.assertLessEqual(consumed["bytes"], 8)
            self.assertEqual(snap["coverage"]["bytes_read"], consumed["bytes"])
            self.assertEqual(snap["coverage"]["outcome_counts"]["changed_during_read"], 1)
            self.assertEqual(snap["status"], "partial")
            InventoryBuilder().add_record(snap)

    def test_empty_cert_file_and_omitted_excluded_entry_are_importable(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            (root / "valid.pem").write_bytes(self.pem)
            (root / "empty.pem").write_bytes(b"")
            snap = discover_local_certificates(root)
            oc = snap["coverage"]["outcome_counts"]
            self.assertEqual(oc["observed"], 1)
            self.assertEqual(oc["invalid_format"], 1)
            self.assertEqual(snap["status"], "partial")
            self.assertEqual(snap["observation_completeness"], "incomplete")
            b1 = InventoryBuilder()
            b1.add_record(snap)
            verify_referential_integrity(b1.build())

        with tempfile.TemporaryDirectory() as d2:
            root2 = Path(d2).resolve()
            (root2 / "note.txt").write_bytes(b"hello")
            with patch("crypto_guard.local_certificates.MAX_SERIALIZED_BYTES", 2048):
                snap_omitted = discover_local_certificates(root2)
            self.assertEqual(snap_omitted["coverage"]["stop_reason"], "output_limit")
            self.assertEqual(snap_omitted["coverage"]["outcome_counts"]["omitted_output_budget"], 1)
            entry = snap_omitted["entries"][0]
            self.assertFalse(entry["candidate_open_attempted"])
            self.assertEqual(entry["bytes_read"], 0)
            self.assertEqual(entry["certificate_parse_attempts"], 0)
            b2 = InventoryBuilder()
            b2.add_record(snap_omitted)
            verify_referential_integrity(b2.build())


if __name__ == "__main__":
    unittest.main()
