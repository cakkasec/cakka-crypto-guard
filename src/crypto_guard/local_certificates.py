"""Bounded, read-only local public certificate directory discovery (Phase 1C-A1).

Supports explicitly selected local directories on POSIX runtimes (Linux and
macOS) using descriptor-relative no-follow traversal. Windows and any runtime
lacking required primitives fail safely before filesystem traversal.

Never searches home directories or system stores, never extracts private keys,
never decrypts containers, and never makes network connections.
"""
from __future__ import annotations

import errno
import json
import os
import re
import secrets
import stat
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization

from . import __version__
from .core import DiscoveryError, certificate_inventory

LOCAL_CERTS_SCHEMA_VERSION = "0.2-local-certificates"

MAX_ENTRIES_EXAMINED = 1000
MAX_CANDIDATE_OPEN_ATTEMPTS = 500
MAX_RECURSIVE_DEPTH = 4
MAX_FILE_BYTES = 1024 * 1024
MAX_TOTAL_BYTES_READ = 32 * 1024 * 1024
MAX_CERTS_PER_BUNDLE = 100
MAX_CERT_PARSE_ATTEMPTS = 500
MAX_CERT_OCCURRENCES = 500
WORK_BUDGET_SECONDS = 30.0
MAX_SERIALIZED_BYTES = 1792 * 1024  # 1,835,008 bytes (< 2 MiB inventory limit)
MAX_RELATIVE_PATH_ESCAPED_BYTES = 512

CANDIDATE_EXTENSIONS = frozenset({".pem", ".crt", ".cer", ".der"})

ENTRY_OUTCOMES = (
    "observed",
    "directory_opened",
    "excluded_extension",
    "excluded_hidden",
    "excluded_symlink_or_reparse",
    "excluded_special_file",
    "excluded_hardlink",
    "excluded_cross_device",
    "excluded_repeated_directory",
    "excluded_nonrecursive",
    "excluded_depth",
    "invalid_format",
    "metadata_unsupported",
    "inaccessible",
    "directory_enumeration_failed",
    "changed_during_read",
    "file_too_large",
    "bundle_too_large",
    "not_attempted_budget",
    "omitted_output_budget",
)
ENTRY_OUTCOMES_SET = frozenset(ENTRY_OUTCOMES)

INTENTIONAL_EXCLUSIONS = frozenset({
    "excluded_extension",
    "excluded_hidden",
    "excluded_symlink_or_reparse",
    "excluded_special_file",
    "excluded_hardlink",
    "excluded_cross_device",
    "excluded_repeated_directory",
    "excluded_nonrecursive",
    "excluded_depth",
})

STOP_REASONS = frozenset({
    "finished",
    "entry_limit",
    "file_limit",
    "byte_limit",
    "certificate_limit",
    "time_limit",
    "output_limit",
    "root_enumeration_error",
})

FIXED_CERT_FINDINGS: dict[str, tuple[str, str]] = {
    "CERT_NOT_YET_VALID": ("high", "Certificate validity has not started."),
    "CERT_EXPIRED": ("high", "Certificate validity has ended."),
    "CERT_EXPIRING": ("medium", "Certificate expires within 30 days."),
    "RSA_SHORT_KEY": ("high", "RSA public key is shorter than 2048 bits; review policy and usage."),
    "LEGACY_CERT_HASH": ("high", "Certificate uses a legacy signature hash; review replacement."),
}

_PEM_BLOCK_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----\r?\n"
    rb"([A-Za-z0-9+/=\r\n]+)"
    rb"-----END CERTIFICATE-----"
)
_OID_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)+$")
_SIG_HASH_RE = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")
_VALID_KEY_FAMILIES = frozenset({"RSA", "EC", "DSA", "Ed25519", "Ed448", "unknown"})
MAX_ROOT_PATH_BYTES = 4096
MAX_ROOT_PATH_COMPONENTS = 32
_OUTPUT_RESERVE_BYTES = 4096


def _detect_supported_platform() -> str:
    if sys.platform == "linux":
        plat = "linux"
    elif sys.platform == "darwin":
        plat = "macos"
    else:
        raise DiscoveryError(
            "Local directory certificate discovery (Phase 1C-A1) is supported on Linux and macOS only."
        )
    required_flags = ("O_RDONLY", "O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK")
    for flag in required_flags:
        if not hasattr(os, flag):
            raise DiscoveryError("Runtime lacks required descriptor-based filesystem protections.")
    if (
        os.open not in os.supports_dir_fd
        or os.stat not in os.supports_dir_fd
        or os.stat not in os.supports_follow_symlinks
        or os.scandir not in os.supports_fd
    ):
        raise DiscoveryError("Runtime lacks required directory-relative filesystem primitives.")
    return plat


def _safe_relative_path(parts: tuple[str, ...]) -> str | None:
    if not parts:
        return None
    for part in parts:
        if (
            not part
            or part in {".", ".."}
            or "/" in part
            or "\\" in part
            or ":" in part
            or "\x00" in part
        ):
            return None
        if any(ord(ch) < 32 or ord(ch) == 127 or 0xD800 <= ord(ch) <= 0xDFFF for ch in part):
            return None
    joined = "/".join(parts)
    try:
        escaped_len = len(json.dumps(joined, ensure_ascii=True).encode("utf-8"))
    except (ValueError, UnicodeEncodeError):
        return None
    if escaped_len > MAX_RELATIVE_PATH_ESCAPED_BYTES:
        return None
    return joined


def tokenize_pem_certificate_bundle(data: bytes) -> list[bytes]:
    """Strictly tokenize ASCII-whitespace-separated PEM CERTIFICATE blocks.

    Rejects unknown labels, headers, private keys, malformed boundaries,
    non-whitespace outside blocks, and bundles exceeding MAX_CERTS_PER_BUNDLE
    before invoking any X.509 parser.
    """
    blocks: list[bytes] = []
    pos = 0
    total = len(data)
    while pos < total:
        # Skip ASCII whitespace only.
        while pos < total and data[pos] in (9, 10, 13, 32):
            pos += 1
        if pos >= total:
            break
        match = _PEM_BLOCK_RE.match(data, pos)
        if not match:
            raise DiscoveryError("Input contains non-certificate or malformed PEM content.")
        if len(blocks) >= MAX_CERTS_PER_BUNDLE:
            raise DiscoveryError("PEM bundle exceeds maximum certificate count.")
        blocks.append(match.group(0))
        pos = match.end()
    if not blocks:
        raise DiscoveryError("No public X.509 certificates found.")
    return blocks


def parse_certificate_bundle(data: bytes) -> list[bytes]:
    """Validate and split a DER certificate or strict public-only PEM bundle.

    Returns a list of raw single-certificate blobs (1 DER or 1..100 PEM blocks).
    Does NOT parse private keys, PKCS#12, or encrypted containers.
    """
    if not data or len(data) > MAX_FILE_BYTES:
        raise DiscoveryError("Empty or oversized certificate file.")
    if b"-----BEGIN" in data:
        return tokenize_pem_certificate_bundle(data)
    return [data]


def _parse_single_cert_blob(blob: bytes, is_pem: bool) -> x509.Certificate:
    try:
        if is_pem:
            return x509.load_pem_x509_certificate(blob)
        cert = x509.load_der_x509_certificate(blob)
        # Reject trailing non-DER bytes after a valid DER certificate.
        canonical = cert.public_bytes(serialization.Encoding.DER)
        if len(blob) != len(canonical):
            raise DiscoveryError("DER certificate contains trailing or non-canonical bytes.")
        return cert
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise DiscoveryError("Invalid or unsupported public certificate.") from None


def _validate_cert_metadata_subset(cert_info: dict[str, Any]) -> bool:
    family = cert_info.get("public_key_family")
    if not isinstance(family, str) or family not in _VALID_KEY_FAMILIES:
        return False
    oid = cert_info.get("signature_algorithm_oid")
    if not isinstance(oid, str) or len(oid) > 128 or not _OID_RE.fullmatch(oid):
        return False
    sig_hash = cert_info.get("signature_hash")
    if sig_hash is not None and (not isinstance(sig_hash, str) or not _SIG_HASH_RE.fullmatch(sig_hash)):
        return False
    bits = cert_info.get("public_key_bits")
    if family in {"Ed25519", "Ed448"}:
        if bits is not None:
            return False
    elif family in {"RSA", "EC", "DSA"}:
        if isinstance(bits, bool) or not isinstance(bits, int) or not 1 <= bits <= 65536:
            return False
    elif bits is not None and (isinstance(bits, bool) or not isinstance(bits, int) or not 1 <= bits <= 65536):
        return False
    expected_pqc = "classical_quantum_vulnerable" if family != "unknown" else "unknown"
    if cert_info.get("pqc_public_key_signal") != expected_pqc:
        return False
    nb = cert_info.get("not_before")
    na = cert_info.get("not_after")
    if not isinstance(nb, str) or not isinstance(na, str):
        return False
    try:
        dt_nb = datetime.fromisoformat(nb)
        dt_na = datetime.fromisoformat(na)
    except ValueError:
        return False
    if dt_nb.tzinfo is None or dt_na.tzinfo is None or dt_na < dt_nb:
        return False
    return True


def _serialize_snapshot(snapshot: dict[str, Any]) -> bytes:
    return (json.dumps(snapshot, indent=2, ensure_ascii=True) + "\n").encode("utf-8")


def _file_identity(st: os.stat_result) -> tuple[int, int, int, int, int, int, int]:
    return (
        st.st_dev,
        st.st_ino,
        stat.S_IFMT(st.st_mode),
        st.st_nlink,
        st.st_size,
        st.st_mtime_ns,
        st.st_ctime_ns,
    )


def _open_dir_flags() -> int:
    return (
        os.O_RDONLY
        | os.O_NOFOLLOW
        | os.O_DIRECTORY
        | getattr(os, "O_CLOEXEC", 0)
    )


def _open_file_flags() -> int:
    return (
        os.O_RDONLY
        | os.O_NOFOLLOW
        | os.O_NONBLOCK
        | getattr(os, "O_CLOEXEC", 0)
    )


def _validate_raw_root_path(directory: str | Path) -> list[str]:
    if isinstance(directory, Path):
        raw_path = os.fspath(directory)
    elif isinstance(directory, str):
        raw_path = directory
    else:
        raise DiscoveryError("Invalid directory path.")
    if not raw_path or "\x00" in raw_path:
        raise DiscoveryError("Invalid directory path.")
    try:
        encoded_len = len(raw_path.encode("utf-8"))
    except UnicodeEncodeError:
        raise DiscoveryError("Invalid directory path encoding.") from None
    if encoded_len > MAX_ROOT_PATH_BYTES:
        raise DiscoveryError("Selected directory path exceeds maximum byte length.")
    if not raw_path.startswith("/"):
        raise DiscoveryError("Selected directory must be an absolute POSIX path.")
    if raw_path.startswith("//"):
        raise DiscoveryError("Ambiguous leading double slash in directory path is not permitted.")
    raw_parts = raw_path.split("/")[1:]
    if raw_parts and raw_parts[-1] == "":
        raw_parts = raw_parts[:-1]
    if len(raw_parts) > MAX_ROOT_PATH_COMPONENTS:
        raise DiscoveryError("Selected directory path exceeds maximum component count.")
    for part in raw_parts:
        if not part or part in {".", ".."}:
            raise DiscoveryError("Directory path must not contain empty, '.' or '..' components.")
    return raw_parts


def _open_root_directory(directory: str | Path) -> tuple[int, os.stat_result]:
    parts = _validate_raw_root_path(directory)
    flags = _open_dir_flags()
    try:
        current_fd = os.open("/", flags)
    except OSError:
        raise DiscoveryError("Could not open selected directory safely.") from None
    try:
        for part in parts:
            try:
                next_fd = os.open(part, flags, dir_fd=current_fd)
            except OSError:
                raise DiscoveryError("Selected directory is inaccessible or crosses a symlink.") from None
            os.close(current_fd)
            current_fd = next_fd
        st = os.fstat(current_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise DiscoveryError("Selected path is not a regular directory.")
        return current_fd, st
    except Exception:
        os.close(current_fd)
        raise


def _empty_outcome_counts() -> dict[str, int]:
    return {k: 0 for k in ENTRY_OUTCOMES}


def discover_local_certificates(
    directory: str | Path,
    *,
    recursive: bool = False,
    include_paths: bool = False,
) -> dict[str, Any]:
    """Discover public X.509 certificate metadata in one local directory (Phase 1C-A1)."""
    platform_name = _detect_supported_platform()
    now = datetime.now(timezone.utc)
    observed_at = now.isoformat()
    scan_id = secrets.token_hex(16)
    deadline = time.monotonic() + WORK_BUDGET_SECONDS

    root_fd, root_st = _open_root_directory(directory)
    root_dev = root_st.st_dev
    visited_dirs: set[tuple[int, int]] = {(root_st.st_dev, root_st.st_ino)}

    entries: list[dict[str, Any]] = []
    outcome_counts = _empty_outcome_counts()
    total_open_attempts = 0
    total_bytes_read = 0
    total_parse_attempts = 0
    total_occurrences = 0
    stop_reason = "finished"
    next_entry_id = 1

    def make_snapshot(cur_status: str, cur_completeness: str, cur_stop: str) -> dict[str, Any]:
        return {
            "schema_version": LOCAL_CERTS_SCHEMA_VERSION,
            "tool_version": __version__,
            "observed_at": observed_at,
            "source": {
                "type": "local_certificate_directory",
                "scan_id": scan_id,
                "platform": platform_name,
            },
            "status": cur_status,
            "observation_completeness": cur_completeness,
            "authenticated": False,
            "scope": {
                "recursive": bool(recursive),
                "include_paths": bool(include_paths),
                "local_confirmed": True,
            },
            "coverage": {
                "stop_reason": cur_stop,
                "entries_examined": len(entries),
                "candidate_open_attempts": total_open_attempts,
                "bytes_read": total_bytes_read,
                "certificate_parse_attempts": total_parse_attempts,
                "certificate_occurrences": total_occurrences,
                "outcome_counts": dict(outcome_counts),
            },
            "entries": entries,
        }

    def set_stop(reason: str) -> None:
        nonlocal stop_reason
        if stop_reason == "finished":
            stop_reason = reason

    def add_entry(entry: dict[str, Any]) -> bool:
        entries.append(entry)
        outcome_counts[entry["outcome"]] += 1
        serialized_len = len(_serialize_snapshot(make_snapshot("partial", "incomplete", "output_limit")))
        if serialized_len + _OUTPUT_RESERVE_BYTES > MAX_SERIALIZED_BYTES:
            entries.pop()
            outcome_counts[entry["outcome"]] -= 1
            minimal = {
                "entry_id": entry["entry_id"],
                "depth": entry["depth"],
                "outcome": "omitted_output_budget",
                "relative_path": None,
                "candidate_open_attempted": entry["candidate_open_attempted"],
                "bytes_read": entry["bytes_read"],
                "certificate_parse_attempts": entry["certificate_parse_attempts"],
                "certificates": [],
            }
            entries.append(minimal)
            outcome_counts["omitted_output_budget"] += 1
            set_stop("output_limit")
            return False
        return True

    def walk_dir(dir_fd: int, rel_prefix: tuple[str, ...], depth: int, dir_entry_ref: dict[str, Any] | None) -> None:
        nonlocal total_open_attempts, total_bytes_read, total_parse_attempts, total_occurrences, next_entry_id
        try:
            scandir_ctx = os.scandir(dir_fd)
        except OSError:
            if dir_entry_ref is None:
                set_stop("root_enumeration_error")
            else:
                outcome_counts[dir_entry_ref["outcome"]] -= 1
                dir_entry_ref["outcome"] = "directory_enumeration_failed"
                outcome_counts["directory_enumeration_failed"] += 1
            return

        with scandir_ctx as it:
            while True:
                if stop_reason != "finished":
                    return
                if time.monotonic() >= deadline:
                    set_stop("time_limit")
                    return
                if len(entries) >= MAX_ENTRIES_EXAMINED:
                    set_stop("entry_limit")
                    return
                try:
                    item = next(it)
                except StopIteration:
                    return
                except OSError:
                    if dir_entry_ref is None:
                        set_stop("root_enumeration_error")
                    else:
                        outcome_counts[dir_entry_ref["outcome"]] -= 1
                        dir_entry_ref["outcome"] = "directory_enumeration_failed"
                        outcome_counts["directory_enumeration_failed"] += 1
                    return
                name = item.name

                entry_id = next_entry_id
                next_entry_id += 1
                rel_parts = rel_prefix + (name,)
                rel_path = _safe_relative_path(rel_parts) if include_paths else None

                if name.startswith("."):
                    add_entry({
                        "entry_id": entry_id,
                        "depth": depth,
                        "outcome": "excluded_hidden",
                        "relative_path": rel_path,
                        "candidate_open_attempted": False,
                        "bytes_read": 0,
                        "certificate_parse_attempts": 0,
                        "certificates": [],
                    })
                    continue

                try:
                    pre_st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                except OSError:
                    add_entry({
                        "entry_id": entry_id,
                        "depth": depth,
                        "outcome": "inaccessible",
                        "relative_path": rel_path,
                        "candidate_open_attempted": False,
                        "bytes_read": 0,
                        "certificate_parse_attempts": 0,
                        "certificates": [],
                    })
                    continue

                if stat.S_ISLNK(pre_st.st_mode):
                    add_entry({
                        "entry_id": entry_id,
                        "depth": depth,
                        "outcome": "excluded_symlink_or_reparse",
                        "relative_path": rel_path,
                        "candidate_open_attempted": False,
                        "bytes_read": 0,
                        "certificate_parse_attempts": 0,
                        "certificates": [],
                    })
                    continue

                if stat.S_ISDIR(pre_st.st_mode):
                    if not recursive:
                        add_entry({
                            "entry_id": entry_id,
                            "depth": depth,
                            "outcome": "excluded_nonrecursive",
                            "relative_path": rel_path,
                            "candidate_open_attempted": False,
                            "bytes_read": 0,
                            "certificate_parse_attempts": 0,
                            "certificates": [],
                        })
                        continue
                    if depth >= MAX_RECURSIVE_DEPTH:
                        add_entry({
                            "entry_id": entry_id,
                            "depth": depth,
                            "outcome": "excluded_depth",
                            "relative_path": rel_path,
                            "candidate_open_attempted": False,
                            "bytes_read": 0,
                            "certificate_parse_attempts": 0,
                            "certificates": [],
                        })
                        continue
                    if pre_st.st_dev != root_dev:
                        add_entry({
                            "entry_id": entry_id,
                            "depth": depth,
                            "outcome": "excluded_cross_device",
                            "relative_path": rel_path,
                            "candidate_open_attempted": False,
                            "bytes_read": 0,
                            "certificate_parse_attempts": 0,
                            "certificates": [],
                        })
                        continue
                    try:
                        sub_fd = os.open(name, _open_dir_flags(), dir_fd=dir_fd)
                    except OSError as exc:
                        outcome = "excluded_symlink_or_reparse" if exc.errno == errno.ELOOP else "inaccessible"
                        add_entry({
                            "entry_id": entry_id,
                            "depth": depth,
                            "outcome": outcome,
                            "relative_path": rel_path,
                            "candidate_open_attempted": False,
                            "bytes_read": 0,
                            "certificate_parse_attempts": 0,
                            "certificates": [],
                        })
                        continue
                    try:
                        sub_st = os.fstat(sub_fd)
                        if not stat.S_ISDIR(sub_st.st_mode) or sub_st.st_ino != pre_st.st_ino or sub_st.st_dev != pre_st.st_dev:
                            add_entry({
                                "entry_id": entry_id,
                                "depth": depth,
                                "outcome": "changed_during_read",
                                "relative_path": rel_path,
                                "candidate_open_attempted": False,
                                "bytes_read": 0,
                                "certificate_parse_attempts": 0,
                                "certificates": [],
                            })
                            continue
                        dir_key = (sub_st.st_dev, sub_st.st_ino)
                        if dir_key in visited_dirs:
                            add_entry({
                                "entry_id": entry_id,
                                "depth": depth,
                                "outcome": "excluded_repeated_directory",
                                "relative_path": rel_path,
                                "candidate_open_attempted": False,
                                "bytes_read": 0,
                                "certificate_parse_attempts": 0,
                                "certificates": [],
                            })
                            continue
                        visited_dirs.add(dir_key)
                        dir_rec = {
                            "entry_id": entry_id,
                            "depth": depth,
                            "outcome": "directory_opened",
                            "relative_path": rel_path,
                            "candidate_open_attempted": False,
                            "bytes_read": 0,
                            "certificate_parse_attempts": 0,
                            "certificates": [],
                        }
                        if not add_entry(dir_rec):
                            return
                        walk_dir(sub_fd, rel_parts, depth + 1, dir_rec)
                    finally:
                        os.close(sub_fd)
                    continue

                if not stat.S_ISREG(pre_st.st_mode):
                    add_entry({
                        "entry_id": entry_id,
                        "depth": depth,
                        "outcome": "excluded_special_file",
                        "relative_path": rel_path,
                        "candidate_open_attempted": False,
                        "bytes_read": 0,
                        "certificate_parse_attempts": 0,
                        "certificates": [],
                    })
                    continue

                if pre_st.st_dev != root_dev:
                    add_entry({
                        "entry_id": entry_id,
                        "depth": depth,
                        "outcome": "excluded_cross_device",
                        "relative_path": rel_path,
                        "candidate_open_attempted": False,
                        "bytes_read": 0,
                        "certificate_parse_attempts": 0,
                        "certificates": [],
                    })
                    continue

                ext = Path(name).suffix.lower()
                if ext not in CANDIDATE_EXTENSIONS:
                    add_entry({
                        "entry_id": entry_id,
                        "depth": depth,
                        "outcome": "excluded_extension",
                        "relative_path": rel_path,
                        "candidate_open_attempted": False,
                        "bytes_read": 0,
                        "certificate_parse_attempts": 0,
                        "certificates": [],
                    })
                    continue

                if pre_st.st_nlink > 1:
                    add_entry({
                        "entry_id": entry_id,
                        "depth": depth,
                        "outcome": "excluded_hardlink",
                        "relative_path": rel_path,
                        "candidate_open_attempted": False,
                        "bytes_read": 0,
                        "certificate_parse_attempts": 0,
                        "certificates": [],
                    })
                    continue

                if total_open_attempts >= MAX_CANDIDATE_OPEN_ATTEMPTS:
                    add_entry({
                        "entry_id": entry_id,
                        "depth": depth,
                        "outcome": "not_attempted_budget",
                        "relative_path": rel_path,
                        "candidate_open_attempted": False,
                        "bytes_read": 0,
                        "certificate_parse_attempts": 0,
                        "certificates": [],
                    })
                    set_stop("file_limit")
                    return

                if pre_st.st_size > MAX_FILE_BYTES:
                    add_entry({
                        "entry_id": entry_id,
                        "depth": depth,
                        "outcome": "file_too_large",
                        "relative_path": rel_path,
                        "candidate_open_attempted": False,
                        "bytes_read": 0,
                        "certificate_parse_attempts": 0,
                        "certificates": [],
                    })
                    continue

                reserve_bytes = min(pre_st.st_size + 1, MAX_FILE_BYTES + 1)
                if total_bytes_read + reserve_bytes > MAX_TOTAL_BYTES_READ:
                    add_entry({
                        "entry_id": entry_id,
                        "depth": depth,
                        "outcome": "not_attempted_budget",
                        "relative_path": rel_path,
                        "candidate_open_attempted": False,
                        "bytes_read": 0,
                        "certificate_parse_attempts": 0,
                        "certificates": [],
                    })
                    set_stop("byte_limit")
                    return

                total_open_attempts += 1
                file_fd: int | None = None
                try:
                    file_fd = os.open(name, _open_file_flags(), dir_fd=dir_fd)
                except OSError as exc:
                    outcome = "excluded_symlink_or_reparse" if exc.errno == errno.ELOOP else "inaccessible"
                    add_entry({
                        "entry_id": entry_id,
                        "depth": depth,
                        "outcome": outcome,
                        "relative_path": rel_path,
                        "candidate_open_attempted": True,
                        "bytes_read": 0,
                        "certificate_parse_attempts": 0,
                        "certificates": [],
                    })
                    continue

                bytes_this_file = 0
                try:
                    st_before = os.fstat(file_fd)
                    if not stat.S_ISREG(st_before.st_mode):
                        add_entry({
                            "entry_id": entry_id,
                            "depth": depth,
                            "outcome": "excluded_special_file",
                            "relative_path": rel_path,
                            "candidate_open_attempted": True,
                            "bytes_read": 0,
                            "certificate_parse_attempts": 0,
                            "certificates": [],
                        })
                        continue
                    if st_before.st_dev != root_dev:
                        add_entry({
                            "entry_id": entry_id,
                            "depth": depth,
                            "outcome": "excluded_cross_device",
                            "relative_path": rel_path,
                            "candidate_open_attempted": True,
                            "bytes_read": 0,
                            "certificate_parse_attempts": 0,
                            "certificates": [],
                        })
                        continue
                    if st_before.st_nlink > 1:
                        add_entry({
                            "entry_id": entry_id,
                            "depth": depth,
                            "outcome": "excluded_hardlink",
                            "relative_path": rel_path,
                            "candidate_open_attempted": True,
                            "bytes_read": 0,
                            "certificate_parse_attempts": 0,
                            "certificates": [],
                        })
                        continue
                    if st_before.st_dev != pre_st.st_dev or st_before.st_ino != pre_st.st_ino:
                        add_entry({
                            "entry_id": entry_id,
                            "depth": depth,
                            "outcome": "changed_during_read",
                            "relative_path": rel_path,
                            "candidate_open_attempted": True,
                            "bytes_read": 0,
                            "certificate_parse_attempts": 0,
                            "certificates": [],
                        })
                        continue
                    if st_before.st_size > MAX_FILE_BYTES:
                        add_entry({
                            "entry_id": entry_id,
                            "depth": depth,
                            "outcome": "file_too_large",
                            "relative_path": rel_path,
                            "candidate_open_attempted": True,
                            "bytes_read": 0,
                            "certificate_parse_attempts": 0,
                            "certificates": [],
                        })
                        continue

                    if time.monotonic() >= deadline:
                        add_entry({
                            "entry_id": entry_id,
                            "depth": depth,
                            "outcome": "not_attempted_budget",
                            "relative_path": rel_path,
                            "candidate_open_attempted": True,
                            "bytes_read": 0,
                            "certificate_parse_attempts": 0,
                            "certificates": [],
                        })
                        set_stop("time_limit")
                        return

                    # Re-validate actual maximum possible read against remaining aggregate budget.
                    read_cap = min(st_before.st_size + 1, MAX_FILE_BYTES + 1)
                    if total_bytes_read + read_cap > MAX_TOTAL_BYTES_READ:
                        add_entry({
                            "entry_id": entry_id,
                            "depth": depth,
                            "outcome": "not_attempted_budget",
                            "relative_path": rel_path,
                            "candidate_open_attempted": True,
                            "bytes_read": 0,
                            "certificate_parse_attempts": 0,
                            "certificates": [],
                        })
                        set_stop("byte_limit")
                        return

                    chunks = bytearray()
                    remaining_file = read_cap
                    while remaining_file > 0:
                        remaining_total = MAX_TOTAL_BYTES_READ - total_bytes_read
                        if remaining_total <= 0:
                            break
                        ask = min(remaining_file, remaining_total)
                        chunk = os.read(file_fd, ask)
                        if not chunk:
                            break
                        chunks.extend(chunk)
                        chunk_len = len(chunk)
                        bytes_this_file += chunk_len
                        total_bytes_read += chunk_len
                        remaining_file -= chunk_len
                    data = bytes(chunks)

                    st_after = os.fstat(file_fd)
                    post_parent_st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                    if (
                        _file_identity(st_before) != _file_identity(st_after)
                        or _file_identity(st_after) != _file_identity(post_parent_st)
                        or bytes_this_file != st_before.st_size
                    ):
                        add_entry({
                            "entry_id": entry_id,
                            "depth": depth,
                            "outcome": "changed_during_read",
                            "relative_path": rel_path,
                            "candidate_open_attempted": True,
                            "bytes_read": bytes_this_file,
                            "certificate_parse_attempts": 0,
                            "certificates": [],
                        })
                        continue
                except OSError:
                    add_entry({
                        "entry_id": entry_id,
                        "depth": depth,
                        "outcome": "changed_during_read",
                        "relative_path": rel_path,
                        "candidate_open_attempted": True,
                        "bytes_read": bytes_this_file,
                        "certificate_parse_attempts": 0,
                        "certificates": [],
                    })
                    continue
                finally:
                    os.close(file_fd)

                if bytes_this_file > MAX_FILE_BYTES:
                    add_entry({
                        "entry_id": entry_id,
                        "depth": depth,
                        "outcome": "file_too_large",
                        "relative_path": rel_path,
                        "candidate_open_attempted": True,
                        "bytes_read": bytes_this_file,
                        "certificate_parse_attempts": 0,
                        "certificates": [],
                    })
                    continue

                if total_bytes_read > MAX_TOTAL_BYTES_READ:
                    add_entry({
                        "entry_id": entry_id,
                        "depth": depth,
                        "outcome": "not_attempted_budget",
                        "relative_path": rel_path,
                        "candidate_open_attempted": True,
                        "bytes_read": bytes_this_file,
                        "certificate_parse_attempts": 0,
                        "certificates": [],
                    })
                    set_stop("byte_limit")
                    return

                is_pem = b"-----BEGIN" in data
                try:
                    blobs = parse_certificate_bundle(data)
                except DiscoveryError as exc:
                    outcome = "bundle_too_large" if "maximum certificate count" in str(exc) else "invalid_format"
                    add_entry({
                        "entry_id": entry_id,
                        "depth": depth,
                        "outcome": outcome,
                        "relative_path": rel_path,
                        "candidate_open_attempted": True,
                        "bytes_read": bytes_this_file,
                        "certificate_parse_attempts": 0,
                        "certificates": [],
                    })
                    continue

                if (
                    total_parse_attempts + len(blobs) > MAX_CERT_PARSE_ATTEMPTS
                    or total_occurrences + len(blobs) > MAX_CERT_OCCURRENCES
                ):
                    add_entry({
                        "entry_id": entry_id,
                        "depth": depth,
                        "outcome": "not_attempted_budget",
                        "relative_path": rel_path,
                        "candidate_open_attempted": True,
                        "bytes_read": bytes_this_file,
                        "certificate_parse_attempts": 0,
                        "certificates": [],
                    })
                    set_stop("certificate_limit")
                    return

                parsed_certs: list[dict[str, Any]] = []
                entry_parses = 0
                entry_outcome = "observed"
                for blob in blobs:
                    if time.monotonic() >= deadline:
                        entry_outcome = "not_attempted_budget"
                        set_stop("time_limit")
                        break
                    entry_parses += 1
                    total_parse_attempts += 1
                    try:
                        cert = _parse_single_cert_blob(blob, is_pem=is_pem)
                        meta = certificate_inventory(cert, now)
                    except DiscoveryError:
                        entry_outcome = "invalid_format"
                        parsed_certs = []
                        break
                    if not _validate_cert_metadata_subset(meta["certificate"]):
                        entry_outcome = "metadata_unsupported"
                        parsed_certs = []
                        break
                    parsed_certs.append({
                        "certificate": meta["certificate"],
                        "findings": meta["findings"],
                    })

                if entry_outcome == "observed":
                    committed = add_entry({
                        "entry_id": entry_id,
                        "depth": depth,
                        "outcome": entry_outcome,
                        "relative_path": rel_path,
                        "candidate_open_attempted": True,
                        "bytes_read": bytes_this_file,
                        "certificate_parse_attempts": entry_parses,
                        "certificates": parsed_certs,
                    })
                    if committed:
                        total_occurrences += len(parsed_certs)
                else:
                    add_entry({
                        "entry_id": entry_id,
                        "depth": depth,
                        "outcome": entry_outcome,
                        "relative_path": rel_path,
                        "candidate_open_attempted": True,
                        "bytes_read": bytes_this_file,
                        "certificate_parse_attempts": entry_parses,
                        "certificates": [],
                    })

    try:
        walk_dir(root_fd, (), 1, None)
    finally:
        os.close(root_fd)

    if stop_reason == "root_enumeration_error" and len(entries) == 0:
        overall_status = "error"
        completeness = "failed"
    elif stop_reason != "finished" or any(
        e["outcome"] not in (INTENTIONAL_EXCLUSIONS | {"observed", "directory_opened"})
        for e in entries
    ):
        overall_status = "partial"
        completeness = "incomplete"
    else:
        overall_status = "observed"
        completeness = "selected_scope_enumerated"

    snapshot = make_snapshot(overall_status, completeness, stop_reason)
    if len(_serialize_snapshot(snapshot)) > MAX_SERIALIZED_BYTES:
        raise DiscoveryError("Serialized local certificate snapshot exceeded safety limit.")
    # Self-validate with the inventory schema validator before emitting.
    from .inventory import validate_snapshot_record
    validate_snapshot_record(snapshot)
    return snapshot
