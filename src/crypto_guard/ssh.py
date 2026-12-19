"""Read-only, unauthenticated SSH-2 transport metadata discovery (Stage 1).

Implements RFC 4253 identification string exchange and SSH_MSG_KEXINIT parsing
using the Python standard library only. Performs no key exchange, no
authentication, no credential handling, no subprocess execution, and no
custom cryptographic primitives.
"""
from __future__ import annotations

import re
import socket
import struct
import time
from datetime import datetime, timezone

from . import __version__
from .core import DiscoveryError, validate_host

CLIENT_ID_STRING = b"SSH-2.0-CakkaCryptoGuard_0.1\r\n"
SSH_RULES_VERSION = "2026.12.2"

# RFC-mandated limits:
MAX_ID_LINE_BYTES = 255          # RFC 4253 §4.2
MAX_ALGORITHM_NAME_BYTES = 64    # RFC 4251 §6

# Project-specific parser and network safety limits:
MAX_PRE_BANNER_LINES = 8
MAX_SSH_PACKET_BYTES = 65536     # Exceeds RFC 4253 §6.1 minimum of 35000 bytes
MAX_NAME_LIST_BYTES = 16384
MAX_ALGORITHMS_PER_LIST = 256
MAX_CONNECT_ATTEMPTS = 4

MIN_TIMEOUT_SECONDS = 0.5
MAX_TIMEOUT_SECONDS = 30.0
DEFAULT_TIMEOUT_SECONDS = 5.0
DEFAULT_SSH_PORT = 22

SSH_MSG_DISCONNECT = 1
SSH_MSG_KEXINIT = 20

_ID_LINE_RE = re.compile(
    r"^SSH-([0-9]+\.[0-9]+)-([^\s]+)(?: (.*))?$"
)
_ALGO_NAME_RE = re.compile(r"^[A-Za-z0-9._+@=-]+$")

# Recognised pseudo-algorithms / protocol extension indicators sent inside the
# kex_algorithms name-list. These are protocol signals, NOT cryptographic
# key-exchange algorithms.
KNOWN_PROTOCOL_EXTENSIONS: dict[str, dict[str, str]] = {
    "ext-info-s": {
        "purpose": "RFC 8308 server extension negotiation indicator",
        "reference": "RFC 8308",
    },
    "ext-info-c": {
        "purpose": "RFC 8308 client extension negotiation indicator",
        "reference": "RFC 8308",
    },
    "kex-strict-s-v00@openssh.com": {
        "purpose": "OpenSSH strict KEX server indicator (Terrapin mitigation signal)",
        "reference": "OpenSSH strict-kex / CVE-2023-48795",
    },
    "kex-strict-c-v00@openssh.com": {
        "purpose": "OpenSSH strict KEX client indicator (Terrapin mitigation signal)",
        "reference": "OpenSSH strict-kex / CVE-2023-48795",
    },
}

# Source-backed algorithm classifications for Stage 1 advertised lists.
# Algorithms not present here MUST remain classified as "unknown".
# References distinguish standards requirements, deprecated standards,
# confirmed weaknesses, and Cakka Security recommended policy.
KEX_CLASSIFICATIONS: dict[str, dict[str, str]] = {
    # Hybrid post-quantum KEX (classical + PQ, RFC 10042 / FIPS 203)
    "mlkem768x25519-sha256": {
        "status": "recommended_hybrid_pqc",
        "pqc_signal": "hybrid_pqc",
        "reference": "RFC 10042 / FIPS 203",
    },
    "mlkem768nistp256-sha256": {
        "status": "recommended_hybrid_pqc",
        "pqc_signal": "hybrid_pqc",
        "reference": "RFC 10042 / FIPS 203",
    },
    "mlkem1024nistp384-sha384": {
        "status": "recommended_hybrid_pqc",
        "pqc_signal": "hybrid_pqc",
        "reference": "RFC 10042 / FIPS 203",
    },
    "sntrup761x25519-sha512": {
        "status": "acceptable_hybrid_pqc",
        "pqc_signal": "hybrid_pqc",
        "reference": "OpenSSH hybrid KEX (non-FIPS 203 PQ component)",
    },
    "sntrup761x25519-sha512@openssh.com": {
        "status": "acceptable_hybrid_pqc",
        "pqc_signal": "hybrid_pqc",
        "reference": "OpenSSH hybrid KEX (non-FIPS 203 PQ component)",
    },
    # Modern classical KEX (RFC 9142)
    "curve25519-sha256": {
        "status": "acceptable_classical",
        "pqc_signal": "classical_quantum_vulnerable",
        "reference": "RFC 9142 / RFC 8731",
    },
    "curve25519-sha256@libssh.org": {
        "status": "acceptable_classical",
        "pqc_signal": "classical_quantum_vulnerable",
        "reference": "RFC 8731",
    },
    "curve448-sha512": {
        "status": "acceptable_classical",
        "pqc_signal": "classical_quantum_vulnerable",
        "reference": "RFC 8731",
    },
    "ecdh-sha2-nistp256": {
        "status": "acceptable_classical",
        "pqc_signal": "classical_quantum_vulnerable",
        "reference": "RFC 9142 / RFC 5656",
    },
    "ecdh-sha2-nistp384": {
        "status": "acceptable_classical",
        "pqc_signal": "classical_quantum_vulnerable",
        "reference": "RFC 9142 / RFC 5656",
    },
    "ecdh-sha2-nistp521": {
        "status": "acceptable_classical",
        "pqc_signal": "classical_quantum_vulnerable",
        "reference": "RFC 9142 / RFC 5656",
    },
    "diffie-hellman-group14-sha256": {
        "status": "acceptable_classical",
        "pqc_signal": "classical_quantum_vulnerable",
        "reference": "RFC 9142 / RFC 8268",
    },
    "diffie-hellman-group15-sha512": {
        "status": "acceptable_classical",
        "pqc_signal": "classical_quantum_vulnerable",
        "reference": "RFC 8268",
    },
    "diffie-hellman-group16-sha512": {
        "status": "acceptable_classical",
        "pqc_signal": "classical_quantum_vulnerable",
        "reference": "RFC 9142 / RFC 8268",
    },
    "diffie-hellman-group18-sha512": {
        "status": "acceptable_classical",
        "pqc_signal": "classical_quantum_vulnerable",
        "reference": "RFC 9142 / RFC 8268",
    },
    "diffie-hellman-group-exchange-sha256": {
        "status": "acceptable_classical",
        "pqc_signal": "classical_quantum_vulnerable",
        "reference": "RFC 9142 / RFC 4419",
    },
    # Deprecated / weak classical KEX (RFC 9142 SHOULD NOT / MUST NOT)
    "diffie-hellman-group1-sha1": {
        "status": "weak_deprecated",
        "pqc_signal": "classical_quantum_vulnerable",
        "reference": "RFC 9142 §3.1 (MUST NOT)",
    },
    "diffie-hellman-group14-sha1": {
        "status": "legacy_deprecated",
        "pqc_signal": "classical_quantum_vulnerable",
        "reference": "RFC 9142 §3.1 (SHOULD NOT)",
    },
    "diffie-hellman-group-exchange-sha1": {
        "status": "legacy_deprecated",
        "pqc_signal": "classical_quantum_vulnerable",
        "reference": "RFC 9142 §3.1 (SHOULD NOT)",
    },
}

HOST_KEY_CLASSIFICATIONS: dict[str, dict[str, str]] = {
    "ssh-ed25519": {
        "status": "acceptable_classical",
        "pqc_signal": "classical_quantum_vulnerable",
        "reference": "RFC 8709",
    },
    "ssh-ed448": {
        "status": "acceptable_classical",
        "pqc_signal": "classical_quantum_vulnerable",
        "reference": "RFC 8709",
    },
    "rsa-sha2-256": {
        "status": "acceptable_classical",
        "pqc_signal": "classical_quantum_vulnerable",
        "reference": "RFC 8332",
        "note": "Signature algorithm name only; does not verify RSA host key size or key strength.",
    },
    "rsa-sha2-512": {
        "status": "acceptable_classical",
        "pqc_signal": "classical_quantum_vulnerable",
        "reference": "RFC 8332",
        "note": "Signature algorithm name only; does not verify RSA host key size or key strength.",
    },
    "ecdsa-sha2-nistp256": {
        "status": "acceptable_classical",
        "pqc_signal": "classical_quantum_vulnerable",
        "reference": "RFC 5656",
    },
    "ecdsa-sha2-nistp384": {
        "status": "acceptable_classical",
        "pqc_signal": "classical_quantum_vulnerable",
        "reference": "RFC 5656",
    },
    "ecdsa-sha2-nistp521": {
        "status": "acceptable_classical",
        "pqc_signal": "classical_quantum_vulnerable",
        "reference": "RFC 5656",
    },
    "ssh-rsa": {
        "status": "legacy_deprecated",
        "pqc_signal": "classical_quantum_vulnerable",
        "reference": "RFC 8332 / NIST SP 800-131A Rev. 2 (SHA-1 signature deprecation)",
        "note": "Signature algorithm name only; does not verify RSA host key size or key strength.",
    },
    "ssh-dss": {
        "status": "weak_deprecated",
        "pqc_signal": "classical_quantum_vulnerable",
        "reference": "RFC 9142 / NIST SP 800-131A Rev. 2 / OpenSSH DSA deprecation",
    },
}

ENCRYPTION_CLASSIFICATIONS: dict[str, dict[str, str]] = {
    "chacha20-poly1305@openssh.com": {
        "status": "recommended",
        "reference": "OpenSSH AEAD / Cakka Security policy",
    },
    "aes256-gcm@openssh.com": {
        "status": "recommended",
        "reference": "RFC 5647 / OpenSSH AEAD / Cakka Security policy",
    },
    "aes128-gcm@openssh.com": {
        "status": "recommended",
        "reference": "RFC 5647 / OpenSSH AEAD / Cakka Security policy",
    },
    "aes256-ctr": {"status": "acceptable_classical", "reference": "RFC 4344"},
    "aes192-ctr": {"status": "acceptable_classical", "reference": "RFC 4344"},
    "aes128-ctr": {"status": "acceptable_classical", "reference": "RFC 4344"},
    "aes256-cbc": {
        "status": "legacy_cbc",
        "reference": "RFC 4253 / Cakka Security policy (prefer AEAD or CTR+EtM)",
    },
    "aes192-cbc": {
        "status": "legacy_cbc",
        "reference": "RFC 4253 / Cakka Security policy (prefer AEAD or CTR+EtM)",
    },
    "aes128-cbc": {
        "status": "legacy_cbc",
        "reference": "RFC 4253 / Cakka Security policy (prefer AEAD or CTR+EtM)",
    },
    "3des-cbc": {
        "status": "weak_deprecated",
        "reference": "Sweet32 (CVE-2016-2183, 64-bit block) / OpenSSH deprecation",
    },
    "blowfish-cbc": {
        "status": "weak_deprecated",
        "reference": "Sweet32 (CVE-2016-2183, 64-bit block) / OpenSSH deprecation",
    },
    "cast128-cbc": {
        "status": "weak_deprecated",
        "reference": "Sweet32 (CVE-2016-2183, 64-bit block) / OpenSSH deprecation",
    },
    "arcfour": {
        "status": "weak_deprecated",
        "reference": "RFC 8758 (deprecating RC4 in SSH)",
    },
    "arcfour128": {
        "status": "weak_deprecated",
        "reference": "RFC 8758 (deprecating RC4 in SSH)",
    },
    "arcfour256": {
        "status": "weak_deprecated",
        "reference": "RFC 8758 (deprecating RC4 in SSH)",
    },
    "none": {
        "status": "weak_deprecated",
        "reference": "RFC 4253 (unencrypted transport)",
    },
}

MAC_CLASSIFICATIONS: dict[str, dict[str, str]] = {
    "hmac-sha2-256-etm@openssh.com": {
        "status": "recommended",
        "reference": "RFC 6668 / OpenSSH EtM / Cakka Security policy",
    },
    "hmac-sha2-512-etm@openssh.com": {
        "status": "recommended",
        "reference": "RFC 6668 / OpenSSH EtM / Cakka Security policy",
    },
    "umac-128-etm@openssh.com": {
        "status": "recommended",
        "reference": "OpenSSH EtM / Cakka Security policy",
    },
    "hmac-sha2-256": {"status": "acceptable_classical", "reference": "RFC 6668"},
    "hmac-sha2-512": {"status": "acceptable_classical", "reference": "RFC 6668"},
    "umac-128@openssh.com": {"status": "acceptable_classical", "reference": "OpenSSH"},
    # Conservative migration policy: SHA-1 collision attacks do NOT represent a
    # demonstrated break of HMAC-SHA1, so this is classified as policy-driven
    # migration rather than a confirmed cryptographic break.
    "hmac-sha1": {
        "status": "legacy_migration_recommended",
        "reference": "Cakka Security policy / RFC 6668 (no demonstrated break of HMAC-SHA1 itself)",
    },
    "hmac-sha1-etm@openssh.com": {
        "status": "legacy_migration_recommended",
        "reference": "Cakka Security policy / RFC 6668 (no demonstrated break of HMAC-SHA1 itself)",
    },
    "hmac-sha1-96": {
        "status": "weak_deprecated",
        "reference": "RFC 6668 / OpenSSH deprecation (96-bit truncated SHA-1 MAC)",
    },
    "hmac-sha1-96-etm@openssh.com": {
        "status": "weak_deprecated",
        "reference": "RFC 6668 / OpenSSH deprecation (96-bit truncated SHA-1 MAC)",
    },
    "hmac-md5": {
        "status": "weak_deprecated",
        "reference": "RFC 6151 / OpenSSH deprecation (MD5/HMAC-MD5)",
    },
    "hmac-md5-96": {
        "status": "weak_deprecated",
        "reference": "RFC 6151 / OpenSSH deprecation (96-bit truncated MD5 MAC)",
    },
    "hmac-md5-etm@openssh.com": {
        "status": "weak_deprecated",
        "reference": "RFC 6151 / OpenSSH deprecation (MD5/HMAC-MD5)",
    },
    "hmac-md5-96-etm@openssh.com": {
        "status": "weak_deprecated",
        "reference": "RFC 6151 / OpenSSH deprecation (96-bit truncated MD5 MAC)",
    },
    "umac-64@openssh.com": {
        "status": "legacy_migration_recommended",
        "reference": "Cakka Security policy (64-bit MAC tag; prefer 128-bit or SHA-2 EtM)",
    },
    "umac-64-etm@openssh.com": {
        "status": "legacy_migration_recommended",
        "reference": "Cakka Security policy (64-bit MAC tag; prefer 128-bit or SHA-2 EtM)",
    },
    "none": {
        "status": "weak_deprecated",
        "reference": "RFC 4253 (no integrity protection)",
    },
}

COMPRESSION_CLASSIFICATIONS: dict[str, dict[str, str]] = {
    "none": {"status": "recommended", "reference": "RFC 4253 / Cakka Security policy"},
    "zlib@openssh.com": {
        "status": "acceptable_classical",
        "reference": "OpenSSH delayed compression",
    },
    "zlib": {
        "status": "legacy_migration_recommended",
        "reference": "Cakka Security policy (pre-auth compression surface; prefer none or zlib@openssh.com)",
    },
}

_MANDATORY_KEXINIT_LISTS = (
    "kex_algorithms",
    "server_host_key_algorithms",
    "encryption_algorithms_client_to_server",
    "encryption_algorithms_server_to_client",
    "mac_algorithms_client_to_server",
    "mac_algorithms_server_to_client",
    "compression_algorithms_client_to_server",
    "compression_algorithms_server_to_client",
)


def validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise DiscoveryError("Port must be between 1 and 65535.")
    return port


def validate_timeout(timeout: float) -> float:
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or timeout != timeout  # NaN
        or not MIN_TIMEOUT_SECONDS <= float(timeout) <= MAX_TIMEOUT_SECONDS
    ):
        raise DiscoveryError(
            f"Timeout must be between {MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS} seconds."
        )
    return float(timeout)


def _remaining_timeout(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Observation deadline exceeded.")
    return remaining


def _connect_with_deadline(
    host: str, port: int, deadline: float, max_attempts: int = MAX_CONNECT_ATTEMPTS
) -> tuple[socket.socket, str]:
    """Connect using a single shared monotonic deadline across resolved addresses.

    Note: OS DNS resolution (socket.getaddrinfo) cannot be bounded reliably by
    a Python socket timeout and may block longer than the requested deadline.
    """
    try:
        addrinfo = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        raise DiscoveryError("SSH connection failed; no observation recorded.") from None

    last_error: OSError | TimeoutError | None = None
    for family, socktype, proto, _canonname, sockaddr in addrinfo[:max_attempts]:
        try:
            remaining = _remaining_timeout(deadline)
        except TimeoutError as exc:
            last_error = exc
            break
        sock: socket.socket | None = None
        try:
            sock = socket.socket(family, socktype, proto)
            sock.settimeout(remaining)
            sock.connect(sockaddr)
            peer = sock.getpeername()
            peer_ip = str(peer[0]) if peer else str(sockaddr[0])
            return sock, peer_ip
        except OSError as exc:
            last_error = exc
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    if last_error is not None:
        raise DiscoveryError("SSH connection failed; no observation recorded.") from None
    raise DiscoveryError("SSH connection failed; no observation recorded.")


def _recv_exact(sock: socket.socket, count: int, deadline: float) -> bytes:
    if count < 0 or count > MAX_SSH_PACKET_BYTES + 4:
        raise DiscoveryError("SSH packet read exceeded safety bound.")
    chunks = bytearray()
    while len(chunks) < count:
        sock.settimeout(_remaining_timeout(deadline))
        chunk = sock.recv(count - len(chunks))
        if not chunk:
            raise EOFError("Peer closed connection before completing SSH message.")
        chunks.extend(chunk)
    return bytes(chunks)


def _recv_line(sock: socket.socket, deadline: float, max_bytes: int = MAX_ID_LINE_BYTES) -> bytes:
    buf = bytearray()
    while len(buf) < max_bytes:
        sock.settimeout(_remaining_timeout(deadline))
        byte = sock.recv(1)
        if not byte:
            raise EOFError("Peer closed connection during SSH identification.")
        buf.extend(byte)
        if byte == b"\n":
            return bytes(buf)
    raise DiscoveryError("SSH identification line exceeded RFC 4253 length limit.")


def parse_identification_line(raw_line: bytes) -> dict[str, str | None]:
    """Parse a single RFC 4253 §4.2 SSH identification string."""
    if not raw_line or len(raw_line) > MAX_ID_LINE_BYTES:
        raise DiscoveryError("Invalid or oversized SSH identification string.")
    if not raw_line.endswith(b"\n"):
        raise DiscoveryError("SSH identification string is missing line terminator.")
    body = raw_line[:-2] if raw_line.endswith(b"\r\n") else raw_line[:-1]
    if any(b < 32 or b > 126 for b in body):
        raise DiscoveryError("SSH identification string contains invalid characters.")
    text = body.decode("ascii")
    match = _ID_LINE_RE.fullmatch(text)
    if not match:
        raise DiscoveryError("Malformed SSH identification string.")
    proto_version, software_version, comments = match.groups()
    return {
        "protocol_version": proto_version,
        "software_version": software_version,
        "comments": comments,
        "raw_sanitized": text,
    }


def read_server_identification(
    sock: socket.socket, deadline: float
) -> tuple[dict[str, str | None], int]:
    """Read optional RFC 4253 pre-banner lines followed by the SSH ID string."""
    pre_banner_count = 0
    for _ in range(MAX_PRE_BANNER_LINES + 1):
        line = _recv_line(sock, deadline)
        if line.startswith(b"SSH-"):
            return parse_identification_line(line), pre_banner_count
        if pre_banner_count >= MAX_PRE_BANNER_LINES:
            raise DiscoveryError("Exceeded maximum pre-banner lines before SSH identification.")
        pre_banner_count += 1
    raise DiscoveryError("Did not receive SSH identification string.")


def read_ssh_packet(sock: socket.socket, deadline: float) -> tuple[int, bytes]:
    """Read and validate one unencrypted RFC 4253 §6 binary packet."""
    header = _recv_exact(sock, 4, deadline)
    (packet_length,) = struct.unpack(">I", header)
    if packet_length < 6 or packet_length > MAX_SSH_PACKET_BYTES:
        raise DiscoveryError("SSH packet length outside safe RFC 4253 bounds.")
    if (4 + packet_length) % 8 != 0:
        raise DiscoveryError("SSH packet length violates RFC 4253 alignment.")
    body = _recv_exact(sock, packet_length, deadline)
    padding_length = body[0]
    if padding_length < 4 or padding_length >= packet_length - 1:
        raise DiscoveryError("SSH packet padding length is invalid.")
    payload_end = packet_length - padding_length
    payload = body[1:payload_end]
    if not payload:
        raise DiscoveryError("SSH packet payload is empty.")
    return payload[0], payload


def _parse_name_list(payload: bytes, offset: int) -> tuple[list[str], int]:
    if offset + 4 > len(payload):
        raise DiscoveryError("Truncated SSH name-list length.")
    (length,) = struct.unpack_from(">I", payload, offset)
    offset += 4
    if length > MAX_NAME_LIST_BYTES or offset + length > len(payload):
        raise DiscoveryError("Oversized or truncated SSH name-list.")
    if length == 0:
        return [], offset
    raw = payload[offset : offset + length]
    offset += length
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise DiscoveryError("Non-ASCII data in SSH algorithm name-list.") from None
    items = text.split(",")
    if len(items) > MAX_ALGORITHMS_PER_LIST:
        raise DiscoveryError("Too many algorithms in SSH name-list.")
    for item in items:
        if (
            not item
            or len(item) > MAX_ALGORITHM_NAME_BYTES
            or not _ALGO_NAME_RE.fullmatch(item)
        ):
            raise DiscoveryError("Malformed entry in SSH algorithm name-list.")
    return items, offset


def parse_kexinit(payload: bytes) -> dict:
    """Parse an RFC 4253 §7.1 SSH_MSG_KEXINIT payload.

    Enforces RFC 4253 non-empty mandatory algorithm lists, allows empty language
    lists, enforces RFC 4251 §6 64-character identifier limit, and separates
    known protocol extension indicators from cryptographic KEX algorithms.
    """
    if len(payload) < 1 + 16 + 40 + 1 + 4:
        raise DiscoveryError("Truncated SSH_MSG_KEXINIT payload.")
    if payload[0] != SSH_MSG_KEXINIT:
        raise DiscoveryError("Unexpected SSH message type; expected SSH_MSG_KEXINIT.")
    # Bytes 1..16 are the random cookie; parsed over and intentionally not retained.
    offset = 17
    field_names = _MANDATORY_KEXINIT_LISTS + (
        "languages_client_to_server",
        "languages_server_to_client",
    )
    parsed: dict[str, list[str]] = {}
    for name in field_names:
        values, offset = _parse_name_list(payload, offset)
        if name in _MANDATORY_KEXINIT_LISTS and not values:
            raise DiscoveryError(f"Mandatory SSH_MSG_KEXINIT list '{name}' is empty.")
        parsed[name] = values
    if offset + 5 != len(payload):
        raise DiscoveryError("Malformed trailing bytes in SSH_MSG_KEXINIT payload.")
    first_kex_packet_follows = payload[offset] != 0
    (reserved,) = struct.unpack_from(">I", payload, offset + 1)
    if reserved != 0:
        raise DiscoveryError("Non-zero reserved field in SSH_MSG_KEXINIT payload.")

    raw_kex = parsed.pop("kex_algorithms")
    kex_algorithms: list[str] = []
    protocol_extensions: list[dict[str, str]] = []
    for entry in raw_kex:
        if entry in KNOWN_PROTOCOL_EXTENSIONS:
            meta = KNOWN_PROTOCOL_EXTENSIONS[entry]
            protocol_extensions.append(
                {
                    "indicator": entry,
                    "source_list": "kex_algorithms",
                    "purpose": meta["purpose"],
                    "reference": meta["reference"],
                }
            )
        else:
            kex_algorithms.append(entry)

    if not kex_algorithms:
        raise DiscoveryError(
            "kex_algorithms contains only protocol extension indicators and no KEX algorithm."
        )

    return {
        "advertised_algorithms": {
            "kex_algorithms": kex_algorithms,
            "server_host_key_algorithms": parsed["server_host_key_algorithms"],
            "encryption_algorithms_client_to_server": parsed[
                "encryption_algorithms_client_to_server"
            ],
            "encryption_algorithms_server_to_client": parsed[
                "encryption_algorithms_server_to_client"
            ],
            "mac_algorithms_client_to_server": parsed["mac_algorithms_client_to_server"],
            "mac_algorithms_server_to_client": parsed["mac_algorithms_server_to_client"],
            "compression_algorithms_client_to_server": parsed[
                "compression_algorithms_client_to_server"
            ],
            "compression_algorithms_server_to_client": parsed[
                "compression_algorithms_server_to_client"
            ],
        },
        "languages_client_to_server": parsed["languages_client_to_server"],
        "languages_server_to_client": parsed["languages_server_to_client"],
        "protocol_extensions": protocol_extensions,
        "first_kex_packet_follows": first_kex_packet_follows,
    }


def _classify_list(names: list[str], table: dict[str, dict[str, str]]) -> dict[str, list[str]]:
    classified: dict[str, list[str]] = {}
    for name in names:
        status = table.get(name, {}).get("status", "unknown")
        classified.setdefault(status, []).append(name)
    return classified


def assess_ssh_observation(
    protocol_version: str,
    kexinit: dict | None,
) -> tuple[list[dict], dict]:
    """Produce versioned, source-backed findings and classifications.

    Distinguishes standards requirements, deprecated standards, confirmed
    weaknesses, Cakka Security policy recommendations, post-quantum migration
    considerations, and neutral protocol extension signals.
    """
    findings: list[dict] = []

    def add(
        rule_id: str,
        category: str,
        reference_basis: str,
        severity: str,
        confidence: str,
        detail: str,
        evidence: list[str] | str,
        reference: str,
    ) -> None:
        findings.append(
            {
                "rule_id": rule_id,
                "rules_version": SSH_RULES_VERSION,
                "category": category,
                "reference_basis": reference_basis,
                "severity": severity,
                "confidence": confidence,
                "detail": detail,
                "evidence": evidence,
                "reference": reference,
            }
        )

    if protocol_version.startswith("1.") and protocol_version != "1.99":
        add(
            "SSH_PROTOCOL_V1",
            "protocol_version",
            "deprecated_standard",
            "high",
            "observed",
            "Peer advertised SSH-1.x protocol version only, which is deprecated and insecure.",
            protocol_version,
            "RFC 4253 / historic SSH-1 deprecation",
        )
    elif protocol_version == "1.99":
        add(
            "SSH_PROTOCOL_199_COMPAT",
            "protocol_version",
            "standards_requirement",
            "medium",
            "observed",
            "Peer advertised SSH-1.99 compatibility mode; confirm SSH-1.x is disabled.",
            protocol_version,
            "RFC 4253 §4.2",
        )
    elif protocol_version != "2.0":
        add(
            "SSH_PROTOCOL_UNSUPPORTED_VERSION",
            "protocol_version",
            "standards_requirement",
            "info",
            "observed",
            "Peer advertised an unsupported or unknown SSH protocol version; SSH-2 KEXINIT was not attempted.",
            protocol_version,
            "RFC 4253 §4.2",
        )

    if kexinit is None:
        return findings, {
            "rules_version": SSH_RULES_VERSION,
            "algorithm_classifications": None,
            "pqc_kex_signal": "unknown",
        }

    algos = kexinit["advertised_algorithms"]
    extensions = [e["indicator"] for e in kexinit["protocol_extensions"]]

    kex_classes = _classify_list(algos["kex_algorithms"], KEX_CLASSIFICATIONS)
    host_key_classes = _classify_list(
        algos["server_host_key_algorithms"], HOST_KEY_CLASSIFICATIONS
    )
    enc_all = sorted(
        set(algos["encryption_algorithms_client_to_server"])
        | set(algos["encryption_algorithms_server_to_client"])
    )
    enc_classes = _classify_list(enc_all, ENCRYPTION_CLASSIFICATIONS)
    mac_all = sorted(
        set(algos["mac_algorithms_client_to_server"])
        | set(algos["mac_algorithms_server_to_client"])
    )
    mac_classes = _classify_list(mac_all, MAC_CLASSIFICATIONS)
    comp_all = sorted(
        set(algos["compression_algorithms_client_to_server"])
        | set(algos["compression_algorithms_server_to_client"])
    )
    comp_classes = _classify_list(comp_all, COMPRESSION_CLASSIFICATIONS)

    # Current weaknesses / deprecated standards (advertised only).
    if kex_classes.get("weak_deprecated"):
        add(
            "SSH_ADV_WEAK_KEX",
            "current_weakness",
            "standards_requirement",
            "high",
            "advertised",
            "Peer advertised prohibited key exchange algorithm(s); negotiation was not attempted.",
            kex_classes["weak_deprecated"],
            "RFC 9142 §3.1 (MUST NOT)",
        )
    if kex_classes.get("legacy_deprecated"):
        add(
            "SSH_ADV_LEGACY_KEX",
            "current_weakness",
            "deprecated_standard",
            "medium",
            "advertised",
            "Peer advertised deprecated SHA-1 key exchange algorithm(s); review replacement per RFC 9142.",
            kex_classes["legacy_deprecated"],
            "RFC 9142 §3.1 (SHOULD NOT)",
        )

    if host_key_classes.get("weak_deprecated"):
        add(
            "SSH_ADV_WEAK_HOST_KEY_ALG",
            "current_weakness",
            "deprecated_standard",
            "high",
            "advertised",
            "Peer advertised deprecated host key algorithm(s) (e.g., ssh-dss); actual host key sizes were not probed.",
            host_key_classes["weak_deprecated"],
            "RFC 9142 / NIST SP 800-131A Rev. 2 / OpenSSH DSA deprecation",
        )
    if host_key_classes.get("legacy_deprecated"):
        add(
            "SSH_ADV_LEGACY_HOST_KEY_ALG",
            "current_weakness",
            "deprecated_standard",
            "medium",
            "advertised",
            "Peer advertised legacy SHA-1 host key signature algorithm(s) (ssh-rsa); signature algorithm name does not verify actual RSA host key size or key strength.",
            host_key_classes["legacy_deprecated"],
            "RFC 8332 / NIST SP 800-131A Rev. 2 (SHA-1 signature deprecation)",
        )

    if enc_classes.get("weak_deprecated"):
        add(
            "SSH_ADV_WEAK_CIPHER",
            "current_weakness",
            "confirmed_weakness",
            "high",
            "advertised",
            "Peer advertised weak or deprecated encryption algorithm(s); negotiation was not attempted.",
            enc_classes["weak_deprecated"],
            "RFC 8758 (RC4) / Sweet32 CVE-2016-2183 (64-bit block CBC) / RFC 4253 (none)",
        )
    if enc_classes.get("legacy_cbc"):
        add(
            "SSH_ADV_LEGACY_CBC_CIPHER",
            "policy_recommendation",
            "cakka_security_policy",
            "low",
            "advertised",
            "Peer advertised legacy CBC encryption mode(s); Cakka Security policy recommends preferring AEAD or CTR+EtM modes.",
            enc_classes["legacy_cbc"],
            "RFC 4253 / RFC 4344 / Cakka Security policy",
        )

    if mac_classes.get("weak_deprecated"):
        add(
            "SSH_ADV_WEAK_MAC",
            "current_weakness",
            "deprecated_standard",
            "high",
            "advertised",
            "Peer advertised deprecated MD5, truncated 96-bit SHA-1, or null MAC algorithm(s); negotiation was not attempted.",
            mac_classes["weak_deprecated"],
            "RFC 6151 (MD5/HMAC-MD5) / RFC 6668 / OpenSSH deprecation / RFC 4253 (none)",
        )
    if mac_classes.get("legacy_migration_recommended"):
        add(
            "SSH_ADV_LEGACY_MAC_POLICY",
            "policy_recommendation",
            "cakka_security_policy",
            "medium",
            "advertised",
            "Peer advertised HMAC-SHA1 or 64-bit UMAC algorithm(s). SHA-1 collision attacks do not represent a demonstrated break of HMAC-SHA1 itself; conservative migration to SHA-2 EtM is recommended under Cakka Security policy.",
            mac_classes["legacy_migration_recommended"],
            "Cakka Security policy / RFC 6668",
        )

    if comp_classes.get("legacy_migration_recommended"):
        add(
            "SSH_ADV_PREAUTH_COMPRESSION",
            "policy_recommendation",
            "cakka_security_policy",
            "low",
            "advertised",
            "Peer advertised non-delayed zlib compression; Cakka Security policy recommends none or zlib@openssh.com.",
            comp_classes["legacy_migration_recommended"],
            "RFC 4253 / OpenSSH delayed compression / Cakka Security policy",
        )

    # Protocol extension signals (explicitly NOT cryptographic algorithms).
    if "kex-strict-s-v00@openssh.com" in extensions:
        add(
            "SSH_EXT_STRICT_KEX_PRESENT",
            "protocol_signal",
            "protocol_signal",
            "info",
            "advertised",
            (
                "Peer advertised kex-strict-s-v00@openssh.com. This is a mitigation "
                "indicator only and does not verify that a connection is fully protected "
                "against Terrapin or downgrade attacks."
            ),
            "kex-strict-s-v00@openssh.com",
            "OpenSSH strict-kex / CVE-2023-48795",
        )
    else:
        add(
            "SSH_EXT_STRICT_KEX_ABSENT",
            "protocol_signal",
            "protocol_signal",
            "info",
            "advertised",
            (
                "Peer did not advertise kex-strict-s-v00@openssh.com. Absence alone "
                "does not establish Terrapin exploitability (which depends on negotiated "
                "cipher/MAC modes and client behavior)."
            ),
            "kex-strict-s-v00@openssh.com",
            "OpenSSH strict-kex / CVE-2023-48795",
        )

    if "ext-info-s" in extensions:
        add(
            "SSH_EXT_INFO_PRESENT",
            "protocol_signal",
            "protocol_signal",
            "info",
            "advertised",
            "Peer advertised RFC 8308 ext-info-s extension negotiation indicator.",
            "ext-info-s",
            "RFC 8308",
        )

    # Post-quantum migration considerations (distinct from current weaknesses).
    hybrid_kex = (
        kex_classes.get("recommended_hybrid_pqc", [])
        + kex_classes.get("acceptable_hybrid_pqc", [])
    )
    classical_kex = (
        kex_classes.get("acceptable_classical", [])
        + kex_classes.get("legacy_deprecated", [])
        + kex_classes.get("weak_deprecated", [])
    )
    unknown_kex = kex_classes.get("unknown", [])

    if hybrid_kex:
        pqc_kex_signal = "hybrid_pqc_advertised"
        add(
            "SSH_PQC_HYBRID_KEX_ADVERTISED",
            "pqc_consideration",
            "pqc_migration_consideration",
            "info",
            "advertised",
            (
                "Peer advertised hybrid post-quantum key exchange algorithm(s). "
                "This does not mean a hybrid KEX is negotiated by default or that "
                "host authentication is quantum-resistant."
            ),
            hybrid_kex,
            "RFC 10042 / NIST IR 8547 (final Oct 2026) / FIPS 203",
        )
    elif classical_kex and not unknown_kex:
        pqc_kex_signal = "classical_only_advertised"
        add(
            "SSH_PQC_NO_HYBRID_KEX_ADVERTISED",
            "pqc_consideration",
            "pqc_migration_consideration",
            "info",
            "advertised",
            (
                "No recognised hybrid post-quantum KEX algorithm was advertised; only "
                "recognised classical KEX algorithms were observed. Classical algorithms "
                "permitted by RFC 9142 are not classified as currently insecure solely "
                "due to quantum vulnerability, but should be tracked for PQC migration."
            ),
            classical_kex,
            "NIST IR 8547 (final Oct 2026)",
        )
    else:
        pqc_kex_signal = "unknown"

    return findings, {
        "rules_version": SSH_RULES_VERSION,
        "algorithm_classifications": {
            "kex_algorithms": kex_classes,
            "server_host_key_algorithms": host_key_classes,
            "encryption_algorithms": enc_classes,
            "mac_algorithms": mac_classes,
            "compression_algorithms": comp_classes,
        },
        "pqc_kex_signal": pqc_kex_signal,
    }


def _build_ssh_result(
    host: str,
    port: int,
    connected_address: str,
    now: datetime,
    id_info: dict[str, str | None],
    pre_banner_count: int,
    kexinit: dict | None,
    include_banner: bool,
    status: str,
    completeness: str,
    limitations: list[str],
) -> dict:
    findings, assessment = assess_ssh_observation(
        str(id_info["protocol_version"]), kexinit
    )
    ssh_info: dict = {
        "protocol_version": id_info["protocol_version"],
        "pre_banner_lines_skipped": pre_banner_count,
        "banner_included": bool(include_banner),
        "raw_banner": id_info["raw_sanitized"] if include_banner else None,
        "advertised_algorithms": kexinit["advertised_algorithms"] if kexinit else None,
        "languages_client_to_server": (
            kexinit["languages_client_to_server"] if kexinit else None
        ),
        "languages_server_to_client": (
            kexinit["languages_server_to_client"] if kexinit else None
        ),
        "protocol_extensions": kexinit["protocol_extensions"] if kexinit else None,
        "first_kex_packet_follows": (
            kexinit["first_kex_packet_follows"] if kexinit else None
        ),
        "negotiated_algorithms": None,
        "verified_host_keys": None,
        "host_key_sizes": "unknown_not_probed",
    }
    if status == "partial":
        coverage = (
            "INCOMPLETE Stage 1 unauthenticated SSH observation "
            "(identification string only; SSH_MSG_KEXINIT not observed). "
            "Must not be interpreted as a complete or authenticated security assessment."
        )
    else:
        coverage = (
            "Stage 1 unauthenticated SSH transport metadata only "
            "(identification string and advertised SSH_MSG_KEXINIT lists). "
            "No key exchange, host key size inspection, authentication or "
            "negotiation verification performed."
        )
    return {
        "schema_version": "0.1-prototype",
        "tool_version": __version__,
        "rules_version": SSH_RULES_VERSION,
        "observed_at": now.isoformat(),
        "source": {
            "type": "ssh_endpoint",
            "host": host,
            "port": port,
            "connected_address": connected_address,
        },
        "status": status,
        "observation_completeness": completeness,
        "authenticated": False,
        "coverage": coverage,
        "limitations": limitations,
        "ssh": ssh_info,
        "assessment": assessment,
        "findings": findings,
    }


def inspect_ssh(
    host: str,
    port: int = DEFAULT_SSH_PORT,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    include_banner: bool = False,
) -> dict:
    """Observe one explicitly authorised SSH endpoint (Stage 1 only).

    Uses a single shared monotonic deadline across TCP connection attempts
    (up to MAX_CONNECT_ATTEMPTS resolved addresses) and socket I/O. Underlying
    OS DNS resolution (socket.getaddrinfo) may still block longer than the
    requested timeout on some platforms.
    """
    host = validate_host(host)
    port = validate_port(port)
    timeout = validate_timeout(timeout)

    deadline = time.monotonic() + timeout
    limitations = [
        "Stage 1 records advertised SSH_MSG_KEXINIT lists only, not negotiated algorithms.",
        "Actual server host key sizes and fingerprints are unknown (no KEX performed).",
        "No authentication or server identity verification performed.",
        "OS DNS resolution (getaddrinfo) may block beyond the socket timeout deadline.",
        "source.connected_address records the resolved peer IP and is sensitive infrastructure metadata.",
    ]

    sock, connected_address = _connect_with_deadline(host, port, deadline)

    id_info: dict[str, str | None] | None = None
    pre_banner_count = 0
    kexinit: dict | None = None
    status = "observed"
    completeness = "banner_and_kexinit"

    with sock:
        try:
            id_info, pre_banner_count = read_server_identification(sock, deadline)
        except (OSError, EOFError, TimeoutError, DiscoveryError):
            raise DiscoveryError(
                "SSH identification failed or peer returned invalid data; no observation recorded."
            ) from None

        proto = str(id_info["protocol_version"])
        if proto not in {"2.0", "1.99"}:
            status = "partial"
            completeness = "identification_only"
            if proto.startswith("1."):
                limitations.append(
                    "Peer advertised SSH-1.x only; SSH-2 SSH_MSG_KEXINIT was not attempted."
                )
            else:
                limitations.append(
                    f"Peer advertised unsupported or unknown SSH protocol version ({proto}); "
                    "SSH-2 SSH_MSG_KEXINIT was not attempted."
                )
        else:
            try:
                sock.settimeout(_remaining_timeout(deadline))
                sock.sendall(CLIENT_ID_STRING)
                msg_type, payload = read_ssh_packet(sock, deadline)
                if msg_type == SSH_MSG_DISCONNECT:
                    status = "partial"
                    completeness = "identification_only"
                    limitations.append(
                        "Peer sent SSH_MSG_DISCONNECT before SSH_MSG_KEXINIT."
                    )
                elif msg_type != SSH_MSG_KEXINIT:
                    status = "partial"
                    completeness = "identification_only"
                    limitations.append(
                        f"Peer sent unexpected SSH message type ({msg_type}) instead of SSH_MSG_KEXINIT."
                    )
                else:
                    kexinit = parse_kexinit(payload)
            except (OSError, EOFError, TimeoutError, DiscoveryError):
                status = "partial"
                completeness = "identification_only"
                limitations.append(
                    "Peer did not provide a valid SSH_MSG_KEXINIT within the observation bounds."
                )

    now = datetime.now(timezone.utc)
    return _build_ssh_result(
        host=host,
        port=port,
        connected_address=connected_address,
        now=now,
        id_info=id_info,
        pre_banner_count=pre_banner_count,
        kexinit=kexinit,
        include_banner=include_banner,
        status=status,
        completeness=completeness,
        limitations=limitations,
    )
