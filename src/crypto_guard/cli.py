"""Explicit, single-target command-line entry point."""
import argparse
import json
import sys
from pathlib import Path

from cryptography.exceptions import UnsupportedAlgorithm
from . import __version__
from .core import DiscoveryError, inspect_file, inspect_tls
from .inventory import import_snapshot_files
from .local_certificates import discover_local_certificates
from .ssh import DEFAULT_SSH_PORT, DEFAULT_TIMEOUT_SECONDS, inspect_ssh
from .tls_extended import DEFAULT_TLS_PORT, inspect_tls_extended


def main(argv=None):
    parser = argparse.ArgumentParser(prog="crypto-guard", description="Public certificate metadata inspection.")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    file_cmd = commands.add_parser("certificate", help="Inspect a single public X.509 certificate.")
    file_cmd.add_argument("path", type=Path)
    tls_cmd = commands.add_parser("tls", help="Observe one explicitly authorised TLS endpoint.")
    tls_cmd.add_argument("host")
    tls_cmd.add_argument("--port", type=int, default=443)
    tls_cmd.add_argument("--authorized", action="store_true", required=True,
                         help="Confirm explicit permission to connect to the target.")
    tlsext_cmd = commands.add_parser(
        "tls-extended",
        help="Extended verified TLS discovery with bounded optional TLS 1.2/1.3 probes.",
    )
    tlsext_cmd.add_argument("host")
    tlsext_cmd.add_argument("--port", type=int, default=DEFAULT_TLS_PORT)
    tlsext_cmd.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SECONDS,
                            help="Shared observation deadline in seconds (0.5-30.0).")
    tlsext_cmd.add_argument("--probe-versions", action="store_true",
                            help="Run bounded verified probes for TLS 1.3 and TLS 1.2.")
    tlsext_cmd.add_argument("--probe-ciphers", action="store_true",
                            help="Run bounded verified probes for allowlisted TLS 1.2 ciphers.")
    tlsext_cmd.add_argument("--authorized", action="store_true", required=True,
                            help="Confirm explicit permission to connect to the target.")
    ssh_cmd = commands.add_parser(
        "ssh",
        help="Observe advertised SSH-2 transport metadata on one explicitly authorised endpoint (Stage 1).",
    )
    ssh_cmd.add_argument("host")
    ssh_cmd.add_argument("--port", type=int, default=DEFAULT_SSH_PORT)
    ssh_cmd.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SECONDS,
                         help="Overall socket observation deadline in seconds (0.5-30.0).")
    ssh_cmd.add_argument(
        "--include-banner",
        action="store_true",
        help="Privacy warning: include the sanitised raw SSH server identification banner in output.",
    )
    ssh_cmd.add_argument("--authorized", action="store_true", required=True,
                         help="Confirm explicit permission to connect to the target.")
    inv_cmd = commands.add_parser(
        "inventory",
        help="Offline merge of operator-selected collector JSON snapshots into schema 0.2-inventory.",
    )
    inv_cmd.add_argument("files", nargs="+", type=Path,
                         help="Collector JSON snapshot files to import locally (no network access).")
    inv_cmd.add_argument("--profile", choices=("local", "shareable"), default="local",
                         help="Export profile: 'local' (default) or 'shareable' (randomised pseudonyms).")
    inv_cmd.add_argument("--scope", default=None,
                         help="Optional declared assessment scope description.")
    local_cmd = commands.add_parser(
        "certificates-local",
        help="Bounded read-only public certificate directory discovery (Linux/macOS only, Phase 1C-A1).",
    )
    local_cmd.add_argument("directory", type=Path)
    local_cmd.add_argument("--authorized", action="store_true", required=True,
                           help="Confirm explicit permission to read the selected directory.")
    local_cmd.add_argument("--confirm-local", action="store_true", required=True,
                           help="Confirm the selected directory is local (not a remote/network mount).")
    local_cmd.add_argument("--recursive", action="store_true",
                           help="Traverse subdirectories up to depth 4 (disabled by default).")
    local_cmd.add_argument("--include-paths", action="store_true",
                           help="Include validated relative paths in raw output (always stripped from shareable export).")
    args = parser.parse_args(argv)
    try:
        if args.command == "certificate":
            result = inspect_file(args.path)
        elif args.command == "tls":
            result = inspect_tls(args.host, args.port)
        elif args.command == "tls-extended":
            result = inspect_tls_extended(
                args.host,
                args.port,
                timeout=args.timeout,
                probe_versions=args.probe_versions,
                probe_ciphers=args.probe_ciphers,
            )
        elif args.command == "ssh":
            result = inspect_ssh(
                args.host,
                args.port,
                timeout=args.timeout,
                include_banner=args.include_banner,
            )
        elif args.command == "certificates-local":
            result = discover_local_certificates(
                args.directory,
                recursive=args.recursive,
                include_paths=args.include_paths,
            )
        else:
            result = import_snapshot_files(
                args.files,
                declared_scope=args.scope,
                profile=args.profile,
            )
    except (DiscoveryError, UnsupportedAlgorithm, ValueError, OSError):
        # Do not echo paths, certificate bytes, parser errors or environment details.
        print(json.dumps({"status": "error", "message": "Observation failed. Check input, permissions, connectivity and certificate validation."}), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
