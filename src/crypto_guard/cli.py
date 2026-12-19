"""Explicit, single-target command-line entry point."""
import argparse
import json
import sys
from pathlib import Path

from cryptography.exceptions import UnsupportedAlgorithm
from . import __version__
from .core import DiscoveryError, inspect_file, inspect_tls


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
    args = parser.parse_args(argv)
    try:
        result = inspect_file(args.path) if args.command == "certificate" else inspect_tls(args.host, args.port)
    except (DiscoveryError, UnsupportedAlgorithm, ValueError, OSError):
        # Do not echo paths, certificate bytes, parser errors or environment details.
        print(json.dumps({"status": "error", "message": "Observation failed. Check input, permissions, connectivity and certificate validation."}), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
