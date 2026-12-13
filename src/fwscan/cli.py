"""Command-line interface for fwscan."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .core import extract_strings, scan_signatures


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser for fwscan."""
    parser = argparse.ArgumentParser(
        prog="fwscan",
        description="Scan firmware/binary files for embedded file signatures and printable strings.",
    )
    parser.add_argument("file", type=Path, help="Path to the firmware or binary file")
    parser.add_argument(
        "--strings",
        action="store_true",
        help="Also extract printable ASCII strings",
    )
    parser.add_argument(
        "--min-len",
        type=int,
        default=6,
        help="Minimum string length when --strings is enabled (default: 6)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Output results as JSON",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Run the fwscan CLI and return an exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        matches = scan_signatures(args.file)
        strings = extract_strings(args.file, args.min_len) if args.strings else []
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.json_output:
        payload = {
            "file": str(args.file),
            "signatures": [
                {"offset": m.offset, "offset_hex": m.offset_hex, "description": m.description}
                for m in matches
            ],
            "strings": strings,
        }
        print(json.dumps(payload, indent=2))
        return 0

    if matches:
        print("Detected signatures:")
        for match in matches:
            print(f"  {match.offset_hex}  {match.description}")
    else:
        print("No known signatures found.")

    if args.strings:
        print(f"\nPrintable strings (min length {args.min_len}):")
        for item in strings:
            print(f"  {item}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
