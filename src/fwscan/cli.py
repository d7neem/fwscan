"""Command-line interface for fwscan."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .core import analyze_firmware


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser for fwscan."""
    parser = argparse.ArgumentParser(
        prog="fwscan",
        description="Zero-dependency CLI to inspect firmware images for signatures, entropy, headers, and indicators.",
    )
    parser.add_argument("file", type=Path, help="Path to the firmware or binary image")
    parser.add_argument(
        "--entropy",
        action="store_true",
        help="Compute Shannon entropy and highlight high-entropy regions",
    )
    parser.add_argument(
        "--block-size",
        type=int,
        default=1024,
        help="Block size in bytes for entropy analysis (default: 1024)",
    )
    parser.add_argument(
        "--strings",
        action="store_true",
        help="Include extracted printable ASCII strings in output",
    )
    parser.add_argument(
        "--min-len",
        type=int,
        default=6,
        help="Minimum length for extracted strings (default: 6)",
    )
    parser.add_argument(
        "--indicators",
        action="store_true",
        help="Scan strings for URLs, IPv4 addresses, PEM headers, and system paths",
    )
    parser.add_argument(
        "--extract",
        type=Path,
        default=None,
        metavar="DIR",
        help="Safely extract supported embedded payloads (gzip, zip) into DIR",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Output results as JSON",
    )
    parser.add_argument(
        "--markdown",
        action="store_true",
        help="Output results as a Markdown report",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        metavar="FILE",
        help="Write the formatted report to FILE instead of stdout",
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

    if args.json_output and args.markdown:
        print("Error: --json and --markdown cannot be used together.", file=sys.stderr)
        return 2

    try:
        report = analyze_firmware(
            args.file,
            include_strings=args.strings,
            min_string_len=args.min_len,
            include_entropy=args.entropy,
            block_size=args.block_size,
            include_indicators=args.indicators,
            extract_dir=args.extract,
        )
    except (FileNotFoundError, IsADirectoryError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.json_output:
        rendered = report.to_json()
    elif args.markdown:
        rendered = report.to_markdown()
    else:
        rendered = report.format_terminal()

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
