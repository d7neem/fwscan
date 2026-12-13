"""Core signature scanning and string extraction for fwscan."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List

SIGNATURES: Dict[bytes, str] = {
    b"\x7fELF": "ELF executable/shared object",
    b"\x1f\x8b\x08": "gzip compressed data",
    b"hsqs": "SquashFS filesystem (little-endian)",
    b"sqsh": "SquashFS filesystem (big-endian)",
    b"\x27\x05\x19\x56": "U-Boot uImage header",
    b"PK\x03\x04": "ZIP archive",
    b"\x89PNG\r\n\x1a\n": "PNG image",
}


@dataclass
class SignatureMatch:
    """Represents a detected magic-byte signature at a file offset."""

    offset: int
    description: str

    @property
    def offset_hex(self) -> str:
        """Return the offset formatted as hexadecimal."""
        return f"0x{self.offset:08x}"


def scan_signatures(path: Path) -> List[SignatureMatch]:
    """Scan a binary file for known embedded file signatures."""
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")

    data = path.read_bytes()
    matches: List[SignatureMatch] = []

    for magic, description in SIGNATURES.items():
        start = 0
        while True:
            idx = data.find(magic, start)
            if idx == -1:
                break
            matches.append(SignatureMatch(offset=idx, description=description))
            start = idx + 1

    matches.sort(key=lambda m: m.offset)
    return matches


def extract_strings(path: Path, min_length: int = 6) -> List[str]:
    """Extract printable ASCII strings of at least min_length characters."""
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")

    data = path.read_bytes()
    pattern = re.compile(rb"[ -~]{" + str(min_length).encode("ascii") + rb",}")
    return [m.group(0).decode("ascii", errors="ignore") for m in pattern.finditer(data)]
