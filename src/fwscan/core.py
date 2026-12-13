"""High-level firmware scanning pipeline."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import List, Optional

from .entropy import analyze_entropy
from .extractor import extract_embedded
from .indicators import extract_strings_from_bytes, scan_indicators
from .report import FirmwareReport
from .signatures import (
    ElfHeaderInfo,
    SignatureMatch,
    UBootHeaderInfo,
    parse_elf_header,
    parse_uboot_header,
    scan_bytes_signatures,
)


def scan_signatures(path: Path) -> List[SignatureMatch]:
    """Scan a binary file for known embedded file signatures."""
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")
    return scan_bytes_signatures(path.read_bytes())


def extract_strings(path: Path, min_length: int = 6) -> List[str]:
    """Extract printable ASCII strings of at least min_length characters."""
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")
    return [m.value for m in extract_strings_from_bytes(path.read_bytes(), min_length=min_length)]


def analyze_firmware(
    path: Path,
    *,
    include_strings: bool = False,
    min_string_len: int = 6,
    include_entropy: bool = False,
    block_size: int = 1024,
    include_indicators: bool = False,
    extract_dir: Optional[Path] = None,
) -> FirmwareReport:
    """Run a full firmware inspection pipeline and return a FirmwareReport."""
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")
    if not path.is_file():
        raise IsADirectoryError(f"Expected a file, got directory: {path}")

    data = path.read_bytes()
    signatures = scan_bytes_signatures(data)

    elf_headers: List[ElfHeaderInfo] = []
    uboot_headers: List[UBootHeaderInfo] = []
    for match in signatures:
        if match.name == "elf":
            elf = parse_elf_header(data, match.offset)
            if elf is not None:
                elf_headers.append(elf)
        elif match.name == "uimage":
            uboot = parse_uboot_header(data, match.offset)
            if uboot is not None:
                uboot_headers.append(uboot)

    entropy_report = analyze_entropy(data, block_size=block_size) if include_entropy else None

    string_matches = []
    if include_strings or include_indicators:
        string_matches = extract_strings_from_bytes(data, min_length=min_string_len)

    indicators = scan_indicators(string_matches) if include_indicators else []
    visible_strings = string_matches if include_strings else []
    extracted = extract_embedded(data, signatures, extract_dir) if extract_dir is not None else []

    return FirmwareReport(
        file_path=str(path),
        size_bytes=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        md5=hashlib.md5(data).hexdigest(),
        signatures=signatures,
        elf_headers=elf_headers,
        uboot_headers=uboot_headers,
        entropy=entropy_report,
        strings=visible_strings,
        indicators=indicators,
        extracted=extracted,
    )
