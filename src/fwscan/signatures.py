"""Embedded signature definitions and binary header parsers."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple


@dataclass(frozen=True)
class SignatureSpec:
    """Definition of a detectable magic-byte signature."""

    magic: bytes
    name: str
    category: str
    description: str
    offset_adjust: int = 0
    validator: Optional[Callable[[bytes, int], bool]] = None


@dataclass(frozen=True)
class SignatureMatch:
    """A detected signature at a specific byte offset."""

    offset: int
    name: str
    category: str
    description: str

    @property
    def offset_hex(self) -> str:
        """Return the offset formatted as zero-padded hexadecimal."""
        return f"0x{self.offset:08x}"


@dataclass(frozen=True)
class ElfHeaderInfo:
    """Parsed fields from an ELF executable or shared object header."""

    offset: int
    bits: int
    endianness: str
    elf_type: str
    machine: str

    @property
    def offset_hex(self) -> str:
        return f"0x{self.offset:08x}"


@dataclass(frozen=True)
class UBootHeaderInfo:
    """Parsed fields from a legacy U-Boot uImage header."""

    offset: int
    data_size: int
    load_address: int
    entry_point: int
    image_name: str

    @property
    def offset_hex(self) -> str:
        return f"0x{self.offset:08x}"


_ELF_TYPES: Dict[int, str] = {
    1: "Relocatable",
    2: "Executable",
    3: "Shared object",
    4: "Core",
}

_ELF_MACHINES: Dict[int, str] = {
    3: "x86",
    8: "MIPS",
    20: "PowerPC",
    21: "PowerPC64",
    40: "ARM",
    62: "x86_64",
    183: "AArch64",
    243: "RISC-V",
}


def _validate_elf(data: bytes, offset: int) -> bool:
    if offset + 20 > len(data):
        return False
    ei_class = data[offset + 4]
    ei_data = data[offset + 5]
    ei_version = data[offset + 6]
    return ei_class in (1, 2) and ei_data in (1, 2) and ei_version == 1


def _validate_gzip(data: bytes, offset: int) -> bool:
    if offset + 10 > len(data):
        return False
    flags = data[offset + 3]
    # Reserved flag bits 5..7 must be zero per RFC 1952.
    return (flags & 0xE0) == 0


def _validate_uboot(data: bytes, offset: int) -> bool:
    return offset + 64 <= len(data)


def _validate_tar(data: bytes, offset: int) -> bool:
    # 'ustar' appears at byte 257 of a 512-byte tar header block.
    header_start = offset - 257
    return header_start >= 0 and header_start + 512 <= len(data)


def _validate_dtb(data: bytes, offset: int) -> bool:
    if offset + 8 > len(data):
        return False
    totalsize = struct.unpack_from(">I", data, offset + 4)[0]
    return 40 <= totalsize <= len(data) - offset


SIGNATURES: Tuple[SignatureSpec, ...] = (
    SignatureSpec(b"\x7fELF", "elf", "executable", "ELF executable/shared object", validator=_validate_elf),
    SignatureSpec(b"\x27\x05\x19\x56", "uimage", "bootloader", "U-Boot uImage header", validator=_validate_uboot),
    SignatureSpec(b"\xd0\x0d\xfe\xed", "dtb", "bootloader", "Flattened Device Tree (DTB)", validator=_validate_dtb),
    SignatureSpec(b"ANDROID!", "android_boot", "bootloader", "Android boot image header"),
    SignatureSpec(b"hsqs", "squashfs_le", "filesystem", "SquashFS filesystem (little-endian)"),
    SignatureSpec(b"sqsh", "squashfs_be", "filesystem", "SquashFS filesystem (big-endian)"),
    SignatureSpec(b"\x45\x3d\xcd\x28", "cramfs_le", "filesystem", "CramFS filesystem (little-endian)"),
    SignatureSpec(b"\x28\xcd\x3d\x45", "cramfs_be", "filesystem", "CramFS filesystem (big-endian)"),
    SignatureSpec(b"\x85\x19\x03\x20", "jffs2_le", "filesystem", "JFFS2 filesystem node (little-endian)"),
    SignatureSpec(b"UBI#", "ubifs", "filesystem", "UBI erase counter header"),
    SignatureSpec(b"-rom1fs-", "romfs", "filesystem", "ROMFS filesystem"),
    SignatureSpec(b"\x1f\x8b\x08", "gzip", "archive", "gzip compressed data", validator=_validate_gzip),
    SignatureSpec(b"BZh", "bzip2", "archive", "bzip2 compressed data"),
    SignatureSpec(b"\xfd7zXZ\x00", "xz", "archive", "XZ compressed stream"),
    SignatureSpec(b"\x28\xb5\x2f\xfd", "zstd", "archive", "Zstandard compressed frame"),
    SignatureSpec(b"\x04\x22\x4d\x18", "lz4", "archive", "LZ4 frame"),
    SignatureSpec(b"PK\x03\x04", "zip", "archive", "ZIP archive"),
    SignatureSpec(b"7z\xbc\xaf\x27\x1c", "7z", "archive", "7-Zip archive"),
    SignatureSpec(b"ustar", "tar", "archive", "POSIX tar archive", offset_adjust=-257, validator=_validate_tar),
    SignatureSpec(b"SQLite format 3\x00", "sqlite", "data", "SQLite 3 database"),
    SignatureSpec(b"-----BEGIN ", "pem", "crypto", "PEM encoded certificate or key"),
    SignatureSpec(b"\x89PNG\r\n\x1a\n", "png", "media", "PNG image"),
    SignatureSpec(b"\xff\xd8\xff", "jpeg", "media", "JPEG image"),
)


def scan_bytes_signatures(data: bytes) -> List[SignatureMatch]:
    """Scan raw bytes for known embedded file signatures."""
    matches: List[SignatureMatch] = []
    seen_offsets: set[Tuple[int, str]] = set()

    for spec in SIGNATURES:
        start = 0
        while True:
            idx = data.find(spec.magic, start)
            if idx == -1:
                break
            if spec.validator is None or spec.validator(data, idx):
                adjusted = idx + spec.offset_adjust
                key = (adjusted, spec.name)
                if adjusted >= 0 and key not in seen_offsets:
                    seen_offsets.add(key)
                    matches.append(
                        SignatureMatch(
                            offset=adjusted,
                            name=spec.name,
                            category=spec.category,
                            description=spec.description,
                        )
                    )
            start = idx + 1

    matches.sort(key=lambda m: (m.offset, m.name))
    return matches


def parse_elf_header(data: bytes, offset: int) -> Optional[ElfHeaderInfo]:
    """Parse basic ELF header metadata at the given byte offset."""
    if not _validate_elf(data, offset):
        return None

    ei_class = data[offset + 4]
    ei_data = data[offset + 5]
    bits = 32 if ei_class == 1 else 64
    endian_prefix = "<" if ei_data == 1 else ">"
    endianness = "little-endian" if ei_data == 1 else "big-endian"

    e_type, e_machine = struct.unpack_from(f"{endian_prefix}HH", data, offset + 16)
    return ElfHeaderInfo(
        offset=offset,
        bits=bits,
        endianness=endianness,
        elf_type=_ELF_TYPES.get(e_type, f"Unknown (0x{e_type:x})"),
        machine=_ELF_MACHINES.get(e_machine, f"Unknown (0x{e_machine:x})"),
    )


def parse_uboot_header(data: bytes, offset: int) -> Optional[UBootHeaderInfo]:
    """Parse legacy U-Boot uImage header metadata at the given byte offset."""
    if not _validate_uboot(data, offset):
        return None
    magic, _hcrc, _time, size, load_addr, ep_addr, _dcrc, _os, _arch, _itype, _comp = (
        struct.unpack_from(">7I4B", data, offset)
    )
    if magic != 0x27051956:
        return None
    raw_name = data[offset + 32 : offset + 64]
    image_name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
    return UBootHeaderInfo(
        offset=offset,
        data_size=size,
        load_address=load_addr,
        entry_point=ep_addr,
        image_name=image_name or "(unnamed)",
    )
