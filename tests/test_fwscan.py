"""Unit tests for fwscan signature scanning, header parsing, and CLI."""

import io
import json
import struct
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from fwscan.cli import main
from fwscan.core import analyze_firmware, extract_strings, scan_signatures
from fwscan.signatures import parse_elf_header, parse_uboot_header


def _build_minimal_elf(bits: int = 32, little_endian: bool = True, machine: int = 40) -> bytes:
    ei_class = 1 if bits == 32 else 2
    ei_data = 1 if little_endian else 2
    endian = "<" if little_endian else ">"
    ident = bytes([0x7F, ord("E"), ord("L"), ord("F"), ei_class, ei_data, 1]) + b"\x00" * 9
    rest = struct.pack(f"{endian}HH", 2, machine) + b"\x00" * 32
    return ident + rest


def _build_minimal_uboot(name: str = "linux-kernel", size: int = 4096) -> bytes:
    header = struct.pack(
        ">7I4B32s",
        0x27051956,
        0x11223344,
        1700000000,
        size,
        0x80008000,
        0x80008000,
        0x55667788,
        5,  # Linux
        5,  # MIPS
        2,  # Kernel
        1,  # gzip
        name.encode("ascii")[:32],
    )
    return header


class TestSignaturesAndCli(unittest.TestCase):
    """Tests for signature detection, header parsing, and CLI modes."""

    def test_elf_and_uboot_parsing(self) -> None:
        elf = _build_minimal_elf(bits=32, little_endian=True, machine=40)
        uboot = _build_minimal_uboot(name="openwrt-mips", size=2048)
        blob = b"\x00" * 16 + uboot + b"\x00" * 8 + elf

        with tempfile.TemporaryDirectory() as tmp:
            fw_path = Path(tmp) / "firmware.bin"
            fw_path.write_bytes(blob)

            matches = scan_signatures(fw_path)
            names = [m.name for m in matches]
            self.assertIn("uimage", names)
            self.assertIn("elf", names)

            uinfo = parse_uboot_header(blob, 16)
            self.assertIsNotNone(uinfo)
            assert uinfo is not None
            self.assertEqual(uinfo.image_name, "openwrt-mips")
            self.assertEqual(uinfo.data_size, 2048)

            einfo = parse_elf_header(blob, 16 + len(uboot) + 8)
            self.assertIsNotNone(einfo)
            assert einfo is not None
            self.assertEqual(einfo.machine, "ARM")
            self.assertEqual(einfo.bits, 32)
            self.assertEqual(einfo.endianness, "little-endian")

    def test_false_positive_elf_magic_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fw_path = Path(tmp) / "noise.bin"
            fw_path.write_bytes(b"\x7fELF\xff\xff\x00" + b"\x00" * 32)
            self.assertEqual(scan_signatures(fw_path), [])

    def test_cli_json_and_markdown_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fw_path = Path(tmp) / "firmware.bin"
            md_out = Path(tmp) / "report.md"
            fw_path.write_bytes(b"\x00\x00U-Boot 2026.01\x00https://updates.example.local/fw\x00")

            self.assertEqual(extract_strings(fw_path, min_length=6)[0], "U-Boot 2026.01")

            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main([str(fw_path), "--entropy", "--indicators", "--json"])
            self.assertEqual(code, 0)
            parsed = json.loads(buf.getvalue())
            self.assertIn("hashes", parsed)
            self.assertIn("entropy", parsed)
            self.assertEqual(parsed["indicators"][0]["kind"], "url")

            code_md = main([str(fw_path), "--markdown", "--out", str(md_out)])
            self.assertEqual(code_md, 0)
            self.assertIn("# Firmware Analysis Report", md_out.read_text(encoding="utf-8"))

    def test_cli_rejects_conflicting_formats_and_missing_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fw_path = Path(tmp) / "a.bin"
            fw_path.write_bytes(b"test")
            self.assertEqual(main([str(fw_path), "--json", "--markdown"]), 2)
            self.assertEqual(main([str(Path(tmp) / "missing.bin")]), 2)


if __name__ == "__main__":
    unittest.main()
