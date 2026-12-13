"""Unit tests for fwscan."""

import tempfile
import unittest
from pathlib import Path

from fwscan.cli import main
from fwscan.core import extract_strings, scan_signatures


class TestFwScan(unittest.TestCase):
    """Test suite for fwscan core and CLI."""

    def test_scan_signatures_detects_elf_and_gzip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fw_path = Path(tmp) / "firmware.bin"
            fw_path.write_bytes(b"\x00\x00\x7fELFdummy\x1f\x8b\x08data")

            matches = scan_signatures(fw_path)
            self.assertEqual(len(matches), 2)
            self.assertEqual(matches[0].offset, 2)
            self.assertIn("ELF", matches[0].description)
            self.assertEqual(matches[1].offset, 11)
            self.assertIn("gzip", matches[1].description)

    def test_extract_strings_and_cli_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fw_path = Path(tmp) / "firmware.bin"
            fw_path.write_bytes(b"\x00\x00U-Boot 2026.01\x00\x00")

            strings = extract_strings(fw_path, min_length=6)
            self.assertEqual(strings, ["U-Boot 2026.01"])

            code = main([str(fw_path), "--strings", "--json"])
            self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
