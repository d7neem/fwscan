"""Unit tests for safe embedded payload extraction."""

import gzip
import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from fwscan.extractor import extract_embedded
from fwscan.signatures import scan_bytes_signatures


class TestSafeExtractor(unittest.TestCase):
    """Tests for bounded gzip/zip extraction and Zip Slip protection."""

    def test_extracts_embedded_gzip_and_zip(self) -> None:
        gz_payload = gzip.compress(b"rootfs-config=enabled\n")

        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w") as zf:
            zf.writestr("etc/config.txt", "port=8080\n")
        zip_payload = zip_buf.getvalue()

        firmware = b"\xff" * 16 + gz_payload + b"\x00" * 8 + zip_payload
        matches = scan_bytes_signatures(firmware)

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            artifacts = extract_embedded(firmware, matches, out_dir)
            kinds = [a.kind for a in artifacts]
            self.assertIn("gzip", kinds)
            self.assertIn("zip", kinds)

            gz_file = next(a.output_path for a in artifacts if a.kind == "gzip")
            self.assertEqual(gz_file.read_bytes(), b"rootfs-config=enabled\n")

            zip_file = next(a.output_path for a in artifacts if a.kind == "zip")
            self.assertEqual(zip_file.read_text(encoding="utf-8"), "port=8080\n")

    def test_blocks_zip_slip_traversal(self) -> None:
        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w") as zf:
            zf.writestr("../../escaped.txt", "should-not-write")

        data = zip_buf.getvalue()
        matches = scan_bytes_signatures(data)

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            artifacts = extract_embedded(data, matches, out_dir)
            self.assertEqual(artifacts, [])
            self.assertFalse((Path(tmp) / "escaped.txt").exists())

    def test_rejects_gzip_exceeding_max_bytes(self) -> None:
        gz_payload = gzip.compress(b"A" * 2048)
        matches = scan_bytes_signatures(gz_payload)

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            artifacts = extract_embedded(gz_payload, matches, out_dir, max_bytes=512)
            self.assertEqual(artifacts, [])


if __name__ == "__main__":
    unittest.main()
