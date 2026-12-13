"""Unit tests for entropy calculation and indicator extraction."""

import os
import unittest

from fwscan.entropy import analyze_entropy, shannon_entropy
from fwscan.indicators import extract_strings_from_bytes, scan_indicators


class TestEntropyAndIndicators(unittest.TestCase):
    """Tests for Shannon entropy and indicator detection."""

    def test_entropy_bounds_and_region_merging(self) -> None:
        self.assertEqual(shannon_entropy(b""), 0.0)
        self.assertEqual(shannon_entropy(b"\x00" * 512), 0.0)

        low_block = b"\x00" * 512
        high_block = bytes(range(256)) * 4  # Uniform byte distribution -> entropy 8.0
        data = low_block + high_block + low_block

        report = analyze_entropy(data, block_size=512, high_threshold=7.2)
        self.assertEqual(len(report.high_entropy_regions), 1)
        region = report.high_entropy_regions[0]
        self.assertEqual(region.start, 512)
        self.assertEqual(region.end, 1536)
        self.assertAlmostEqual(region.avg_entropy, 8.0, places=3)

    def test_indicator_extraction_filters_invalid_and_detects_artifacts(self) -> None:
        payload = (
            b"url=https://device.local/api\x00"
            b"ip=192.168.1.50 bad=999.999.1.1 zero=0.0.0.0\x00"
            b"-----BEGIN RSA PRIVATE KEY-----\x00"
            b"cmd=/usr/sbin/telnetd -l /bin/sh\x00"
        )
        strings = extract_strings_from_bytes(payload, min_length=6)
        indicators = scan_indicators(strings)
        by_kind = {(i.kind, i.value) for i in indicators}

        self.assertIn(("url", "https://device.local/api"), by_kind)
        self.assertIn(("ipv4", "192.168.1.50"), by_kind)
        self.assertNotIn(("ipv4", "999.999.1.1"), by_kind)
        self.assertNotIn(("ipv4", "0.0.0.0"), by_kind)
        self.assertIn(("private_key", "-----BEGIN RSA PRIVATE KEY-----"), by_kind)
        self.assertIn(("system_path", "/usr/sbin/telnetd"), by_kind)


if __name__ == "__main__":
    unittest.main()
