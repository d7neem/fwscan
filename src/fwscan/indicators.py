"""String extraction and defensive security/configuration indicator scanning."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Iterable, List, Tuple


@dataclass(frozen=True)
class StringMatch:
    """A printable ASCII string found at a byte offset."""

    offset: int
    value: str

    @property
    def offset_hex(self) -> str:
        return f"0x{self.offset:08x}"


@dataclass(frozen=True)
class Indicator:
    """An interesting URL, IP, crypto marker, or system path found in strings."""

    kind: str
    offset: int
    value: str

    @property
    def offset_hex(self) -> str:
        return f"0x{self.offset:08x}"


_URL_RE = re.compile(r"https?://[^\s\"'<>\\]{4,}")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_CERT_RE = re.compile(r"-----BEGIN CERTIFICATE-----")
_INTERESTING_PATHS = (
    "/etc/passwd",
    "/etc/shadow",
    "/etc/ssl",
    "/usr/sbin/telnetd",
    "/usr/sbin/dropbear",
    "/bin/busybox",
    "/bin/sh",
)


def extract_strings_from_bytes(data: bytes, min_length: int = 6) -> List[StringMatch]:
    """Extract printable ASCII strings along with their byte offsets."""
    if min_length <= 0:
        raise ValueError("min_length must be positive")
    pattern = re.compile(rb"[ -~]{" + str(min_length).encode("ascii") + rb",}")
    return [
        StringMatch(offset=m.start(), value=m.group(0).decode("ascii", errors="ignore"))
        for m in pattern.finditer(data)
    ]


def scan_indicators(strings: Iterable[StringMatch]) -> List[Indicator]:
    """Identify URLs, valid IPv4 addresses, PEM markers, and notable system paths."""
    results: List[Indicator] = []
    seen: set[Tuple[str, str]] = set()

    def _add(kind: str, offset: int, value: str) -> None:
        key = (kind, value)
        if key not in seen:
            seen.add(key)
            results.append(Indicator(kind=kind, offset=offset, value=value))

    for item in strings:
        text = item.value

        for url in _URL_RE.findall(text):
            _add("url", item.offset, url)

        for ip_str in _IP_RE.findall(text):
            try:
                ip_obj = ipaddress.IPv4Address(ip_str)
            except ipaddress.AddressValueError:
                continue
            if not ip_obj.is_unspecified and ip_str != "255.255.255.255":
                _add("ipv4", item.offset, ip_str)

        if _PRIVATE_KEY_RE.search(text):
            _add("private_key", item.offset, text.strip())
        elif _CERT_RE.search(text):
            _add("certificate", item.offset, text.strip())

        for sys_path in _INTERESTING_PATHS:
            if sys_path in text:
                _add("system_path", item.offset, sys_path)

    return results
