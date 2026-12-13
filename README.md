# fwscan

A zero-dependency Python CLI tool for defensive firmware and binary image inspection.

`fwscan` helps embedded engineers and security researchers quickly triage firmware images by identifying embedded filesystems and archives, parsing ELF and U-Boot headers, measuring block-level Shannon entropy, scanning for configuration indicators, and safely unpacking supported compressed payloads.

## Features

- **Embedded Signature Scanning** — Detects `ELF`, `U-Boot uImage`, `DTB`, `Android bootimg`, `SquashFS`, `CramFS`, `JFFS2`, `UBIFS`, `ROMFS`, `gzip`, `bzip2`, `XZ`, `Zstandard`, `LZ4`, `ZIP`, `7z`, `TAR`, `SQLite`, `PEM`, `PNG`, and `JPEG`, with structural header validation to cut down false positives.
- **Header Inspection** — Automatically parses `ELF` metadata (architecture, 32/64-bit, endianness, type) and legacy `U-Boot uImage` headers (image name, size, load address, entry point).
- **Shannon Entropy Analysis (`--entropy`)** — Computes overall and per-block entropy and highlights contiguous high-entropy regions that typically indicate encrypted or compressed blobs.
- **Indicator Scanning (`--indicators`)** — Extracts URLs, valid IPv4 addresses, PEM private key / certificate headers, and notable embedded system paths from printable ASCII strings.
- **Safe Extraction (`--extract DIR`)** — Unpacks embedded `gzip` streams and `ZIP` archives with path-traversal (Zip Slip) protection and decompression size limits.
- **Flexible Reporting** — Outputs terminal summaries, structured `--json`, or `--markdown` reports (with optional `--out FILE`), alongside SHA-256 and MD5 checksums.
- **Pure Python Standard Library** — Runs anywhere with Python 3.9+ and zero third-party dependencies.

## Installation

```bash
pip install -e .
```

## Usage

Basic signature, header, and hash scan:

```bash
fwscan firmware.bin
```

Full triage with entropy analysis, indicator scanning, and Markdown report export:

```bash
fwscan firmware.bin --entropy --indicators --markdown --out report.md
```

Extract embedded gzip/zip payloads safely into a folder:

```bash
fwscan firmware.bin --extract ./unpacked
```

Machine-readable JSON output:

```bash
fwscan firmware.bin --entropy --indicators --json
```

## Example Output

```text
File:   firmware.bin (4096 bytes)
SHA256: e3b0c44298fc1c149afbf4c8996fb924...
MD5:    d41d8cd98f00b204e9800998ecf8427e

Detected signatures:
  0x00000000  [bootloader]  U-Boot uImage header
  0x00000040  [archive   ]  gzip compressed data
  0x00000400  [filesystem]  SquashFS filesystem (little-endian)

U-Boot uImage headers:
  0x00000000  name='openwrt-ramips' size=1048576 load=0x80000000 entry=0x80000000

Entropy: overall=7.6412 (min=0.5120, max=7.9841, block=1024B)
High-entropy regions:
  0x00000400..0x00001000  (3072 bytes, avg=7.9102)
```

## Running Tests

```bash
PYTHONPATH=src python -m unittest discover -s tests -p "test_*.py" -v
```

## License

MIT
