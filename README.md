# fwscan

A lightweight, zero-dependency Python CLI for scanning firmware and binary images for embedded file signatures (magic bytes) and printable ASCII strings.

## Features

- Detects common embedded signatures (`ELF`, `gzip`, `SquashFS`, `U-Boot uImage`, `ZIP`, `PNG`)
- Extracts printable ASCII strings (`--strings`, `--min-len`)
- Supports `--json` output for CI/CD and automation
- Zero external dependencies (Python 3.9+ standard library only)

## Installation

```bash
pip install -e .
```

## Usage

```bash
fwscan firmware.bin
fwscan firmware.bin --strings --min-len 8
fwscan firmware.bin --json
```

## Running Tests

```bash
python -m unittest discover -s tests -p "test_*.py"
```

## License

MIT
