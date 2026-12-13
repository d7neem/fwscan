# Contributing to fwscan

Contributions, bug reports, and new validated signatures are welcome!

## Local Development

```bash
git clone https://github.com/d7neem/fwscan.git
cd fwscan
PYTHONPATH=src python -m unittest discover -s tests -p "test_*.py" -v
```

## Adding a Signature

1. Add a `SignatureSpec` entry in `src/fwscan/signatures.py`.
2. Include a `validator` function whenever the magic bytes are short (3-4 bytes) to avoid false positives on random binary data.
3. Add unit tests under `tests/` covering both valid matches and false-positive rejection.
