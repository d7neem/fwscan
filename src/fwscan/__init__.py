"""fwscan - Lightweight firmware signature, entropy, and metadata scanner."""

from .core import analyze_firmware, extract_strings, scan_signatures

__version__ = "0.2.0"
__all__ = ["__version__", "analyze_firmware", "extract_strings", "scan_signatures"]
