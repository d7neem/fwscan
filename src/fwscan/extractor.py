"""Safe extraction of supported embedded archives and compressed payloads."""

from __future__ import annotations

import io
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import List, Sequence

from .signatures import SignatureMatch

DEFAULT_MAX_EXTRACT_BYTES = 50 * 1024 * 1024  # 50 MiB safety cap against decompression bombs.


@dataclass(frozen=True)
class ExtractedArtifact:
    """Metadata describing an extracted file written to disk."""

    source_offset: int
    kind: str
    output_path: Path
    size_bytes: int


def _safe_join(base_dir: Path, member_name: str) -> Path:
    """Resolve a zip member path safely inside base_dir, rejecting traversal."""
    resolved_base = base_dir.resolve()
    candidate = (resolved_base / member_name).resolve()
    if candidate == resolved_base or resolved_base not in candidate.parents:
        raise ValueError(f"Unsafe archive member path: {member_name}")
    return candidate


def _decompress_gzip_bounded(chunk: bytes, max_bytes: int) -> bytes:
    """Decompress a single gzip stream while enforcing an upper output byte limit."""
    decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = decomp.decompress(chunk, max_bytes + 1)
    if len(out) > max_bytes:
        raise ValueError(f"Decompressed payload exceeds safety limit of {max_bytes} bytes")
    if decomp.unconsumed_tail:
        raise ValueError(f"Decompressed payload exceeds safety limit of {max_bytes} bytes")
    out += decomp.flush()
    return out


def extract_embedded(
    data: bytes,
    matches: Sequence[SignatureMatch],
    output_dir: Path,
    max_bytes: int = DEFAULT_MAX_EXTRACT_BYTES,
) -> List[ExtractedArtifact]:
    """Extract supported embedded payloads (gzip, zip) into output_dir safely."""
    output_dir.mkdir(parents=True, exist_ok=True)
    artifacts: List[ExtractedArtifact] = []

    for match in matches:
        if match.name == "gzip":
            try:
                decompressed = _decompress_gzip_bounded(data[match.offset :], max_bytes)
            except (zlib.error, ValueError):
                continue
            target = output_dir / f"offset_{match.offset:08x}.bin"
            target.write_bytes(decompressed)
            artifacts.append(
                ExtractedArtifact(
                    source_offset=match.offset,
                    kind="gzip",
                    output_path=target,
                    size_bytes=len(decompressed),
                )
            )

        elif match.name == "zip":
            zip_dir = output_dir / f"zip_{match.offset:08x}"
            try:
                with zipfile.ZipFile(io.BytesIO(data[match.offset :]), "r") as zf:
                    total_written = 0
                    for info in zf.infolist():
                        if info.is_dir():
                            continue
                        if info.file_size > max_bytes or total_written + info.file_size > max_bytes:
                            raise ValueError("ZIP payload exceeds extraction size limit")
                        target = _safe_join(zip_dir, info.filename)
                        target.parent.mkdir(parents=True, exist_ok=True)
                        payload = zf.read(info.filename)
                        total_written += len(payload)
                        target.write_bytes(payload)
                        artifacts.append(
                            ExtractedArtifact(
                                source_offset=match.offset,
                                kind="zip",
                                output_path=target,
                                size_bytes=len(payload),
                            )
                        )
            except (zipfile.BadZipFile, ValueError, RuntimeError):
                continue

    return artifacts
