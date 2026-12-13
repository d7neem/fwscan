"""Report models and output formatters (terminal, JSON, Markdown)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .entropy import EntropyReport
from .extractor import ExtractedArtifact
from .indicators import Indicator, StringMatch
from .signatures import ElfHeaderInfo, SignatureMatch, UBootHeaderInfo


@dataclass
class FirmwareReport:
    """Complete analysis report for a scanned firmware or binary image."""

    file_path: str
    size_bytes: int
    sha256: str
    md5: str
    signatures: List[SignatureMatch] = field(default_factory=list)
    elf_headers: List[ElfHeaderInfo] = field(default_factory=list)
    uboot_headers: List[UBootHeaderInfo] = field(default_factory=list)
    entropy: Optional[EntropyReport] = None
    strings: List[StringMatch] = field(default_factory=list)
    indicators: List[Indicator] = field(default_factory=list)
    extracted: List[ExtractedArtifact] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the report to a JSON-compatible dictionary."""
        payload: Dict[str, Any] = {
            "file": self.file_path,
            "size_bytes": self.size_bytes,
            "hashes": {
                "sha256": self.sha256,
                "md5": self.md5,
            },
            "signatures": [
                {
                    "offset": m.offset,
                    "offset_hex": m.offset_hex,
                    "name": m.name,
                    "category": m.category,
                    "description": m.description,
                }
                for m in self.signatures
            ],
            "elf_headers": [
                {
                    "offset": e.offset,
                    "offset_hex": e.offset_hex,
                    "bits": e.bits,
                    "endianness": e.endianness,
                    "type": e.elf_type,
                    "machine": e.machine,
                }
                for e in self.elf_headers
            ],
            "uboot_headers": [
                {
                    "offset": u.offset,
                    "offset_hex": u.offset_hex,
                    "name": u.image_name,
                    "data_size": u.data_size,
                    "load_address": f"0x{u.load_address:08x}",
                    "entry_point": f"0x{u.entry_point:08x}",
                }
                for u in self.uboot_headers
            ],
        }

        if self.entropy is not None:
            payload["entropy"] = {
                "overall": self.entropy.overall_entropy,
                "min_block": self.entropy.min_entropy,
                "max_block": self.entropy.max_entropy,
                "block_size": self.entropy.block_size,
                "high_entropy_regions": [
                    {
                        "start": r.start,
                        "start_hex": f"0x{r.start:08x}",
                        "end": r.end,
                        "end_hex": f"0x{r.end:08x}",
                        "length": r.length,
                        "avg_entropy": r.avg_entropy,
                    }
                    for r in self.entropy.high_entropy_regions
                ],
            }

        if self.strings:
            payload["strings"] = [
                {"offset": s.offset, "offset_hex": s.offset_hex, "value": s.value}
                for s in self.strings
            ]

        if self.indicators:
            payload["indicators"] = [
                {
                    "kind": ind.kind,
                    "offset": ind.offset,
                    "offset_hex": ind.offset_hex,
                    "value": ind.value,
                }
                for ind in self.indicators
            ]

        if self.extracted:
            payload["extracted"] = [
                {
                    "source_offset": art.source_offset,
                    "kind": art.kind,
                    "output_path": str(art.output_path),
                    "size_bytes": art.size_bytes,
                }
                for art in self.extracted
            ]

        return payload

    def to_json(self) -> str:
        """Render the report as formatted JSON."""
        return json.dumps(self.to_dict(), indent=2)

    def to_markdown(self) -> str:
        """Render the report as a Markdown document."""
        lines: List[str] = [
            f"# Firmware Analysis Report: `{self.file_path}`",
            "",
            "## File Metadata",
            f"- **Size:** {self.size_bytes} bytes",
            f"- **SHA-256:** `{self.sha256}`",
            f"- **MD5:** `{self.md5}`",
            "",
            "## Embedded Signatures",
        ]

        if self.signatures:
            lines.extend(["| Offset | Category | Name | Description |", "| --- | --- | --- | --- |"])
            for m in self.signatures:
                lines.append(f"| `{m.offset_hex}` | {m.category} | `{m.name}` | {m.description} |")
        else:
            lines.append("No known embedded signatures detected.")

        if self.elf_headers:
            lines.extend(["", "## ELF Headers", "| Offset | Arch | Bits | Endianness | Type |", "| --- | --- | --- | --- | --- |"])
            for e in self.elf_headers:
                lines.append(f"| `{e.offset_hex}` | {e.machine} | {e.bits} | {e.endianness} | {e.elf_type} |")

        if self.uboot_headers:
            lines.extend(["", "## U-Boot uImage Headers", "| Offset | Name | Size | Load Addr | Entry Point |", "| --- | --- | --- | --- | --- |"])
            for u in self.uboot_headers:
                lines.append(
                    f"| `{u.offset_hex}` | `{u.image_name}` | {u.data_size} | `0x{u.load_address:08x}` | `0x{u.entry_point:08x}` |"
                )

        if self.entropy is not None:
            lines.extend(
                [
                    "",
                    "## Entropy Summary",
                    f"- **Overall:** {self.entropy.overall_entropy:.4f} bits/byte",
                    f"- **Block Range:** {self.entropy.min_entropy:.4f} - {self.entropy.max_entropy:.4f} (block size: {self.entropy.block_size} B)",
                ]
            )
            if self.entropy.high_entropy_regions:
                lines.append("- **High-Entropy Regions:**")
                for reg in self.entropy.high_entropy_regions:
                    lines.append(
                        f"  - `0x{reg.start:08x}` - `0x{reg.end:08x}` ({reg.length} bytes, avg {reg.avg_entropy:.4f})"
                    )

        if self.indicators:
            lines.extend(["", "## Extracted Indicators", "| Offset | Kind | Value |", "| --- | --- | --- |"])
            for ind in self.indicators:
                lines.append(f"| `{ind.offset_hex}` | `{ind.kind}` | `{ind.value}` |")

        if self.extracted:
            lines.extend(["", "## Extracted Artifacts"])
            for art in self.extracted:
                lines.append(f"- `0x{art.source_offset:08x}` ({art.kind}) -> `{art.output_path}` ({art.size_bytes} bytes)")

        return "\n".join(lines)

    def format_terminal(self) -> str:
        """Render a clean human-readable terminal summary."""
        lines: List[str] = [
            f"File:   {self.file_path} ({self.size_bytes} bytes)",
            f"SHA256: {self.sha256}",
            f"MD5:    {self.md5}",
            "",
        ]

        if self.signatures:
            lines.append("Detected signatures:")
            for m in self.signatures:
                lines.append(f"  {m.offset_hex}  [{m.category:<10}]  {m.description}")
        else:
            lines.append("No known signatures found.")

        if self.elf_headers:
            lines.append("\nELF headers:")
            for e in self.elf_headers:
                lines.append(
                    f"  {e.offset_hex}  {e.machine} {e.bits}-bit {e.endianness} ({e.elf_type})"
                )

        if self.uboot_headers:
            lines.append("\nU-Boot uImage headers:")
            for u in self.uboot_headers:
                lines.append(
                    f"  {u.offset_hex}  name={u.image_name!r} size={u.data_size} load=0x{u.load_address:08x} entry=0x{u.entry_point:08x}"
                )

        if self.entropy is not None:
            lines.append(
                f"\nEntropy: overall={self.entropy.overall_entropy:.4f} "
                f"(min={self.entropy.min_entropy:.4f}, max={self.entropy.max_entropy:.4f}, block={self.entropy.block_size}B)"
            )
            if self.entropy.high_entropy_regions:
                lines.append("High-entropy regions:")
                for reg in self.entropy.high_entropy_regions:
                    lines.append(
                        f"  0x{reg.start:08x}..0x{reg.end:08x}  ({reg.length} bytes, avg={reg.avg_entropy:.4f})"
                    )

        if self.indicators:
            lines.append("\nIndicators:")
            for ind in self.indicators:
                lines.append(f"  {ind.offset_hex}  [{ind.kind}]  {ind.value}")

        if self.strings:
            lines.append(f"\nPrintable strings ({len(self.strings)}):")
            for item in self.strings:
                lines.append(f"  {item.offset_hex}  {item.value}")

        if self.extracted:
            lines.append("\nExtracted payloads:")
            for art in self.extracted:
                lines.append(
                    f"  0x{art.source_offset:08x}  [{art.kind}] -> {art.output_path} ({art.size_bytes} bytes)"
                )

        return "\n".join(lines)
