"""Shannon entropy calculation and high-entropy region detection."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import List


@dataclass(frozen=True)
class EntropyBlock:
    """Entropy measurement for a single contiguous block."""

    offset: int
    size: int
    entropy: float


@dataclass(frozen=True)
class EntropyRegion:
    """Merged contiguous region exceeding the high-entropy threshold."""

    start: int
    end: int
    avg_entropy: float

    @property
    def length(self) -> int:
        return self.end - self.start


@dataclass(frozen=True)
class EntropyReport:
    """Summary of Shannon entropy across a binary image."""

    overall_entropy: float
    min_entropy: float
    max_entropy: float
    block_size: int
    blocks: List[EntropyBlock]
    high_entropy_regions: List[EntropyRegion]


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy (0.0 - 8.0 bits/byte) for a byte sequence."""
    if not data:
        return 0.0

    counts = [0] * 256
    for byte in data:
        counts[byte] += 1

    length = len(data)
    entropy = 0.0
    for count in counts:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def analyze_entropy(
    data: bytes,
    block_size: int = 1024,
    high_threshold: float = 7.2,
) -> EntropyReport:
    """Analyze block-level Shannon entropy and detect high-entropy regions."""
    if block_size <= 0:
        raise ValueError("block_size must be positive")

    if not data:
        return EntropyReport(
            overall_entropy=0.0,
            min_entropy=0.0,
            max_entropy=0.0,
            block_size=block_size,
            blocks=[],
            high_entropy_regions=[],
        )

    blocks: List[EntropyBlock] = []
    for offset in range(0, len(data), block_size):
        chunk = data[offset : offset + block_size]
        blocks.append(
            EntropyBlock(
                offset=offset,
                size=len(chunk),
                entropy=shannon_entropy(chunk),
            )
        )

    regions: List[EntropyRegion] = []
    run_start: int | None = None
    run_end = 0
    run_scores: List[float] = []

    for blk in blocks:
        if blk.entropy >= high_threshold:
            if run_start is None:
                run_start = blk.offset
                run_scores = []
            run_end = blk.offset + blk.size
            run_scores.append(blk.entropy)
        elif run_start is not None:
            regions.append(
                EntropyRegion(
                    start=run_start,
                    end=run_end,
                    avg_entropy=round(sum(run_scores) / len(run_scores), 4),
                )
            )
            run_start = None
            run_scores = []

    if run_start is not None:
        regions.append(
            EntropyRegion(
                start=run_start,
                end=run_end,
                avg_entropy=round(sum(run_scores) / len(run_scores), 4),
            )
        )

    entropies = [b.entropy for b in blocks]
    return EntropyReport(
        overall_entropy=shannon_entropy(data),
        min_entropy=min(entropies),
        max_entropy=max(entropies),
        block_size=block_size,
        blocks=blocks,
        high_entropy_regions=regions,
    )
