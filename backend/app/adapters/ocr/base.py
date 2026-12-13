"""Provider-independent OCR protocol and bounded result DTOs."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol


@dataclass(frozen=True, slots=True)
class OCRWordBox:
    """Word or line span returned by OCR with optional bounding box."""

    text: str
    page_number: int = 1
    bbox: tuple[int, int, int, int] | None = None  # x, y, width, height
    confidence: float | None = None


@dataclass(frozen=True, slots=True)
class OCRPageResult:
    """Per-page OCR execution status and confidence telemetry."""

    page_number: int
    text: str
    confidence: float | None = None
    performed: bool = False
    error_reason: str | None = None


@dataclass(frozen=True, slots=True)
class OCRResult:
    """Aggregate OCR extraction outcome with transparent availability metadata."""

    performed: bool
    available: bool
    provider: str
    text: str = ""
    mean_confidence: float | None = None
    page_results: list[OCRPageResult] = field(default_factory=list)
    boxes: list[OCRWordBox] = field(default_factory=list)
    error_reason: str | None = None


class OCRProviderPort(Protocol):
    """Protocol implemented by local and optional cloud OCR adapters."""

    @property
    def provider_name(self) -> str:
        """Stable OCR provider identifier."""

    @property
    def is_available(self) -> bool:
        """Whether the OCR engine or credentials are ready on this host."""

    def extract_text_from_image(
        self,
        image_bytes: bytes,
        *,
        page_number: int = 1,
        timeout_seconds: float = 8.0,
    ) -> OCRResult:
        """Run bounded OCR on decoded/validated image bytes in memory."""
