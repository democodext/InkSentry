"""Fail-honest fallback adapter when no OCR engine is configured or installed."""

from __future__ import annotations

from app.adapters.ocr.base import OCRPageResult, OCRResult


class NullUnavailableOCRAdapter:
    """Reports OCR unavailability explicitly without inventing text."""

    def __init__(self, reason: str = "OCR provider is not configured or unavailable on this server.") -> None:
        self._reason = reason

    @property
    def provider_name(self) -> str:
        return "none"

    @property
    def is_available(self) -> bool:
        return False

    def extract_text_from_image(
        self,
        image_bytes: bytes,
        *,
        page_number: int = 1,
        timeout_seconds: float = 8.0,
    ) -> OCRResult:
        del image_bytes, timeout_seconds
        return OCRResult(
            performed=False,
            available=False,
            provider=self.provider_name,
            text="",
            mean_confidence=None,
            page_results=[
                OCRPageResult(
                    page_number=page_number,
                    text="",
                    confidence=None,
                    performed=False,
                    error_reason=self._reason,
                )
            ],
            error_reason=self._reason,
        )
