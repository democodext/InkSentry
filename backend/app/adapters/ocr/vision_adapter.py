"""Optional Google Cloud Vision OCR adapter (disabled unless configured)."""

from __future__ import annotations

import base64
from statistics import fmean

import httpx

from app.adapters.ocr.base import OCRPageResult, OCRResult


class CloudVisionOCRAdapter:
    """Bounded Cloud Vision DOCUMENT_TEXT_DETECTION adapter with mocked-transport support."""

    def __init__(
        self,
        api_key: str | None,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._api_key = api_key.strip() if api_key else ""
        self._transport = transport

    @property
    def provider_name(self) -> str:
        return "cloud_vision"

    @property
    def is_available(self) -> bool:
        return bool(self._api_key)

    def extract_text_from_image(
        self,
        image_bytes: bytes,
        *,
        page_number: int = 1,
        timeout_seconds: float = 8.0,
    ) -> OCRResult:
        if not self.is_available:
            reason = "Cloud Vision OCR API key is not configured."
            return OCRResult(
                performed=False,
                available=False,
                provider=self.provider_name,
                page_results=[
                    OCRPageResult(
                        page_number=page_number,
                        text="",
                        confidence=None,
                        performed=False,
                        error_reason=reason,
                    )
                ],
                error_reason=reason,
            )

        payload = {
            "requests": [
                {
                    "image": {"content": base64.b64encode(image_bytes).decode("ascii")},
                    "features": [{"type": "DOCUMENT_TEXT_DETECTION", "maxResults": 1}],
                }
            ]
        }
        try:
            with httpx.Client(transport=self._transport, timeout=timeout_seconds) as client:
                resp = client.post(
                    "https://vision.googleapis.com/v1/images:annotate",
                    headers={"X-Goog-Api-Key": self._api_key},
                    json=payload,
                )
        except httpx.TimeoutException:
            reason = f"Cloud Vision OCR timed out after {timeout_seconds:.1f}s."
            return OCRResult(
                performed=False,
                available=True,
                provider=self.provider_name,
                page_results=[
                    OCRPageResult(
                        page_number=page_number,
                        text="",
                        confidence=None,
                        performed=False,
                        error_reason=reason,
                    )
                ],
                error_reason=reason,
            )
        except httpx.HTTPError:
            reason = "Cloud Vision OCR request failed due to network error."
            return OCRResult(
                performed=False,
                available=True,
                provider=self.provider_name,
                page_results=[
                    OCRPageResult(
                        page_number=page_number,
                        text="",
                        confidence=None,
                        performed=False,
                        error_reason=reason,
                    )
                ],
                error_reason=reason,
            )

        if resp.status_code in {401, 403}:
            reason = f"Cloud Vision OCR authentication failed (HTTP {resp.status_code})."
            return OCRResult(
                performed=False,
                available=True,
                provider=self.provider_name,
                page_results=[OCRPageResult(page_number=page_number, text="", performed=False, error_reason=reason)],
                error_reason=reason,
            )
        if resp.status_code == 429:
            reason = "Cloud Vision OCR rate limit exceeded (HTTP 429)."
            return OCRResult(
                performed=False,
                available=True,
                provider=self.provider_name,
                page_results=[OCRPageResult(page_number=page_number, text="", performed=False, error_reason=reason)],
                error_reason=reason,
            )
        if resp.status_code >= 400:
            reason = f"Cloud Vision OCR returned HTTP {resp.status_code}."
            return OCRResult(
                performed=False,
                available=True,
                provider=self.provider_name,
                page_results=[OCRPageResult(page_number=page_number, text="", performed=False, error_reason=reason)],
                error_reason=reason,
            )

        try:
            body = resp.json()
            first = (body.get("responses") or [{}])[0]
            if not isinstance(first, dict):
                raise ValueError("Invalid response item")
            if first.get("error"):
                msg = str(first["error"].get("message") or "OCR provider returned error.")
                return OCRResult(
                    performed=False,
                    available=True,
                    provider=self.provider_name,
                    page_results=[OCRPageResult(page_number=page_number, text="", performed=False, error_reason=msg)],
                    error_reason=msg,
                )
            annotation = first.get("fullTextAnnotation") or {}
            text = str(annotation.get("text") or "").strip()
            pages = annotation.get("pages") or []
            confs = [float(p["confidence"]) for p in pages if isinstance(p, dict) and p.get("confidence") is not None]
            mean_conf = round(max(0.0, min(1.0, fmean(confs))), 3) if confs else None
        except Exception:
            reason = "Cloud Vision OCR returned a malformed JSON payload."
            return OCRResult(
                performed=False,
                available=True,
                provider=self.provider_name,
                page_results=[OCRPageResult(page_number=page_number, text="", performed=False, error_reason=reason)],
                error_reason=reason,
            )

        return OCRResult(
            performed=True,
            available=True,
            provider=self.provider_name,
            text=text,
            mean_confidence=mean_conf,
            page_results=[
                OCRPageResult(
                    page_number=page_number,
                    text=text,
                    confidence=mean_conf,
                    performed=True,
                )
            ],
        )
