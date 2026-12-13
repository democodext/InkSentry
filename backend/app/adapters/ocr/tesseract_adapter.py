"""Local Tesseract OCR adapter using memory stdin/stdout without temp file drops."""

from __future__ import annotations

import shutil
import subprocess
from statistics import fmean

from app.adapters.ocr.base import OCRPageResult, OCRResult, OCRWordBox


class TesseractOCRAdapter:
    """Invokes local tesseract CLI via memory stdin/stdout with TSV confidence parsing."""

    def __init__(self, *, binary_path: str | None = None, lang: str = "eng") -> None:
        self._binary_path = binary_path or shutil.which("tesseract")
        self._lang = lang

    @property
    def provider_name(self) -> str:
        return "tesseract"

    @property
    def is_available(self) -> bool:
        return bool(self._binary_path)

    def extract_text_from_image(
        self,
        image_bytes: bytes,
        *,
        page_number: int = 1,
        timeout_seconds: float = 8.0,
    ) -> OCRResult:
        if not self._binary_path:
            reason = "Local Tesseract OCR binary was not found on PATH."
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

        cmd = [
            self._binary_path,
            "stdin",
            "stdout",
            "-l",
            self._lang,
            "--psm",
            "6",
            "tsv",
        ]
        try:
            proc = subprocess.run(
                cmd,
                input=image_bytes,
                capture_output=True,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            reason = f"Tesseract OCR timed out after {timeout_seconds:.1f}s."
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
        except OSError:
            reason = "Tesseract OCR execution failed."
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

        if proc.returncode != 0:
            reason = f"Tesseract OCR exited with status {proc.returncode}."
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

        raw_tsv = proc.stdout.decode("utf-8", errors="ignore")
        lines_out: list[str] = []
        current_line_key: tuple[str, str, str, str] | None = None
        current_words: list[str] = []
        confidences: list[float] = []
        boxes: list[OCRWordBox] = []

        for row_idx, row in enumerate(raw_tsv.splitlines()):
            if row_idx == 0:
                continue
            cols = row.split("\t")
            if len(cols) < 12:
                continue
            word = cols[11].strip()
            if not word:
                continue
            line_key = (cols[1], cols[2], cols[3], cols[4])
            if current_line_key is not None and line_key != current_line_key and current_words:
                lines_out.append(" ".join(current_words))
                current_words = []
            current_line_key = line_key
            current_words.append(word)

            try:
                conf_val = float(cols[10])
                norm_conf = round(max(0.0, min(1.0, conf_val / 100.0)), 3) if conf_val >= 0 else None
            except ValueError:
                norm_conf = None
            if norm_conf is not None:
                confidences.append(norm_conf)
            try:
                bbox = (int(cols[6]), int(cols[7]), int(cols[8]), int(cols[9]))
            except ValueError:
                bbox = None
            boxes.append(
                OCRWordBox(
                    text=word,
                    page_number=page_number,
                    bbox=bbox,
                    confidence=norm_conf,
                )
            )

        if current_words:
            lines_out.append(" ".join(current_words))

        text = "\n".join(lines_out).strip()
        mean_conf = round(fmean(confidences), 3) if confidences else None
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
            boxes=boxes,
        )
