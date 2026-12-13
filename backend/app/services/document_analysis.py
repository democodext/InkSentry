"""Universal user-controlled document & image ingestion and safe memory-only extraction.

Supports PDF (text + scanned/image-only pages), TXT, DOCX, JPG, JPEG, and PNG with:
- Extension + MIME + magic-byte signature validation
- Bounded file sizes, page counts, pixel counts, and zip-bomb caps
- Optional OCR behind OCRProviderPort (never fabricates OCR if unavailable)
- Untrusted QR code decoding and embedded URL extraction
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
import re
from statistics import fmean
import time
from typing import Literal
from uuid import uuid4
import zipfile

import anyio
from docx import Document as DocxDocument
from PIL import Image, ImageOps, UnidentifiedImageError
from pypdf import PdfReader
from pypdf.errors import PdfReadError

from app.adapters.ocr.base import OCRProviderPort, OCRResult
from app.adapters.ocr.null_adapter import NullUnavailableOCRAdapter
from app.adapters.research.null_adapter import LIVE_RESEARCH_NOT_CONFIGURED
from app.core.exceptions import DocumentValidationError, PayloadTooLargeError
from app.orchestrators.opportunity_pipeline import OpportunityAnalysisOrchestrator
from app.risk.policy import compute_coverage_ratio, merge_check_coverage
from app.schemas.common import CheckCoverageStatus, ContextCategory, IngestionSource, InputType, RiskStatus, VerificationStatus
from app.schemas.document_research import (
    DocumentVerificationDTO,
    ResearchSummaryDTO,
    StructuredDocumentClaimsDTO,
)
from app.schemas.ingestion import (
    ConsentMetadata,
    ContentEnvelope,
    ExtractedLinkHint,
    SourceProvenance,
)
from app.schemas.responses import (
    CheckCoverageDTO,
    DocumentAnalysisDTO,
    DocumentPageCoverageDTO,
    RiskReportResponse,
)
from app.services.document_claim_extractor import DocumentClaimExtractor
from app.services.document_correlation import DocumentCorrelationEngine
from app.services.research_orchestrator import DocumentResearchOrchestrator, ResearchExecutionPackage

try:
    import cv2  # type: ignore[import-untyped]
    import numpy as np
except ImportError:  # pragma: no cover - optional runtime fallback
    cv2 = None  # type: ignore[assignment]
    np = None  # type: ignore[assignment]

_MAX_EXTRACTED_TEXT_CHARS = 45_000
_SCANNED_PAGE_MIN_CHARS = 40
_DOCX_MAX_UNCOMPRESSED_BYTES = 20 * 1024 * 1024
_DOCX_MAX_ZIP_ENTRIES = 500
_URL_RE = re.compile(r"(?:https?|hxxps?)://[^\s<>\"'`)\]]+", re.I)

_ALLOWED_EXTENSIONS = frozenset({".pdf", ".txt", ".docx", ".jpg", ".jpeg", ".png"})
_ALLOWED_MIME_BY_EXT: dict[str, frozenset[str]] = {
    ".pdf": frozenset({"application/pdf"}),
    ".txt": frozenset({"text/plain"}),
    ".docx": frozenset(
        {"application/vnd.openxmlformats-officedocument.wordprocessingml.document"}
    ),
    ".jpg": frozenset({"image/jpeg", "image/jpg"}),
    ".jpeg": frozenset({"image/jpeg", "image/jpg"}),
    ".png": frozenset({"image/png"}),
}
_DOCX_HYPERLINK_REL = (
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink"
)


@dataclass(frozen=True, slots=True)
class QrDecodeResult:
    """Result and availability state of OpenCV QR decoding for one image."""

    contents: list[str] = field(default_factory=list)
    status: Literal["completed", "unavailable", "failed"] = "completed"
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class ExtractedDocumentPayload:
    """In-memory extracted document text, URLs, OCR metadata, and coverage."""

    filename: str
    document_type: Literal["pdf", "txt", "docx", "jpg", "jpeg", "png"]
    file_size_bytes: int
    page_count: int | None
    extracted_text: str
    extracted_urls: list[str] = field(default_factory=list)
    extraction_coverage: Literal["full", "partial", "empty"] = "full"
    warnings: list[str] = field(default_factory=list)
    ocr_performed: bool = False
    ocr_provider: str | None = None
    ocr_coverage: Literal["not_needed", "full", "partial", "unavailable", "failed"] = "not_needed"
    ocr_confidence: float | None = None
    qr_contents: list[str] = field(default_factory=list)
    qr_coverage: Literal["not_needed", "completed", "partial", "unavailable", "failed"] = "not_needed"
    qr_status_reason: str | None = None
    page_coverage: list[DocumentPageCoverageDTO] = field(default_factory=list)
    ocr_required: bool = False


class DocumentExtractionService:
    """Safely extracts text, QR codes, and URLs from uploaded documents and images in memory."""

    def __init__(
        self,
        *,
        max_document_bytes: int = 5_242_880,
        max_pdf_pages: int = 15,
        max_image_pixels: int = 20_000_000,
        max_image_dimension: int = 6000,
        ocr_provider: OCRProviderPort | None = None,
        ocr_timeout_seconds: float = 8.0,
        ocr_page_limit: int = 5,
    ) -> None:
        self._max_bytes = max_document_bytes
        self._max_pdf_pages = max_pdf_pages
        self._max_image_pixels = max_image_pixels
        self._max_image_dimension = max_image_dimension
        self._ocr_provider: OCRProviderPort = ocr_provider or NullUnavailableOCRAdapter()
        self._ocr_timeout_seconds = ocr_timeout_seconds
        self._ocr_page_limit = ocr_page_limit

    def extract_from_bytes(
        self,
        *,
        filename: str,
        raw_bytes: bytes,
        content_type: str | None = None,
    ) -> ExtractedDocumentPayload:
        """Validate extension/MIME/magic bytes, enforce resource caps, and extract in memory."""
        safe_name = Path(filename or "uploaded_document").name[:255] or "uploaded_document"
        ext = Path(safe_name).suffix.lower()
        if ext not in _ALLOWED_EXTENSIONS:
            raise DocumentValidationError(
                (
                    f"Unsupported document extension '{ext or 'none'}'. "
                    "Supported formats: PDF, TXT, DOCX, JPG, JPEG, PNG."
                ),
                error_code="UNSUPPORTED_DOCUMENT_TYPE",
            )

        if content_type:
            declared_mime = content_type.split(";", 1)[0].strip().lower()
            allowed_mimes = _ALLOWED_MIME_BY_EXT[ext]
            if declared_mime and declared_mime not in allowed_mimes:
                raise DocumentValidationError(
                    f"Declared content type '{declared_mime}' does not match '{ext}' file extension.",
                    error_code="MIME_TYPE_MISMATCH",
                )

        size_bytes = len(raw_bytes)
        if size_bytes == 0:
            raise DocumentValidationError("Uploaded file is empty (0 bytes).")
        if size_bytes > self._max_bytes:
            raise PayloadTooLargeError(
                f"Uploaded document exceeds maximum allowed size of {self._max_bytes} bytes."
            )

        if ext == ".pdf":
            return self._extract_pdf(safe_name, raw_bytes, size_bytes)
        if ext == ".txt":
            return self._extract_txt(safe_name, raw_bytes, size_bytes)
        if ext == ".docx":
            return self._extract_docx(safe_name, raw_bytes, size_bytes)
        return self._extract_image(safe_name, ext, raw_bytes, size_bytes)

    def _extract_txt(
        self,
        filename: str,
        raw_bytes: bytes,
        size_bytes: int,
    ) -> ExtractedDocumentPayload:
        if b"\x00" in raw_bytes[:4096]:
            raise DocumentValidationError(
                "Uploaded .txt file appears to contain binary content rather than plain text."
            )
        try:
            decoded = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise DocumentValidationError("Plain-text upload must be valid UTF-8.") from exc

        cleaned = decoded.strip()
        warnings: list[str] = []
        coverage: Literal["full", "partial", "empty"] = "full"
        if not cleaned:
            coverage = "empty"
            warnings.append("Uploaded text document contains no readable characters.")
        elif len(cleaned) > _MAX_EXTRACTED_TEXT_CHARS:
            cleaned = cleaned[:_MAX_EXTRACTED_TEXT_CHARS]
            coverage = "partial"
            warnings.append(f"Document text truncated to {_MAX_EXTRACTED_TEXT_CHARS} characters.")

        urls = list(dict.fromkeys(u.rstrip(".,;:!?)") for u in _URL_RE.findall(cleaned)))[:50]
        return ExtractedDocumentPayload(
            filename=filename,
            document_type="txt",
            file_size_bytes=size_bytes,
            page_count=None,
            extracted_text=cleaned,
            extracted_urls=urls,
            extraction_coverage=coverage,
            warnings=warnings,
            page_coverage=[
                DocumentPageCoverageDTO(
                    page_number=1,
                    method="plain_text" if cleaned else "empty",
                    extracted_chars=len(cleaned),
                    status=(
                        CheckCoverageStatus.COMPLETED
                        if coverage == "full"
                        else (
                            CheckCoverageStatus.PARTIAL
                            if coverage == "partial"
                            else CheckCoverageStatus.UNAVAILABLE
                        )
                    ),
                )
            ],
        )

    def _extract_docx(
        self,
        filename: str,
        raw_bytes: bytes,
        size_bytes: int,
    ) -> ExtractedDocumentPayload:
        if not raw_bytes.startswith(b"PK\x03\x04"):
            raise DocumentValidationError(
                "File does not have a valid DOCX (ZIP) signature.",
                error_code="UNSUPPORTED_DOCUMENT_TYPE",
            )

        try:
            with zipfile.ZipFile(BytesIO(raw_bytes)) as zf:
                infos = zf.infolist()
                if len(infos) > _DOCX_MAX_ZIP_ENTRIES:
                    raise DocumentValidationError(
                        "DOCX archive contains too many entries and was rejected.",
                        error_code="DOCUMENT_RESOURCE_LIMIT_EXCEEDED",
                    )
                total_uncompressed = 0
                names: set[str] = set()
                for info in infos:
                    if ".." in info.filename or info.filename.startswith(("/", "\\")):
                        raise DocumentValidationError(
                            "DOCX archive contains unsafe member paths.",
                            error_code="DOCUMENT_CORRUPTED",
                        )
                    total_uncompressed += max(0, info.file_size)
                    if total_uncompressed > _DOCX_MAX_UNCOMPRESSED_BYTES:
                        raise DocumentValidationError(
                            "DOCX uncompressed content exceeds safety limits.",
                            error_code="DOCUMENT_RESOURCE_LIMIT_EXCEEDED",
                        )
                    names.add(info.filename)
                if "word/document.xml" not in names:
                    raise DocumentValidationError(
                        "ZIP archive is missing word/document.xml and is not a valid DOCX.",
                        error_code="UNSUPPORTED_DOCUMENT_TYPE",
                    )
        except DocumentValidationError:
            raise
        except Exception as exc:
            raise DocumentValidationError(
                "Uploaded DOCX is corrupted or cannot be opened safely.",
                error_code="DOCUMENT_CORRUPTED",
            ) from exc

        try:
            doc = DocxDocument(BytesIO(raw_bytes))
        except Exception as exc:
            raise DocumentValidationError(
                "Uploaded DOCX XML structure is corrupted.",
                error_code="DOCUMENT_CORRUPTED",
            ) from exc

        parts: list[str] = []
        extracted_urls: list[str] = []
        for para in doc.paragraphs:
            txt = para.text.strip()
            if txt:
                parts.append(txt)
        for table in doc.tables:
            for row in table.rows:
                row_vals = [cell.text.strip() for cell in row.cells if cell.text and cell.text.strip()]
                if row_vals:
                    parts.append(" | ".join(row_vals))

        try:
            for rel in doc.part.rels.values():
                if rel.reltype == _DOCX_HYPERLINK_REL and getattr(rel, "is_external", False):
                    target = str(getattr(rel, "target_ref", "") or "").strip()
                    if target.lower().startswith(("http://", "https://")) and target not in extracted_urls:
                        extracted_urls.append(target)
        except Exception:
            pass

        combined = "\n".join(parts).strip()
        warnings: list[str] = []
        coverage: Literal["full", "partial", "empty"] = "full"
        if len(combined) > _MAX_EXTRACTED_TEXT_CHARS:
            combined = combined[:_MAX_EXTRACTED_TEXT_CHARS]
            coverage = "partial"
            warnings.append(f"DOCX text truncated to {_MAX_EXTRACTED_TEXT_CHARS} characters.")

        for match in _URL_RE.findall(combined):
            cleaned_url = match.rstrip(".,;:!?)")
            if cleaned_url not in extracted_urls:
                extracted_urls.append(cleaned_url)

        if not combined and not extracted_urls:
            coverage = "empty"
            warnings.append("Uploaded DOCX document contains no readable text or links.")

        return ExtractedDocumentPayload(
            filename=filename,
            document_type="docx",
            file_size_bytes=size_bytes,
            page_count=1 if combined else 0,
            extracted_text=combined,
            extracted_urls=extracted_urls[:50],
            extraction_coverage=coverage,
            warnings=warnings,
            page_coverage=[
                DocumentPageCoverageDTO(
                    page_number=1,
                    method="docx_xml" if combined else "empty",
                    extracted_chars=len(combined),
                    status=(
                        CheckCoverageStatus.COMPLETED
                        if coverage == "full"
                        else (
                            CheckCoverageStatus.PARTIAL
                            if coverage == "partial"
                            else CheckCoverageStatus.UNAVAILABLE
                        )
                    ),
                )
            ],
        )

    def _decode_safe_image(
        self,
        raw_bytes: bytes,
        *,
        expected_ext: str | None = None,
    ) -> bytes:
        """Validate image signature, dimensions, and decompression bounds, returning clean RGB PNG bytes."""
        if expected_ext in {".jpg", ".jpeg"} and not raw_bytes.startswith(b"\xff\xd8\xff"):
            raise DocumentValidationError(
                "File does not have a valid JPEG signature.",
                error_code="UNSUPPORTED_DOCUMENT_TYPE",
            )
        if expected_ext == ".png" and not raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
            raise DocumentValidationError(
                "File does not have a valid PNG signature.",
                error_code="UNSUPPORTED_DOCUMENT_TYPE",
            )

        previous_max = Image.MAX_IMAGE_PIXELS
        Image.MAX_IMAGE_PIXELS = self._max_image_pixels
        try:
            with Image.open(BytesIO(raw_bytes)) as img:
                width, height = img.size
                if width <= 0 or height <= 0:
                    raise DocumentValidationError(
                        "Uploaded image has invalid dimensions.",
                        error_code="DOCUMENT_CORRUPTED",
                    )
                if width > self._max_image_dimension or height > self._max_image_dimension:
                    raise DocumentValidationError(
                        (
                            f"Image dimensions ({width}x{height}) exceed safety limit "
                            f"({self._max_image_dimension}px)."
                        ),
                        error_code="IMAGE_DECOMPRESSION_BOMB",
                    )
                if width * height > self._max_image_pixels:
                    raise DocumentValidationError(
                        f"Image pixel count exceeds maximum allowed {self._max_image_pixels} pixels.",
                        error_code="IMAGE_DECOMPRESSION_BOMB",
                    )

                fmt = (img.format or "").upper()
                if expected_ext in {".jpg", ".jpeg"} and fmt != "JPEG":
                    raise DocumentValidationError(
                        f"Expected JPEG image data, got '{fmt or 'unknown'}'.",
                        error_code="UNSUPPORTED_DOCUMENT_TYPE",
                    )
                if expected_ext == ".png" and fmt != "PNG":
                    raise DocumentValidationError(
                        f"Expected PNG image data, got '{fmt or 'unknown'}'.",
                        error_code="UNSUPPORTED_DOCUMENT_TYPE",
                    )

                img.load()
                normalized = ImageOps.exif_transpose(img).convert("RGB")
                out = BytesIO()
                normalized.save(out, format="PNG")
                return out.getvalue()
        except DocumentValidationError:
            raise
        except Image.DecompressionBombError as exc:
            raise DocumentValidationError(
                "Uploaded image triggered decompression bomb limits.",
                error_code="IMAGE_DECOMPRESSION_BOMB",
            ) from exc
        except (UnidentifiedImageError, OSError, SyntaxError, ValueError) as exc:
            raise DocumentValidationError(
                "Uploaded image is corrupted or could not be decoded safely.",
                error_code="DOCUMENT_CORRUPTED",
            ) from exc
        finally:
            Image.MAX_IMAGE_PIXELS = previous_max

    @staticmethod
    def is_qr_decoder_available() -> bool:
        """Return True when OpenCV and NumPy QR decoding dependencies are ready."""
        return bool(
            cv2 is not None
            and np is not None
            and hasattr(cv2, "QRCodeDetector")
            and hasattr(cv2, "imdecode")
        )

    @staticmethod
    def _decode_qr_codes_with_status(clean_png_bytes: bytes) -> QrDecodeResult:
        """Extract QR payloads deterministically with explicit dependency/error reporting."""
        if not DocumentExtractionService.is_qr_decoder_available():
            return QrDecodeResult(
                contents=[],
                status="unavailable",
                reason="QR_DECODER_UNAVAILABLE: OpenCV QR decoder is unavailable; QR codes could not be inspected.",
            )
        try:
            arr = np.frombuffer(clean_png_bytes, dtype=np.uint8)
            mat = cv2.imdecode(arr, cv2.IMREAD_COLOR)
            if mat is None:
                return QrDecodeResult(
                    contents=[],
                    status="failed",
                    reason="QR_DECODER_FAILED: Image bytes could not be decoded for QR scanning.",
                )
            detector = cv2.QRCodeDetector()
            results: list[str] = []

            def _scan_matrix(image_mat: object) -> None:
                ok, decoded_list, _, _ = detector.detectAndDecodeMulti(image_mat)
                if ok and decoded_list:
                    for item in decoded_list:
                        val = str(item or "").strip()
                        if val and val not in results:
                            results.append(val[:1024])
                single, _, _ = detector.detectAndDecode(image_mat)
                val = str(single or "").strip()
                if val and val not in results:
                    results.append(val[:1024])

            _scan_matrix(mat)
            if not results:
                bordered = cv2.copyMakeBorder(mat, 24, 24, 24, 24, cv2.BORDER_CONSTANT, value=(255, 255, 255))
                _scan_matrix(bordered)
            return QrDecodeResult(contents=results[:20], status="completed", reason=None)
        except Exception:
            return QrDecodeResult(
                contents=[],
                status="failed",
                reason="QR_DECODER_FAILED: QR code scanning failed unexpectedly while inspecting the image.",
            )

    @staticmethod
    def _decode_qr_codes(clean_png_bytes: bytes) -> list[str]:
        """Extract QR payloads deterministically as untrusted strings using OpenCV."""
        return DocumentExtractionService._decode_qr_codes_with_status(clean_png_bytes).contents

    def _run_ocr_on_png(self, clean_png_bytes: bytes, *, page_number: int, timeout_seconds: float) -> OCRResult:
        try:
            return self._ocr_provider.extract_text_from_image(
                clean_png_bytes,
                page_number=page_number,
                timeout_seconds=max(0.5, timeout_seconds),
            )
        except Exception:
            return OCRResult(
                performed=False,
                available=getattr(self._ocr_provider, "is_available", False),
                provider=getattr(self._ocr_provider, "provider_name", "unknown"),
                error_reason="OCR provider raised an unexpected error.",
            )

    def _extract_image(
        self,
        filename: str,
        ext: str,
        raw_bytes: bytes,
        size_bytes: int,
    ) -> ExtractedDocumentPayload:
        doc_type: Literal["jpg", "jpeg", "png"] = ext.lstrip(".")  # type: ignore[assignment]
        clean_png = self._decode_safe_image(raw_bytes, expected_ext=ext)
        qr_res = self._decode_qr_codes_with_status(clean_png)
        qr_contents = qr_res.contents
        ocr_res = self._run_ocr_on_png(
            clean_png,
            page_number=1,
            timeout_seconds=self._ocr_timeout_seconds,
        )

        warnings: list[str] = []
        if qr_res.status in {"unavailable", "failed"} and qr_res.reason:
            warnings.append(qr_res.reason)
        extracted_text = (ocr_res.text or "").strip()[:_MAX_EXTRACTED_TEXT_CHARS]
        extracted_urls: list[str] = []

        for source_text in [extracted_text, *qr_contents]:
            for match in _URL_RE.findall(source_text):
                cleaned_url = match.rstrip(".,;:!?)")
                if cleaned_url not in extracted_urls:
                    extracted_urls.append(cleaned_url)

        ocr_coverage: Literal["not_needed", "full", "partial", "unavailable", "failed"]
        if not ocr_res.available:
            ocr_coverage = "unavailable"
            warnings.append(
                ocr_res.error_reason
                or "OCR provider is unavailable; visual text inside the image could not be read."
            )
        elif not ocr_res.performed:
            ocr_coverage = "failed"
            warnings.append(ocr_res.error_reason or "OCR failed to read the uploaded image.")
        elif not extracted_text:
            ocr_coverage = "partial"
            warnings.append("OCR completed but detected no legible text in the image.")
        else:
            ocr_coverage = "full"

        if ocr_res.mean_confidence is not None and ocr_res.mean_confidence < 0.65:
            warnings.append(
                f"Low OCR confidence ({ocr_res.mean_confidence:.0%}); extracted claims may be imprecise."
            )

        if extracted_text:
            extraction_coverage: Literal["full", "partial", "empty"] = (
                "full" if ocr_coverage == "full" else "partial"
            )
        elif extracted_urls:
            extraction_coverage = "partial"
        else:
            extraction_coverage = "empty"

        page_status = (
            CheckCoverageStatus.COMPLETED
            if ocr_coverage == "full" and extracted_text
            else (
                CheckCoverageStatus.UNAVAILABLE
                if ocr_coverage == "unavailable"
                else (
                    CheckCoverageStatus.FAILED
                    if ocr_coverage == "failed"
                    else CheckCoverageStatus.PARTIAL
                )
            )
        )
        return ExtractedDocumentPayload(
            filename=filename,
            document_type=doc_type,
            file_size_bytes=size_bytes,
            page_count=1,
            extracted_text=extracted_text,
            extracted_urls=extracted_urls[:50],
            extraction_coverage=extraction_coverage,
            warnings=warnings,
            ocr_performed=ocr_res.performed,
            ocr_provider=ocr_res.provider,
            ocr_coverage=ocr_coverage,
            ocr_confidence=ocr_res.mean_confidence,
            qr_contents=qr_contents,
            qr_coverage=qr_res.status,
            qr_status_reason=qr_res.reason,
            page_coverage=[
                DocumentPageCoverageDTO(
                    page_number=1,
                    method="ocr" if ocr_res.performed and extracted_text else "empty",
                    extracted_chars=len(extracted_text),
                    ocr_confidence=ocr_res.mean_confidence,
                    status=page_status,
                )
            ],
            ocr_required=True,
        )

    def _collect_pdf_page_images(self, page: object, page_index: int) -> list[bytes]:
        """Extract bounded raster images from a scanned PDF page safely in memory."""
        png_list: list[bytes] = []
        raw_images = getattr(page, "images", None)
        if raw_images:
            for img_idx, img_obj in enumerate(raw_images):
                if img_idx >= 3:
                    break
                data = getattr(img_obj, "data", None)
                if not isinstance(data, (bytes, bytearray)) or not data:
                    continue
                try:
                    png_list.append(self._decode_safe_image(bytes(data), expected_ext=None))
                except DocumentValidationError:
                    continue
                except Exception:
                    continue
        if png_list:
            return png_list

        # Optional high-fidelity rasterization fallback only if PyMuPDF or pypdfium2 is installed
        return []

    def _extract_pdf(
        self,
        filename: str,
        raw_bytes: bytes,
        size_bytes: int,
    ) -> ExtractedDocumentPayload:
        head = raw_bytes[:1024].lstrip()
        if not head.startswith(b"%PDF-"):
            raise DocumentValidationError(
                "File does not have a valid PDF signature (%PDF-).",
                error_code="UNSUPPORTED_DOCUMENT_TYPE",
            )

        try:
            reader = PdfReader(BytesIO(raw_bytes), strict=False)
        except (PdfReadError, Exception) as exc:
            raise DocumentValidationError(
                "Uploaded PDF is corrupted or could not be parsed safely.",
                error_code="DOCUMENT_CORRUPTED",
            ) from exc

        if reader.is_encrypted:
            raise DocumentValidationError(
                "Encrypted or password-protected PDFs cannot be inspected.",
                error_code="DOCUMENT_ENCRYPTED",
            )

        try:
            total_pages = len(reader.pages)
        except Exception as exc:
            raise DocumentValidationError(
                "Uploaded PDF structure is corrupted.",
                error_code="DOCUMENT_CORRUPTED",
            ) from exc

        if total_pages > self._max_pdf_pages:
            raise DocumentValidationError(
                f"PDF has {total_pages} pages, exceeding the maximum allowed limit of {self._max_pdf_pages} pages.",
                error_code="DOCUMENT_PAGE_LIMIT_EXCEEDED",
            )

        page_texts: list[str] = []
        extracted_chars = 0
        text_capped = False
        extracted_urls: list[str] = []
        qr_contents: list[str] = []
        warnings: list[str] = []
        page_coverage: list[DocumentPageCoverageDTO] = []

        ocr_needed_pages = 0
        ocr_performed_pages = 0
        ocr_failed_pages = 0
        ocr_unavailable = False
        ocr_confidences: list[float] = []
        qr_needed_images = 0
        qr_completed_images = 0
        qr_failed_images = 0
        qr_unavailable = False
        qr_status_reason: str | None = None
        ocr_deadline = time.monotonic() + self._ocr_timeout_seconds

        for page_num, page in enumerate(reader.pages, start=1):
            native_text = ""
            try:
                native_text = (page.extract_text() or "").strip()
            except Exception:
                warnings.append("One or more PDF pages had unreadable text streams.")

            # Always preserve Phase 6 URI annotation extraction across every page
            annots = page.get("/Annots")
            if isinstance(annots, list):
                for annot_ref in annots:
                    try:
                        annot = annot_ref.get_object()
                        action = annot.get("/A") if isinstance(annot, dict) else None
                        if isinstance(action, dict) and action.get("/URI"):
                            uri = str(action.get("/URI")).strip()
                            if uri.lower().startswith(("http://", "https://")) and uri not in extracted_urls:
                                extracted_urls.append(uri)
                    except Exception:
                        continue

            ocr_text_parts: list[str] = []
            page_ocr_conf: float | None = None
            page_used_ocr = False
            page_ocr_status = CheckCoverageStatus.COMPLETED

            # Detect image-only / low-text pages and scan embedded images for QR + OCR
            if len(native_text) < _SCANNED_PAGE_MIN_CHARS:
                page_pngs = self._collect_pdf_page_images(page, page_num)
                if page_pngs or not native_text:
                    for png_bytes in page_pngs:
                        qr_needed_images += 1
                        qr_res = self._decode_qr_codes_with_status(png_bytes)
                        if qr_res.status == "unavailable":
                            qr_unavailable = True
                            qr_status_reason = qr_status_reason or qr_res.reason
                            if qr_res.reason and qr_res.reason not in warnings:
                                warnings.append(qr_res.reason)
                        elif qr_res.status == "failed":
                            qr_failed_images += 1
                            qr_status_reason = qr_status_reason or qr_res.reason
                            if qr_res.reason and qr_res.reason not in warnings:
                                warnings.append(qr_res.reason)
                        else:
                            qr_completed_images += 1
                            for qr_val in qr_res.contents:
                                if qr_val not in qr_contents:
                                    qr_contents.append(qr_val)

                    if page_pngs:
                        ocr_needed_pages += 1
                        if ocr_performed_pages >= self._ocr_page_limit:
                            page_ocr_status = CheckCoverageStatus.PARTIAL
                            warnings.append(
                                f"OCR page cap ({self._ocr_page_limit}) reached; later scanned pages skipped."
                            )
                        elif time.monotonic() >= ocr_deadline:
                            ocr_failed_pages += 1
                            page_ocr_status = CheckCoverageStatus.FAILED
                            warnings.append("OCR time budget exceeded while scanning PDF pages.")
                        else:
                            page_confs: list[float] = []
                            for png_bytes in page_pngs:
                                rem_time = max(0.5, ocr_deadline - time.monotonic())
                                ocr_res = self._run_ocr_on_png(
                                    png_bytes,
                                    page_number=page_num,
                                    timeout_seconds=rem_time,
                                )
                                if not ocr_res.available:
                                    ocr_unavailable = True
                                    page_ocr_status = CheckCoverageStatus.UNAVAILABLE
                                    if ocr_res.error_reason and ocr_res.error_reason not in warnings:
                                        warnings.append(ocr_res.error_reason)
                                    break
                                if not ocr_res.performed:
                                    ocr_failed_pages += 1
                                    page_ocr_status = CheckCoverageStatus.FAILED
                                    if ocr_res.error_reason and ocr_res.error_reason not in warnings:
                                        warnings.append(ocr_res.error_reason)
                                    continue
                                page_used_ocr = True
                                if ocr_res.text.strip():
                                    ocr_text_parts.append(ocr_res.text.strip())
                                if ocr_res.mean_confidence is not None:
                                    page_confs.append(ocr_res.mean_confidence)
                                    ocr_confidences.append(ocr_res.mean_confidence)
                            if page_used_ocr:
                                ocr_performed_pages += 1
                            if page_confs:
                                page_ocr_conf = round(fmean(page_confs), 3)

            ocr_combined_page = "\n".join(ocr_text_parts).strip()
            combined_page = "\n".join(p for p in (native_text, ocr_combined_page) if p).strip()
            if combined_page and not text_capped:
                prefixed = f"[Page {page_num}]\n{combined_page}"
                remaining = _MAX_EXTRACTED_TEXT_CHARS - extracted_chars
                if len(prefixed) > remaining:
                    page_texts.append(prefixed[:remaining])
                    extracted_chars += remaining
                    text_capped = True
                else:
                    page_texts.append(prefixed)
                    extracted_chars += len(prefixed)

            if native_text and page_used_ocr:
                p_method: Literal["native_text", "ocr", "native_plus_ocr", "empty"] = "native_plus_ocr"
            elif page_used_ocr:
                p_method = "ocr"
            elif native_text:
                p_method = "native_text"
            else:
                p_method = "empty"

            p_status = (
                page_ocr_status
                if page_ocr_status in {CheckCoverageStatus.UNAVAILABLE, CheckCoverageStatus.FAILED}
                else (CheckCoverageStatus.COMPLETED if combined_page else CheckCoverageStatus.UNAVAILABLE)
            )
            page_coverage.append(
                DocumentPageCoverageDTO(
                    page_number=page_num,
                    method=p_method,
                    extracted_chars=len(combined_page),
                    ocr_confidence=page_ocr_conf,
                    status=p_status,
                )
            )

        combined = "\n\n".join(page_texts).strip()
        for source_text in [combined, *qr_contents]:
            for match in _URL_RE.findall(source_text):
                cleaned_url = match.rstrip(".,;:!?)")
                if cleaned_url not in extracted_urls:
                    extracted_urls.append(cleaned_url)

        mean_ocr_conf = round(fmean(ocr_confidences), 3) if ocr_confidences else None
        if mean_ocr_conf is not None and mean_ocr_conf < 0.65:
            warnings.append(
                f"Low PDF OCR confidence ({mean_ocr_conf:.0%}); verify scanned details manually."
            )

        if ocr_needed_pages == 0:
            ocr_cov: Literal["not_needed", "full", "partial", "unavailable", "failed"] = "not_needed"
        elif ocr_unavailable and ocr_performed_pages == 0:
            ocr_cov = "unavailable"
        elif ocr_failed_pages > 0 and ocr_performed_pages == 0:
            ocr_cov = "failed"
        elif ocr_performed_pages == ocr_needed_pages and not ocr_unavailable and ocr_failed_pages == 0:
            ocr_cov = "full"
        else:
            ocr_cov = "partial"

        if qr_needed_images == 0:
            qr_cov: Literal["not_needed", "completed", "partial", "unavailable", "failed"] = "not_needed"
        elif qr_unavailable and qr_completed_images == 0:
            qr_cov = "unavailable"
        elif qr_failed_images > 0 and qr_completed_images == 0:
            qr_cov = "failed"
        elif qr_completed_images == qr_needed_images and not qr_unavailable and qr_failed_images == 0:
            qr_cov = "completed"
        else:
            qr_cov = "partial"

        coverage: Literal["full", "partial", "empty"] = "full"
        if not combined and not extracted_urls:
            coverage = "empty"
            if not any("OCR" in w for w in warnings):
                warnings.append(
                    "PDF yielded no extractable text (it may be scanned/image-only without embedded text)."
                )
        elif text_capped or len(combined) > _MAX_EXTRACTED_TEXT_CHARS or ocr_cov in {"partial", "unavailable", "failed"}:
            combined = combined[:_MAX_EXTRACTED_TEXT_CHARS]
            coverage = "partial"
            if text_capped:
                warnings.append(f"Extracted PDF text truncated to {_MAX_EXTRACTED_TEXT_CHARS} characters.")

        return ExtractedDocumentPayload(
            filename=filename,
            document_type="pdf",
            file_size_bytes=size_bytes,
            page_count=total_pages,
            extracted_text=combined,
            extracted_urls=extracted_urls[:50],
            extraction_coverage=coverage,
            warnings=warnings,
            ocr_performed=ocr_performed_pages > 0,
            ocr_provider=self._ocr_provider.provider_name if ocr_needed_pages > 0 else None,
            ocr_coverage=ocr_cov,
            ocr_confidence=mean_ocr_conf,
            qr_contents=qr_contents[:20],
            qr_coverage=qr_cov,
            qr_status_reason=qr_status_reason,
            page_coverage=page_coverage[:25],
            ocr_required=ocr_needed_pages > 0,
        )


def _ocr_coverage_entry(doc_payload: ExtractedDocumentPayload) -> CheckCoverageDTO:
    if doc_payload.ocr_coverage == "not_needed":
        return CheckCoverageDTO(
            check_name="document_ocr",
            category="document_extraction",
            status=CheckCoverageStatus.SKIPPED,
            applicable=False,
            detail="Native text extracted; OCR not required.",
        )
    if doc_payload.ocr_coverage == "full":
        return CheckCoverageDTO(
            check_name="document_ocr",
            category="document_extraction",
            status=CheckCoverageStatus.COMPLETED,
            applicable=True,
            detail=f"OCR completed via {doc_payload.ocr_provider or 'provider'}.",
        )
    if doc_payload.ocr_coverage == "partial":
        return CheckCoverageDTO(
            check_name="document_ocr",
            category="document_extraction",
            status=CheckCoverageStatus.PARTIAL,
            applicable=True,
            detail="OCR extracted partial page content.",
        )
    if doc_payload.ocr_coverage == "failed":
        return CheckCoverageDTO(
            check_name="document_ocr",
            category="document_extraction",
            status=CheckCoverageStatus.FAILED,
            applicable=True,
            detail="OCR failed or timed out during extraction.",
        )
    return CheckCoverageDTO(
        check_name="document_ocr",
        category="document_extraction",
        status=CheckCoverageStatus.UNAVAILABLE,
        applicable=True,
        detail="OCR provider is unavailable; image content could not be read.",
    )


def _qr_coverage_entry(doc_payload: ExtractedDocumentPayload) -> CheckCoverageDTO:
    if doc_payload.qr_coverage == "not_needed":
        return CheckCoverageDTO(
            check_name="document_qr_scan",
            category="document_extraction",
            status=CheckCoverageStatus.SKIPPED,
            applicable=False,
            detail="No image or scanned PDF page required QR code scanning.",
        )
    if doc_payload.qr_coverage == "completed":
        qr_count = len(doc_payload.qr_contents)
        detail = (
            f"QR decoding completed; extracted {qr_count} QR payload(s)."
            if qr_count > 0
            else "QR decoding completed; no QR code detected in image."
        )
        return CheckCoverageDTO(
            check_name="document_qr_scan",
            category="document_extraction",
            status=CheckCoverageStatus.COMPLETED,
            applicable=True,
            detail=detail,
        )
    if doc_payload.qr_coverage == "partial":
        return CheckCoverageDTO(
            check_name="document_qr_scan",
            category="document_extraction",
            status=CheckCoverageStatus.PARTIAL,
            applicable=True,
            detail=(
                doc_payload.qr_status_reason
                or "QR scanning completed for some document images but failed or was unavailable on others."
            ),
        )
    if doc_payload.qr_coverage == "failed":
        return CheckCoverageDTO(
            check_name="document_qr_scan",
            category="document_extraction",
            status=CheckCoverageStatus.FAILED,
            applicable=True,
            detail=(
                doc_payload.qr_status_reason
                or "QR_DECODER_FAILED: QR code scanning failed while inspecting document images."
            ),
        )
    return CheckCoverageDTO(
        check_name="document_qr_scan",
        category="document_extraction",
        status=CheckCoverageStatus.UNAVAILABLE,
        applicable=True,
        detail=(
            doc_payload.qr_status_reason
            or "QR_DECODER_UNAVAILABLE: OpenCV QR decoder is unavailable; QR codes could not be inspected."
        ),
    )


async def analyze_uploaded_document(
    *,
    filename: str,
    raw_bytes: bytes,
    content_type: str | None = None,
    extractor: DocumentExtractionService,
    opportunity_orchestrator: OpportunityAnalysisOrchestrator,
    ai_consent: bool = False,
    claim_extractor: DocumentClaimExtractor | None = None,
    research_orchestrator: DocumentResearchOrchestrator | None = None,
    correlation_engine: DocumentCorrelationEngine | None = None,
) -> RiskReportResponse:
    """Extract document in memory, run bounded deep research, correlate evidence, and apply RiskPolicyEngine."""
    doc_payload = await anyio.to_thread.run_sync(
        lambda: extractor.extract_from_bytes(
            filename=filename,
            raw_bytes=raw_bytes,
            content_type=content_type,
        )
    )
    doc_dto = DocumentAnalysisDTO(
        filename=doc_payload.filename,
        document_type=doc_payload.document_type,
        file_size_bytes=doc_payload.file_size_bytes,
        page_count=doc_payload.page_count,
        extracted_chars=len(doc_payload.extracted_text),
        extraction_coverage=doc_payload.extraction_coverage,
        ocr_performed=doc_payload.ocr_performed,
        ocr_provider=doc_payload.ocr_provider,
        ocr_coverage=doc_payload.ocr_coverage,
        ocr_confidence=doc_payload.ocr_confidence,
        extracted_urls_count=len(doc_payload.extracted_urls),
        qr_contents=doc_payload.qr_contents,
        page_coverage=doc_payload.page_coverage,
        warnings=doc_payload.warnings,
    )
    ocr_cov_entry = _ocr_coverage_entry(doc_payload)
    qr_cov_entry = _qr_coverage_entry(doc_payload)

    if not doc_payload.extracted_text and not doc_payload.extracted_urls:
        empty_cov = [
            CheckCoverageDTO(
                check_name="document_validation",
                category="document_extraction",
                status=CheckCoverageStatus.COMPLETED,
                applicable=True,
            ),
            CheckCoverageDTO(
                check_name="document_text_extraction",
                category="document_extraction",
                status=CheckCoverageStatus.UNAVAILABLE,
                applicable=True,
                detail="Document yielded no extractable text or URLs.",
            ),
            ocr_cov_entry,
            qr_cov_entry,
            CheckCoverageDTO(
                check_name="opportunity_analysis",
                category="content_analysis",
                status=CheckCoverageStatus.SKIPPED,
                applicable=True,
                detail="Skipped because document was empty or unreadable.",
            ),
            CheckCoverageDTO(
                check_name="url_threat_intelligence",
                category="threat_intel",
                status=CheckCoverageStatus.SKIPPED,
                applicable=True,
                detail="No URLs extracted from document.",
            ),
        ]
        performed = ["document_validation", "document_text_extraction"]
        if doc_payload.ocr_performed:
            performed.append("document_ocr")
        if doc_payload.qr_coverage == "completed":
            performed.append("document_qr_scan")
        not_performed = ["opportunity_analysis", "url_threat_intelligence", "live_web_research"]
        if doc_payload.ocr_coverage in {"unavailable", "failed"}:
            not_performed.insert(0, f"document_ocr ({doc_payload.ocr_coverage})")
        if doc_payload.qr_coverage in {"unavailable", "failed"}:
            not_performed.insert(0, f"document_qr_scan ({doc_payload.qr_coverage})")
        empty_unavailable = ["Document text / OCR extraction"]
        if doc_payload.qr_coverage in {"unavailable", "failed"}:
            empty_unavailable.append(
                "QR code inspection (QR_DECODER_UNAVAILABLE)"
                if doc_payload.qr_coverage == "unavailable"
                else "QR code inspection (QR_DECODER_FAILED)"
            )
        empty_doc_ver = DocumentVerificationDTO(
            verification_status="UNABLE TO VERIFY",
            company_verification=VerificationStatus.UNABLE_TO_VERIFY,
            issuer_verification=VerificationStatus.UNABLE_TO_VERIFY,
            certificate_verification=VerificationStatus.UNABLE_TO_VERIFY,
            extracted_claims=StructuredDocumentClaimsDTO(),
            research_summary=ResearchSummaryDTO(
                provider="none",
                live_research_enabled=False,
                live_research_status="not_configured",
                status_reason="Document contained no readable text or URLs to research.",
            ),
            unavailable_checks=empty_unavailable,
            research_coverage=empty_cov,
            limitations=doc_payload.warnings
            or ["No readable text or links could be extracted from the uploaded document."],
        )
        return RiskReportResponse(
            scan_id=uuid4(),
            input_type=InputType.TEXT,
            context_category=ContextCategory.UNKNOWN,
            status=RiskStatus.UNABLE_TO_VERIFY,
            summary=(
                f"Uploaded {doc_payload.document_type.upper()} document '{doc_payload.filename}' "
                "could not be extracted reliably (no readable text or URLs found)."
            ),
            document_analysis=doc_dto,
            document_verification=empty_doc_ver,
            checks_performed=performed,
            checks_not_performed=not_performed,
            check_coverage=empty_cov,
            coverage_ratio=compute_coverage_ratio(empty_cov),
            confidence_limitations=doc_payload.warnings
            or ["No readable text or links could be extracted from the uploaded document."],
            recommended_action=(
                "Do not trust an unreadable or image-only document blindly. "
                "Enable OCR on the server or submit verifiable company domains or offer text manually."
            ),
            checked_at=datetime.now(timezone.utc),
        )

    envelope = ContentEnvelope(
        input_type=InputType.TEXT,
        provenance=SourceProvenance(
            source=IngestionSource.DOCUMENT_UPLOAD,
            platform_hint=doc_payload.document_type,
        ),
        consent=ConsentMetadata(
            user_initiated=True,
            consent_granted=True,
            consent_scope="on_demand_scan",
        ),
        ai_consent=ai_consent,
        title=doc_payload.filename,
        text_content=doc_payload.extracted_text or None,
        extracted_links=[ExtractedLinkHint(url=u) for u in doc_payload.extracted_urls],
    )

    claims_svc = claim_extractor or DocumentClaimExtractor()
    structured_claims = claims_svc.extract_claims(doc_payload)

    base_report = await opportunity_orchestrator.analyze_envelope(envelope)
    pre_cov = [
        CheckCoverageDTO(
            check_name="document_validation",
            category="document_extraction",
            status=CheckCoverageStatus.COMPLETED,
            applicable=True,
        ),
        CheckCoverageDTO(
            check_name="document_text_extraction",
            category="document_extraction",
            status=(
                CheckCoverageStatus.COMPLETED
                if doc_payload.extraction_coverage == "full"
                else CheckCoverageStatus.PARTIAL
            ),
            applicable=True,
            detail=f"Extracted {len(doc_payload.extracted_text)} chars and {len(doc_payload.extracted_urls)} URL(s).",
        ),
        ocr_cov_entry,
        qr_cov_entry,
    ]

    if research_orchestrator is not None:
        research_pkg = await research_orchestrator.run_research(structured_claims)
    else:
        research_pkg = ResearchExecutionPackage(
            research_summary=ResearchSummaryDTO(
                provider="none",
                live_research_enabled=False,
                live_research_status="not_configured",
                status_reason=LIVE_RESEARCH_NOT_CONFIGURED,
            ),
            coverage_entries=[
                CheckCoverageDTO(
                    check_name="live_web_research",
                    category="live_research",
                    status=CheckCoverageStatus.SKIPPED,
                    applicable=bool(
                        structured_claims.organization.claimed_company_name
                        or structured_claims.document.certificate_or_reference_id
                    ),
                    detail=LIVE_RESEARCH_NOT_CONFIGURED,
                )
            ],
            limitations=[
                f"{LIVE_RESEARCH_NOT_CONFIGURED}: Live web search provider is not configured."
            ],
        )

    corr_engine = correlation_engine or DocumentCorrelationEngine()
    _, final_report = corr_engine.correlate_and_evaluate(
        claims=structured_claims,
        research_pkg=research_pkg,
        base_report=base_report,
        pre_coverage=pre_cov,
        extra_warnings=doc_payload.warnings,
    )

    extra_performed = list(final_report.checks_performed)
    if doc_payload.qr_coverage == "completed" and "document_qr_scan" not in extra_performed:
        extra_performed.append("document_qr_scan")
    extra_not_performed = list(final_report.checks_not_performed)
    if doc_payload.ocr_coverage in {"unavailable", "failed"}:
        extra_not_performed.append(f"document_ocr ({doc_payload.ocr_coverage})")
    if doc_payload.qr_coverage in {"unavailable", "failed"}:
        extra_not_performed.append(f"document_qr_scan ({doc_payload.qr_coverage})")

    return final_report.model_copy(
        update={
            "document_analysis": doc_dto,
            "checks_performed": list(dict.fromkeys(extra_performed)),
            "checks_not_performed": list(dict.fromkeys(extra_not_performed)),
        }
    )
