"""User-controlled PDF and plain-text document ingestion & safe extraction."""

from __future__ import annotations

from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path
import re

from pypdf import PdfReader
from pypdf.errors import PdfReadError

from datetime import datetime, timezone
from uuid import uuid4

from app.core.exceptions import DocumentValidationError, PayloadTooLargeError
from app.orchestrators.opportunity_pipeline import OpportunityAnalysisOrchestrator
from app.risk.policy import compute_coverage_ratio, merge_check_coverage
from app.schemas.common import CheckCoverageStatus, ContextCategory, IngestionSource, InputType, RiskStatus
from app.schemas.ingestion import (
    ConsentMetadata,
    ContentEnvelope,
    ExtractedLinkHint,
    SourceProvenance,
)
from app.schemas.responses import CheckCoverageDTO, DocumentAnalysisDTO, RiskReportResponse

_MAX_EXTRACTED_TEXT_CHARS = 45_000
_URL_RE = re.compile(r"(?:https?|hxxps?)://[^\s<>\"'`)\]]+", re.I)


@dataclass(frozen=True, slots=True)
class ExtractedDocumentPayload:
    """In-memory extracted document text, URLs, and coverage metadata."""

    filename: str
    document_type: str
    file_size_bytes: int
    page_count: int | None
    extracted_text: str
    extracted_urls: list[str] = field(default_factory=list)
    extraction_coverage: str = "full"
    warnings: list[str] = field(default_factory=list)


class DocumentExtractionService:
    """Safely extracts text and embedded URI annotations from user-uploaded PDF and TXT files."""

    def __init__(
        self,
        *,
        max_document_bytes: int = 5_242_880,
        max_pdf_pages: int = 15,
    ) -> None:
        self._max_bytes = max_document_bytes
        self._max_pdf_pages = max_pdf_pages

    def extract_from_bytes(self, *, filename: str, raw_bytes: bytes) -> ExtractedDocumentPayload:
        """Validate file type/magic bytes, enforce size/page limits, and extract text in memory."""
        safe_name = Path(filename or "uploaded_document").name[:255] or "uploaded_document"
        ext = Path(safe_name).suffix.lower()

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

        raise DocumentValidationError(
            f"Unsupported document extension '{ext or 'none'}'. Only .pdf and .txt files are supported."
        )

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
        coverage = "full"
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
        )

    def _extract_pdf(
        self,
        filename: str,
        raw_bytes: bytes,
        size_bytes: int,
    ) -> ExtractedDocumentPayload:
        # Magic-byte validation: PDF files start with %PDF- (allow leading whitespace/BOM)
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
        warnings: list[str] = []

        for page in reader.pages:
            if not text_capped:
                try:
                    txt = page.extract_text() or ""
                    stripped = txt.strip()
                    if stripped:
                        remaining = _MAX_EXTRACTED_TEXT_CHARS - extracted_chars
                        if len(stripped) > remaining:
                            page_texts.append(stripped[:remaining])
                            extracted_chars += remaining
                            text_capped = True
                        else:
                            page_texts.append(stripped)
                            extracted_chars += len(stripped)
                except Exception:
                    warnings.append("One or more PDF pages had unreadable text streams.")

            # Extract link annotations safely as untrusted URLs without executing actions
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

        combined = "\n\n".join(page_texts).strip()
        for match in _URL_RE.findall(combined):
            cleaned_url = match.rstrip(".,;:!?)")
            if cleaned_url not in extracted_urls:
                extracted_urls.append(cleaned_url)

        coverage = "full"
        if not combined and not extracted_urls:
            coverage = "empty"
            warnings.append(
                "PDF yielded no extractable text (it may be scanned/image-only without embedded text)."
            )
        elif text_capped or len(combined) > _MAX_EXTRACTED_TEXT_CHARS:
            combined = combined[:_MAX_EXTRACTED_TEXT_CHARS]
            coverage = "partial"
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
        )


async def analyze_uploaded_document(
    *,
    filename: str,
    raw_bytes: bytes,
    extractor: DocumentExtractionService,
    opportunity_orchestrator: OpportunityAnalysisOrchestrator,
    ai_consent: bool = False,
) -> RiskReportResponse:
    """Extract document in memory and route through OpportunityAnalysisOrchestrator."""
    doc_payload = extractor.extract_from_bytes(filename=filename, raw_bytes=raw_bytes)
    doc_dto = DocumentAnalysisDTO(
        filename=doc_payload.filename,
        document_type=doc_payload.document_type,  # type: ignore[arg-type]
        file_size_bytes=doc_payload.file_size_bytes,
        page_count=doc_payload.page_count,
        extracted_chars=len(doc_payload.extracted_text),
        extraction_coverage=doc_payload.extraction_coverage,  # type: ignore[arg-type]
        extracted_urls_count=len(doc_payload.extracted_urls),
        warnings=doc_payload.warnings,
    )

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
            CheckCoverageDTO(
                check_name="opportunity_analysis",
                category="content_analysis",
                status=CheckCoverageStatus.SKIPPED,
                applicable=True,
                detail="Skipped because document was empty.",
            ),
            CheckCoverageDTO(
                check_name="url_threat_intelligence",
                category="threat_intel",
                status=CheckCoverageStatus.SKIPPED,
                applicable=True,
                detail="No URLs extracted from document.",
            ),
        ]
        return RiskReportResponse(
            scan_id=uuid4(),
            input_type=InputType.TEXT,
            context_category=ContextCategory.UNKNOWN,
            status=RiskStatus.UNABLE_TO_VERIFY,
            summary=(
                f"Uploaded {doc_payload.document_type.upper()} document '{doc_payload.filename}' "
                "contained no extractable text or URLs."
            ),
            document_analysis=doc_dto,
            checks_performed=["document_validation", "document_text_extraction"],
            checks_not_performed=["opportunity_analysis", "url_threat_intelligence"],
            check_coverage=empty_cov,
            coverage_ratio=compute_coverage_ratio(empty_cov),
            confidence_limitations=doc_payload.warnings
            or ["No readable text or links could be extracted from the uploaded document."],
            recommended_action=(
                "Do not trust an unreadable or image-only document blindly. "
                "Copy and submit verifiable company domains or offer text manually."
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

    report = await opportunity_orchestrator.analyze_envelope(envelope)
    combined_limitations = list(dict.fromkeys(list(report.confidence_limitations) + doc_payload.warnings))
    doc_cov = merge_check_coverage(
        [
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
        ]
        + list(report.check_coverage)
    )
    return report.model_copy(
        update={
            "document_analysis": doc_dto,
            "check_coverage": doc_cov,
            "coverage_ratio": compute_coverage_ratio(doc_cov),
            "confidence_limitations": combined_limitations,
        }
    )
