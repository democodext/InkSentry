"""Analysis API endpoints: /analyze/url, /analyze/email, /analyze/document, and universal /analyze."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, File, Form, UploadFile

from app.api.auth import AuthContext, require_client_auth
from app.core.exceptions import AuthorizationError, ConsentRequiredError, PayloadTooLargeError
from app.dependencies import (
    get_document_extractor,
    get_document_research_orchestrator,
    get_email_orchestrator,
    get_opportunity_orchestrator,
    get_scan_metadata_repo,
    get_url_scan_pipeline,
    get_user_assertion_repo,
)
from app.orchestrators.email_pipeline import EmailAnalysisOrchestrator
from app.orchestrators.opportunity_pipeline import OpportunityAnalysisOrchestrator
from app.orchestrators.url_pipeline import SharedUrlScanPipeline
from app.schemas.common import InputType, UserAssertionVerdict
from app.schemas.ingestion import ContentEnvelope, EmailAnalyzeRequest, UrlAnalyzeRequest
from app.schemas.responses import (
    EmailAttachmentMetaDTO,
    RiskReportResponse,
    UserReportAssertionDTO,
    UserReportAssertionRequest,
)
from app.security.pii_scrubber import PIIScrubber
from app.services.document_analysis import DocumentExtractionService, analyze_uploaded_document
from app.services.research_orchestrator import DocumentResearchOrchestrator
from app.storage.repositories import (
    SqliteScanMetadataRepository,
    SqliteUserAssertionRepository,
    UserAssertionRecord,
)

router = APIRouter(tags=["analyze"])

_FEEDBACK_DENIED_MSG = "Feedback access is not permitted for the specified scan."


async def bind_report_owner(
    metadata_repo: SqliteScanMetadataRepository,
    report: RiskReportResponse,
    auth: AuthContext,
) -> None:
    """Bind scan_audit_metadata ownership to the authenticated subject (or local-dev)."""
    owner_subject = auth.subject if auth.authenticated else "local-dev"
    await metadata_repo.bind_scan_owner(
        scan_id=str(report.scan_id),
        owner_subject=owner_subject,
        input_type=report.input_type.value,
        status=report.status.value,
        finding_codes=[f.signal_code for f in report.findings],
        checked_at=report.checked_at.isoformat(),
    )


async def _authorize_feedback_access(
    *,
    scan_id: str,
    auth: AuthContext,
    metadata_repo: SqliteScanMetadataRepository,
) -> None:
    """Enforce generic, non-revealing scan ownership for report feedback."""
    meta = await metadata_repo.get_by_scan_id(scan_id)
    if auth.authenticated:
        if meta is None or not meta.owner_subject or meta.owner_subject != auth.subject:
            raise AuthorizationError(_FEEDBACK_DENIED_MSG)
        return

    # Local dev_open keeps unauthenticated workflows compatible while protecting real tester scans.
    if meta is not None and meta.owner_subject not in {None, "local-dev"}:
        raise AuthorizationError(_FEEDBACK_DENIED_MSG)


@router.post("/analyze/url", response_model=RiskReportResponse)
async def analyze_url(
    payload: UrlAnalyzeRequest,
    auth: AuthContext = Depends(require_client_auth),
    pipeline: SharedUrlScanPipeline = Depends(get_url_scan_pipeline),
    metadata_repo: SqliteScanMetadataRepository = Depends(get_scan_metadata_repo),
) -> RiskReportResponse:
    """Analyze a single URL via the shared Stage 2 URL Threat Intelligence pipeline."""
    envelope = payload.to_content_envelope()
    report = await pipeline.analyze_envelope(envelope)
    await bind_report_owner(metadata_repo, report, auth)
    return report


@router.post("/analyze/email", response_model=RiskReportResponse)
async def analyze_email(
    payload: EmailAnalyzeRequest,
    auth: AuthContext = Depends(require_client_auth),
    email_orchestrator: EmailAnalysisOrchestrator = Depends(get_email_orchestrator),
    metadata_repo: SqliteScanMetadataRepository = Depends(get_scan_metadata_repo),
) -> RiskReportResponse:
    """Analyze a user-submitted email including headers, SPF/DKIM/DMARC, links, and recruitment claims."""
    envelope = payload.to_content_envelope()
    attachments = [
        EmailAttachmentMetaDTO(
            filename=a.filename,
            mime_type=a.mime_type,
            size_bytes=a.size_bytes,
        )
        for a in payload.attachments
    ]
    report = await email_orchestrator.analyze_email(envelope, attachments=attachments)
    await bind_report_owner(metadata_repo, report, auth)
    return report


@router.post("/analyze/document", response_model=RiskReportResponse)
async def analyze_document(
    file: UploadFile = File(...),
    consent_granted: bool = Form(True),
    ai_consent: bool = Form(False),
    auth: AuthContext = Depends(require_client_auth),
    extractor: DocumentExtractionService = Depends(get_document_extractor),
    opportunity_orchestrator: OpportunityAnalysisOrchestrator = Depends(
        get_opportunity_orchestrator
    ),
    research_orchestrator: DocumentResearchOrchestrator = Depends(
        get_document_research_orchestrator
    ),
    metadata_repo: SqliteScanMetadataRepository = Depends(get_scan_metadata_repo),
) -> RiskReportResponse:
    """Analyze a user-uploaded document or image in memory without storing raw file contents."""
    if not consent_granted:
        raise ConsentRequiredError("Explicit user consent (consent_granted=true) is required.")

    max_bytes = getattr(extractor, "_max_bytes", 5_242_880)
    chunks: list[bytes] = []
    total_read = 0
    while True:
        chunk = await file.read(65_536)
        if not chunk:
            break
        total_read += len(chunk)
        if total_read > max_bytes:
            raise PayloadTooLargeError(
                f"Uploaded document exceeds maximum allowed size of {max_bytes} bytes."
            )
        chunks.append(chunk)

    report = await analyze_uploaded_document(
        filename=file.filename or "document.pdf",
        raw_bytes=b"".join(chunks),
        content_type=file.content_type,
        extractor=extractor,
        opportunity_orchestrator=opportunity_orchestrator,
        ai_consent=ai_consent,
        research_orchestrator=research_orchestrator,
    )
    await bind_report_owner(metadata_repo, report, auth)
    return report


@router.post("/analyze", response_model=RiskReportResponse)
async def analyze_envelope(
    envelope: ContentEnvelope,
    auth: AuthContext = Depends(require_client_auth),
    url_pipeline: SharedUrlScanPipeline = Depends(get_url_scan_pipeline),
    opportunity_orchestrator: OpportunityAnalysisOrchestrator = Depends(
        get_opportunity_orchestrator
    ),
    email_orchestrator: EmailAnalysisOrchestrator = Depends(get_email_orchestrator),
    metadata_repo: SqliteScanMetadataRepository = Depends(get_scan_metadata_repo),
) -> RiskReportResponse:
    """Universal ingestion endpoint routing URL, Email, Page, Text, and Opportunity envelopes."""
    if envelope.input_type == InputType.URL and not (envelope.text_content or "").strip():
        report = await url_pipeline.analyze_envelope(envelope)
    elif envelope.input_type == InputType.EMAIL:
        report = await email_orchestrator.analyze_email(envelope)
    else:
        report = await opportunity_orchestrator.analyze_envelope(envelope)
    await bind_report_owner(metadata_repo, report, auth)
    return report


@router.post("/reports/feedback", response_model=UserReportAssertionDTO)
async def submit_user_report_assertion(
    payload: UserReportAssertionRequest,
    auth: AuthContext = Depends(require_client_auth),
    repo: SqliteUserAssertionRepository = Depends(get_user_assertion_repo),
    metadata_repo: SqliteScanMetadataRepository = Depends(get_scan_metadata_repo),
) -> UserReportAssertionDTO:
    """Record a user-submitted scan assessment strictly separate from ThreatIntel verdicts."""
    await _authorize_feedback_access(
        scan_id=str(payload.scan_id),
        auth=auth,
        metadata_repo=metadata_repo,
    )
    now = datetime.now(timezone.utc)
    assertion_id = uuid4()
    redacted_note = PIIScrubber().scrub(payload.note).scrubbed_text if payload.note else None
    owner_subject = auth.subject if auth.authenticated else "local-dev"

    await repo.save_assertion(
        UserAssertionRecord(
            assertion_id=str(assertion_id),
            scan_id=str(payload.scan_id),
            verdict=payload.verdict.value,
            context_category=payload.context_category.value if payload.context_category else None,
            redacted_note=redacted_note,
            reported_at=now.isoformat(),
            owner_subject=owner_subject,
        )
    )
    return UserReportAssertionDTO(
        assertion_id=assertion_id,
        scan_id=payload.scan_id,
        verdict=payload.verdict,
        note=redacted_note,
        reported_at=now,
    )


@router.get("/reports/{scan_id}/feedback", response_model=list[UserReportAssertionDTO])
async def list_user_report_assertions(
    scan_id: UUID,
    auth: AuthContext = Depends(require_client_auth),
    repo: SqliteUserAssertionRepository = Depends(get_user_assertion_repo),
    metadata_repo: SqliteScanMetadataRepository = Depends(get_scan_metadata_repo),
) -> list[UserReportAssertionDTO]:
    """List user assertions for a given scan_id (never treated as verified ThreatIntel)."""
    await _authorize_feedback_access(
        scan_id=str(scan_id),
        auth=auth,
        metadata_repo=metadata_repo,
    )
    records = await repo.list_for_scan(
        str(scan_id),
        owner_subject=auth.subject if auth.authenticated else None,
    )
    return [
        UserReportAssertionDTO(
            assertion_id=UUID(rec.assertion_id),
            scan_id=UUID(rec.scan_id),
            verdict=UserAssertionVerdict(rec.verdict),
            note=rec.redacted_note,
            reported_at=datetime.fromisoformat(rec.reported_at),
        )
        for rec in records
    ]
