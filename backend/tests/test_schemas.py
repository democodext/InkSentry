"""Tests for strict Pydantic v2 Stage 0 ingestion, evidence ledger, and report contracts."""

from datetime import datetime, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.schemas.common import (
    CheckCoverageStatus,
    ContextCategory,
    EvidenceStrength,
    IngestionSource,
    InputType,
    RiskStatus,
    Severity,
    SourceType,
)
from app.schemas.ingestion import ConsentMetadata, ContentEnvelope, ExtractedLinkHint, SourceProvenance
from app.schemas.responses import (
    ClaimsDTO,
    ErrorBodyDTO,
    ErrorResponse,
    FindingDTO,
    RiskReportResponse,
    UrlScanDTO,
)


def test_content_envelope_requires_explicit_consent_and_payload() -> None:
    with pytest.raises(ValidationError):
        ConsentMetadata(consent_granted=False)

    with pytest.raises(ValidationError):
        ContentEnvelope(
            input_type=InputType.PAGE,
            provenance=SourceProvenance(source=IngestionSource.BROWSER_PAGE),
            consent=ConsentMetadata(consent_granted=True),
        )

    envelope = ContentEnvelope(
        input_type=InputType.PAGE,
        provenance=SourceProvenance(
            source=IngestionSource.BROWSER_PAGE,
            page_url="https://careers.example.com/intern",
            page_title="Internships",
        ),
        consent=ConsentMetadata(consent_granted=True, consent_scope="on_demand_scan"),
        text_content="Apply at our official portal.",
        extracted_links=[
            ExtractedLinkHint(url="https://careers.example.com/apply", anchor_text="Apply")
        ],
    )
    assert envelope.consent.consented_at.tzinfo == timezone.utc
    assert len(envelope.extracted_links) == 1


def test_risk_report_and_evidence_ledger_schema_accepts_valid_contract() -> None:
    naive_now = datetime(2026, 12, 11, 15, 30, 0)
    finding = FindingDTO(
        signal_code="RULE_TYPOSQUAT_01",
        title="Lookalike domain",
        description="Domain mimics a known brand.",
        severity=Severity.HIGH,
        evidence_strength=EvidenceStrength.STRONG,
        source_type=SourceType.DETERMINISTIC_RULE,
        source_reference="Rule:TYPOSQUAT_01",
        observed_at=naive_now,
        checked_at=naive_now,
        method="levenshtein_brand_check",
        coverage=CheckCoverageStatus.COMPLETED,
        correlation_group="domain_impersonation",
    )
    assert finding.code == "RULE_TYPOSQUAT_01"

    report = RiskReportResponse(
        scan_id=uuid4(),
        input_type=InputType.URL,
        context_category=ContextCategory.URL,
        status=RiskStatus.HIGH_RISK_SUSPICIOUS,
        summary="Lookalike domain detected.",
        claims=ClaimsDTO(source_platform="whatsapp"),
        findings=[finding],
        urls=[
            UrlScanDTO(
                raw_url="https://amaz0n-intern.example/verify",
                normalized_url="https://amaz0n-intern.example/verify",
                url_status=RiskStatus.HIGH_RISK_SUSPICIOUS,
                finding_codes=["RULE_TYPOSQUAT_01"],
            )
        ],
        checks_performed=["url_normalization", "deterministic_rules"],
        checks_not_performed=["threat_intel_live"],
        confidence_limitations=["Threat intelligence returned no match."],
        recommended_action="Do not open this link.",
        checked_at=naive_now,
    )

    assert report.checked_at.tzinfo == timezone.utc
    assert report.findings[0].checked_at.tzinfo == timezone.utc
    assert report.findings[0].observed_at.tzinfo == timezone.utc
    assert report.status == RiskStatus.HIGH_RISK_SUSPICIOUS


def test_strict_schemas_forbid_unapproved_fields_like_scam_probability() -> None:
    with pytest.raises(ValidationError):
        RiskReportResponse(
            scan_id=uuid4(),
            input_type=InputType.URL,
            status=RiskStatus.NEEDS_VERIFICATION,
            summary="Needs verification.",
            recommended_action="Verify via official website.",
            checked_at=datetime.now(timezone.utc),
            scam_probability=97,  # type: ignore[call-arg]
        )


def test_error_response_contract() -> None:
    err = ErrorResponse(
        error=ErrorBodyDTO(
            code="VALIDATION_ERROR",
            message="Invalid input.",
            correlation_id="req-1234",
            details=[],
        )
    )
    assert err.error.code == "VALIDATION_ERROR"
