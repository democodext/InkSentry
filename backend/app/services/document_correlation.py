"""Deterministic document claim correlation engine and RiskPolicyEngine integrator."""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Literal
from urllib.parse import urlsplit

from app.risk.policy import (
    CoverageTelemetry,
    RiskPolicyEngine,
    compute_coverage_ratio,
    deduplicate_correlated_findings,
    merge_check_coverage,
)
from app.schemas.common import (
    CheckCoverageStatus,
    EvidenceStrength,
    RiskStatus,
    Severity,
    SourceType,
    VerificationStatus,
)
from app.schemas.document_research import (
    DocumentEvidenceItemDTO,
    DocumentVerificationDTO,
    StructuredDocumentClaimsDTO,
    VerificationQuestionResultDTO,
)
from app.schemas.responses import CheckCoverageDTO, FindingDTO, RiskReportResponse
from app.services.research_orchestrator import ResearchExecutionPackage

_DATE_FORMATS = (
    "%Y-%m-%d",
    "%d-%m-%Y",
    "%d/%m/%Y",
    "%d %b %Y",
    "%d %B %Y",
    "%b %d, %Y",
    "%B %d, %Y",
)
_FREE_WEBMAIL = frozenset({"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "proton.me", "protonmail.com"})
_NEGATIVE_CERT_RE = re.compile(
    r"\b(?:not found|invalid certificate|certificate is invalid|revoked|cancelled|no matching record|does not exist|forged|fake certificate)\b",
    re.I,
)
_INACTIVE_CORP_RE = re.compile(
    r"\b(?:struck off|dissolved|liquidated|strike off|defunct|inactive)\b",
    re.I,
)
_POSITIVE_CORP_RE = re.compile(r"\b(?:active|incorporated|registered|good standing)\b", re.I)


def _parse_date(raw: str | None) -> datetime | None:
    if not raw:
        return None
    cleaned = re.sub(r"\s+", " ", raw.strip().rstrip("."))
    for fmt in _DATE_FORMATS:
        try:
            dt = datetime.strptime(cleaned, fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _token_overlap(name: str | None, text: str) -> bool:
    if not name:
        return False
    stop = {"private", "limited", "pvt", "ltd", "inc", "llp", "corp", "corporation", "technologies", "solutions", "systems", "the", "and"}
    tokens = [t.lower() for t in re.findall(r"[A-Za-z0-9]{3,}", name) if t.lower() not in stop]
    if not tokens:
        tokens = [t.lower() for t in re.findall(r"[A-Za-z0-9]{2,}", name)]
    if not tokens:
        return False
    low = text.lower()
    hits = sum(1 for t in tokens if t in low)
    return hits >= max(1, (len(tokens) + 1) // 2)


class DocumentCorrelationEngine:
    """Correlates structured claims against retrieved research and enforces deterministic policy."""

    def __init__(self, risk_policy: RiskPolicyEngine | None = None) -> None:
        self._risk_policy = risk_policy or RiskPolicyEngine()

    def correlate_and_evaluate(
        self,
        *,
        claims: StructuredDocumentClaimsDTO,
        research_pkg: ResearchExecutionPackage,
        base_report: RiskReportResponse,
        pre_coverage: list[CheckCoverageDTO],
        extra_warnings: list[str] | None = None,
    ) -> tuple[DocumentVerificationDTO, RiskReportResponse]:
        """Correlate claims with live research, generate Evidence Ledger findings, and run RiskPolicyEngine."""
        now = datetime.now(timezone.utc)
        org = claims.organization
        issuer = claims.issuer
        doc = claims.document

        doc_findings: list[FindingDTO] = []
        verified_claims: list[str] = []
        contradictions: list[str] = []
        unresolved_claims: list[str] = []
        unavailable_checks: list[str] = []
        limitations = list(
            dict.fromkeys(
                list(base_report.confidence_limitations)
                + list(research_pkg.limitations)
                + list(extra_warnings or [])
            )
        )

        # 1. Inspect and refine evidence relationships from retrieved research + snapshots
        refined_evidence: list[DocumentEvidenceItemDTO] = []
        has_authoritative_org = False
        has_reputable_org = False
        has_org_contradiction = False
        has_official_cert_confirm = False
        has_company_cert_confirm = False
        has_cert_contradiction = False
        cert_portal_manual = False

        company_name = org.legal_company_name or org.claimed_company_name
        reg_num = org.company_registration_number
        cert_id = doc.certificate_or_reference_id

        for item in research_pkg.evidence_items:
            snap = research_pkg.public_snapshots.get(item.source_url or "")
            combined_text = item.extracted_fact
            if snap and snap.retrieval_status == "completed":
                combined_text = f"{item.extracted_fact}\n{snap.title or ''}\n{snap.text_excerpt}"
            elif snap and snap.retrieval_status in {"manual_required", "blocked_ssrf", "timed_out"}:
                if item.claim_id == "certificate_verification":
                    cert_portal_manual = True

            new_rel = item.relationship
            new_status = item.retrieval_status
            item_limits = list(item.limitations)
            if snap and snap.retrieval_status in {"manual_required", "blocked_ssrf", "timed_out"}:
                new_status = "unavailable" if snap.retrieval_status != "timed_out" else "failed"
                if snap.error_reason and snap.error_reason not in item_limits:
                    item_limits.append(snap.error_reason)

            # Registration / corporate checks
            if item.claim_id in {"organization_registration", "organization_existence", "accreditation_check"}:
                if item.source_type == "official_primary" and item.retrieval_status == "completed":
                    if _INACTIVE_CORP_RE.search(combined_text) and _token_overlap(company_name, combined_text):
                        new_rel = "contradicts"
                        has_org_contradiction = True
                        contradictions.append(
                            f"Official record indicates '{company_name}' is dissolved or inactive."
                        )
                    elif reg_num and reg_num.lower() in combined_text.lower() and not _token_overlap(company_name, combined_text):
                        new_rel = "contradicts"
                        has_org_contradiction = True
                        contradictions.append(
                            f"Registration number '{reg_num}' appears under a different entity name in official records."
                        )
                    elif _token_overlap(company_name, combined_text) and (
                        not reg_num or reg_num.lower() in combined_text.lower() or _POSITIVE_CORP_RE.search(combined_text)
                    ):
                        new_rel = "supports"
                        has_authoritative_org = True
                elif item.source_type == "independent_reputable" and _token_overlap(company_name, combined_text):
                    new_rel = "supports"
                    has_reputable_org = True
                elif item.source_type == "user_review_or_complaint":
                    # Never definitive proof
                    new_rel = "inconclusive"

            # Certificate / issuer verification
            if item.claim_id == "certificate_verification":
                if cert_id and _NEGATIVE_CERT_RE.search(combined_text) and item.source_type in {"official_primary", "company_controlled"}:
                    new_rel = "contradicts"
                    has_cert_contradiction = True
                    contradictions.append(
                        f"Verification portal explicitly reported certificate/reference ID '{cert_id}' as invalid or not found."
                    )
                elif cert_id and cert_id.lower() in combined_text.lower() and item.source_type in {"official_primary", "company_controlled"}:
                    if snap is None or snap.retrieval_status == "completed":
                        new_rel = "supports"
                        if item.source_type == "official_primary":
                            has_official_cert_confirm = True
                        else:
                            has_company_cert_confirm = True

            # Domain corroboration
            if item.claim_id == "domain_corroboration":
                if org.company_domain and org.company_domain.lower() in combined_text.lower() and _token_overlap(company_name, combined_text):
                    if item.source_type in {"official_primary", "independent_reputable", "company_controlled"}:
                        new_rel = "supports"
                        if item.source_type == "independent_reputable":
                            has_reputable_org = True

            refined_evidence.append(
                item.model_copy(
                    update={
                        "relationship": new_rel,
                        "retrieval_status": new_status,
                        "limitations": item_limits[:10],
                    }
                )
            )

        # 2. Correlation checks & deterministic FindingDTO emission
        # A. Organization/registration contradiction
        if has_org_contradiction:
            doc_findings.append(
                FindingDTO(
                    signal_code="DOC_COMPANY_REGISTRATION_MISMATCH",
                    title="Organization Registration Contradiction Detected",
                    description=(
                        f"Retrieved official records contradict the claimed organization name ('{company_name}') "
                        "or registration status."
                    ),
                    severity=Severity.HIGH,
                    evidence_strength=EvidenceStrength.STRONG,
                    source_type=SourceType.OFFICIAL_CORROBORATION,
                    source_reference="DocumentCorrelation:OfficialRegistry",
                    checked_at=now,
                    method="live_research_correlation",
                    confidence="high",
                    correlation_group="doc_organization_identity",
                    recommended_action="Do not rely on this document; verify legal entity records directly on official registries.",
                )
            )

        # B. Certificate portal contradiction
        if has_cert_contradiction:
            doc_findings.append(
                FindingDTO(
                    signal_code="DOC_CERTIFICATE_CONTRADICTED",
                    title="Certificate or Reference ID Rejected by Portal",
                    description=(
                        f"The verification portal explicitly reported certificate/reference ID '{cert_id}' "
                        "as not found, invalid, or revoked."
                    ),
                    severity=Severity.HIGH,
                    evidence_strength=EvidenceStrength.STRONG,
                    source_type=SourceType.OFFICIAL_CORROBORATION,
                    source_reference="DocumentCorrelation:CertificatePortal",
                    checked_at=now,
                    method="live_research_correlation",
                    confidence="high",
                    correlation_group="doc_certificate_validity",
                    recommended_action="Contact the issuing institution through its official website before accepting this document.",
                )
            )

        # C. Issuer domain mismatch / free webmail issuer
        comp_dom = (org.company_domain or "").lower()
        iss_dom = (issuer.issuer_domain or "").lower()
        if iss_dom and iss_dom in _FREE_WEBMAIL and company_name:
            contradictions.append(
                f"Document lists a free webmail address ({iss_dom}) as issuer contact for '{company_name}'."
            )
            doc_findings.append(
                FindingDTO(
                    signal_code="DOC_ISSUER_FREE_WEBMAIL",
                    title="Issuer Uses Free Webmail Address",
                    description=(
                        f"The uploaded document claims '{company_name}' but identifies issuer domain '{iss_dom}'."
                    ),
                    severity=Severity.MEDIUM,
                    evidence_strength=EvidenceStrength.MODERATE,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="DocumentCorrelation:DomainMatch",
                    checked_at=now,
                    method="deterministic_rule",
                    confidence="high",
                    correlation_group="doc_issuer_domain",
                )
            )
        elif comp_dom and iss_dom and comp_dom != iss_dom and not iss_dom.endswith(f".{comp_dom}") and not comp_dom.endswith(f".{iss_dom}"):
            contradictions.append(f"Issuer domain '{iss_dom}' differs from claimed company domain '{comp_dom}'.")
            doc_findings.append(
                FindingDTO(
                    signal_code="DOC_DOMAIN_MISMATCH",
                    title="Claimed Company and Issuer Domains Differ",
                    description=(
                        f"Claimed company domain ('{comp_dom}') does not match issuer domain ('{iss_dom}')."
                    ),
                    severity=Severity.MEDIUM,
                    evidence_strength=EvidenceStrength.MODERATE,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="DocumentCorrelation:DomainMatch",
                    checked_at=now,
                    method="deterministic_rule",
                    confidence="medium",
                    correlation_group="doc_issuer_domain",
                )
            )

        # D. QR / embedded URL safety or mismatch
        bad_urls = [
            ex.url_dto
            for ex in research_pkg.url_executions
            if ex.url_dto.url_status in {RiskStatus.KNOWN_MALICIOUS, RiskStatus.HIGH_RISK_SUSPICIOUS}
        ]
        if bad_urls:
            contradictions.append(
                f"Embedded/QR link '{bad_urls[0].raw_url}' flagged as {bad_urls[0].url_status.value}."
            )
            doc_findings.append(
                FindingDTO(
                    signal_code="DOC_QR_OR_URL_SUSPICIOUS",
                    title="Suspicious QR Code or Embedded Document Link",
                    description=(
                        f"Document link '{bad_urls[0].raw_url}' triggered threat/impersonation signals "
                        f"({bad_urls[0].url_status.value})."
                    ),
                    severity=Severity.HIGH,
                    evidence_strength=EvidenceStrength.STRONG,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="DocumentCorrelation:QRUrlScan",
                    checked_at=now,
                    method="url_pipeline_correlation",
                    confidence="high",
                    correlation_group="doc_url_destination",
                )
            )
        elif doc.qr_code_contents and comp_dom:
            for qr_val in doc.qr_code_contents:
                if qr_val.lower().startswith(("http://", "https://")):
                    q_host = (urlsplit(qr_val).hostname or "").lower().removeprefix("www.")
                    if q_host and q_host != comp_dom and not q_host.endswith(f".{comp_dom}"):
                        contradictions.append(
                            f"QR code points to external domain '{q_host}' instead of '{comp_dom}'."
                        )
                        doc_findings.append(
                            FindingDTO(
                                signal_code="DOC_QR_DESTINATION_MISMATCH",
                                title="QR Code Destination Differs from Claimed Domain",
                                description=(
                                    f"Decoded QR URL targets '{q_host}', which does not belong to claimed domain '{comp_dom}'."
                                ),
                                severity=Severity.MEDIUM,
                                evidence_strength=EvidenceStrength.MODERATE,
                                source_type=SourceType.DETERMINISTIC_RULE,
                                source_reference="DocumentCorrelation:QRUrlScan",
                                checked_at=now,
                                method="deterministic_rule",
                                confidence="high",
                                correlation_group="doc_url_destination",
                            )
                        )
                        break

        # E. Conflicting dates / Expired document
        issue_dt = _parse_date(doc.issue_date)
        expiry_dt = _parse_date(doc.expiry_date)
        date_conflict = False
        is_expired = False
        if issue_dt and expiry_dt and expiry_dt < issue_dt:
            date_conflict = True
            contradictions.append(
                f"Expiry date ({doc.expiry_date}) precedes issue date ({doc.issue_date})."
            )
            doc_findings.append(
                FindingDTO(
                    signal_code="DOC_CONFLICTING_DATES",
                    title="Document Dates Contradict Each Other",
                    description=(
                        f"Document expiry date '{doc.expiry_date}' is earlier than issue date '{doc.issue_date}'."
                    ),
                    severity=Severity.HIGH,
                    evidence_strength=EvidenceStrength.STRONG,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="DocumentCorrelation:DateConsistency",
                    checked_at=now,
                    method="deterministic_rule",
                    confidence="high",
                    correlation_group="doc_date_consistency",
                )
            )
        elif expiry_dt and expiry_dt < now:
            is_expired = True
            contradictions.append(f"Document validity expired on {doc.expiry_date}.")
            doc_findings.append(
                FindingDTO(
                    signal_code="DOC_DOCUMENT_EXPIRED",
                    title="Document Validity Date Has Expired",
                    description=f"The stated expiry/valid-until date ({doc.expiry_date}) is in the past.",
                    severity=Severity.MEDIUM,
                    evidence_strength=EvidenceStrength.MODERATE,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="DocumentCorrelation:DateConsistency",
                    checked_at=now,
                    method="deterministic_rule",
                    confidence="high",
                    correlation_group="doc_date_consistency",
                )
            )

        # F. Prompt-injection defense notice (never lets document text alter verdict logic)
        if claims.prompt_injection_signals:
            limitations.append(
                "Prompt-injection patterns detected in document text and isolated as untrusted data."
            )
            doc_findings.append(
                FindingDTO(
                    signal_code="DOC_PROMPT_INJECTION_DETECTED",
                    title="Embedded Prompt-Injection Text Detected",
                    description=(
                        "Document text contained instruction-like phrases attempting to manipulate automated classification; "
                        "these were strictly ignored by deterministic policy."
                    ),
                    severity=Severity.MEDIUM,
                    evidence_strength=EvidenceStrength.MODERATE,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="PromptDefenseBoundary",
                    checked_at=now,
                    method="prompt_defense",
                    confidence="high",
                    correlation_group="prompt_injection",
                )
            )

        # G. Community complaints -> supporting signal only (never strong proof)
        if any(e.source_type == "user_review_or_complaint" for e in refined_evidence):
            doc_findings.append(
                FindingDTO(
                    signal_code="DOC_COMMUNITY_REVIEW_SIGNAL",
                    title="Public User Discussions Found",
                    description="Public reviews or discussions reference the claimed entity; treat as supporting context only.",
                    severity=Severity.LOW,
                    evidence_strength=EvidenceStrength.WEAK,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="DocumentCorrelation:CommunitySignal",
                    checked_at=now,
                    method="live_research_correlation",
                    confidence="low",
                    correlation_group="doc_community_reviews",
                )
            )

        # 3. Answer the 7 independent verification questions
        live_active = research_pkg.research_summary.live_research_enabled and (
            research_pkg.research_summary.live_research_status in {"completed", "partial"}
        )

        # Q1: Does the organization exist?
        if has_org_contradiction:
            q1_status: Literal["verified", "contradicted", "unresolved", "unavailable", "manual_required"] = "contradicted"
            q1_summary = f"Official registry evidence contradicts or marks '{company_name or 'claimed entity'}' inactive."
        elif has_authoritative_org or has_reputable_org:
            q1_status = "verified"
            q1_summary = f"Public sources corroborate the existence of '{company_name}'."
            verified_claims.append(f"Organization existence corroborated for '{company_name}'.")
        elif not company_name:
            q1_status = "unresolved"
            q1_summary = "No company or organization name was extracted from the document."
            unresolved_claims.append("Organization name not found in document.")
        elif not live_active:
            q1_status = "unavailable"
            q1_summary = f"Could not check external sources for '{company_name}' ({research_pkg.research_summary.status_reason})."
            unavailable_checks.append("Organization existence live web check")
        else:
            q1_status = "unresolved"
            q1_summary = f"No authoritative record retrieved confirming '{company_name}'."
            unresolved_claims.append(f"Organization existence for '{company_name}' remains unverified.")

        # Q2: Legally registered?
        if has_org_contradiction:
            q2_status: Literal["verified", "contradicted", "unresolved", "unavailable", "manual_required"] = "contradicted"
            q2_summary = "Legal registration record contradicts claimed entity or shows inactive status."
        elif has_authoritative_org:
            q2_status = "verified"
            q2_summary = "Official government/primary registry record supports corporate registration."
            verified_claims.append("Corporate registration supported by official registry record.")
        elif reg_num and not live_active:
            q2_status = "unavailable"
            q2_summary = f"Registration number '{reg_num}' could not be checked against official registries without live research."
            unavailable_checks.append("Official registry lookup (MCA / corporate database)")
        else:
            q2_status = "unresolved" if reg_num or company_name else "unavailable"
            q2_summary = (
                f"Registration number '{reg_num}' could not be confirmed from open primary records."
                if reg_num
                else "No corporate registration number stated or verified in official registries."
            )
            unresolved_claims.append("Legal corporate registration unverified.")

        # Q3: Claimed website belongs to organization?
        website_corroborated = any(
            ex.url_dto.dns_resolved and comp_dom and (ex.url_dto.final_domain or "").lower() == comp_dom
            for ex in research_pkg.url_executions
        ) or (
            base_report.company_verification is not None
            and base_report.company_verification.status == VerificationStatus.CORROBORATED
        )
        if bad_urls:
            q3_status: Literal["verified", "contradicted", "unresolved", "unavailable", "manual_required"] = "contradicted"
            q3_summary = "Embedded domain or redirect destination triggered suspicious/malicious indicators."
        elif website_corroborated and has_reputable_org:
            q3_status = "verified"
            q3_summary = f"Domain '{comp_dom}' resolves and aligns with independent public references."
            verified_claims.append(f"Official domain '{comp_dom}' corroborated.")
        elif website_corroborated:
            q3_status = "unresolved"
            q3_summary = f"Domain '{comp_dom}' resolves, but independent ownership linkage is incomplete."
            unresolved_claims.append(f"Ownership linkage for domain '{comp_dom}' needs independent confirmation.")
        else:
            q3_status = "unresolved" if comp_dom else "unavailable"
            q3_summary = "No verifiable official company domain was confirmed."
            if comp_dom:
                unresolved_claims.append(f"Company domain '{comp_dom}' unverified.")

        # Q4: Issuer authorized?
        if iss_dom and iss_dom in _FREE_WEBMAIL or any(f.signal_code == "DOC_DOMAIN_MISMATCH" for f in doc_findings):
            q4_status: Literal["verified", "contradicted", "unresolved", "unavailable", "manual_required"] = "contradicted"
            q4_summary = "Issuer contact domain conflicts with corporate authorization expectations."
        elif has_official_cert_confirm and q3_status == "verified":
            q4_status = "verified"
            q4_summary = "Official portal evidence links the named issuer to the organization."
            verified_claims.append("Issuer authorization supported by official portal.")
        else:
            q4_status = "unresolved"
            q4_summary = "Individual issuer authorization cannot be independently verified from public sources."
            unresolved_claims.append("Issuer signatory authorization unverified.")

        # Q5 & Q6: Certificate ID exists & official portal confirms document
        if has_cert_contradiction:
            q5_status: Literal["verified", "contradicted", "unresolved", "unavailable", "manual_required"] = "contradicted"
            q5_summary = f"Verification portal rejected certificate ID '{cert_id}'."
            q6_status: Literal["verified", "contradicted", "unresolved", "unavailable", "manual_required"] = "contradicted"
            q6_summary = "Official portal check returned negative verification for this document."
        elif has_official_cert_confirm or has_company_cert_confirm:
            q5_status = "verified"
            q5_summary = f"Certificate/reference ID '{cert_id}' matched on retrieved verification source."
            q6_status = "verified" if has_official_cert_confirm else "unresolved"
            q6_summary = (
                "Authoritative portal confirmed document identifier."
                if has_official_cert_confirm
                else "Company verification page matched ID, but independent/official accreditation portal confirmation is lacking."
            )
            verified_claims.append(f"Certificate/reference ID '{cert_id}' matched.")
        elif cert_portal_manual:
            q5_status = "manual_required"
            q5_summary = "Verification portal requires interactive CAPTCHA or login; manual check needed."
            q6_status = "manual_required"
            q6_summary = "Portal blocks automated retrieval (403/CAPTCHA/login)."
            unavailable_checks.append("Interactive certificate verification portal")
        elif cert_id and not live_active:
            q5_status = "unavailable"
            q5_summary = f"Certificate ID '{cert_id}' not checked externally ({research_pkg.research_summary.status_reason})."
            q6_status = "unavailable"
            q6_summary = "External portal check unavailable because live research is not configured."
            unavailable_checks.append(f"Certificate ID '{cert_id}' portal verification")
        else:
            q5_status = "unresolved"
            q5_summary = "No verified certificate/reference ID record found."
            q6_status = "unresolved"
            q6_summary = "No official portal record confirmed this document."
            if cert_id:
                unresolved_claims.append(f"Certificate ID '{cert_id}' could not be independently confirmed.")

        # Q7: Document still valid?
        if date_conflict or is_expired or has_cert_contradiction:
            q7_status: Literal["verified", "contradicted", "unresolved", "unavailable", "manual_required"] = "contradicted"
            q7_summary = "Date conflict, expiration, or revocation indicator found."
        elif expiry_dt and expiry_dt >= now:
            q7_status = "verified"
            q7_summary = f"Document expiry date ({doc.expiry_date}) is valid and in the future."
            verified_claims.append(f"Document validity date ({doc.expiry_date}) is current.")
        else:
            q7_status = "unresolved"
            q7_summary = "Document validity period could not be established from stated dates."

        questions = [
            VerificationQuestionResultDTO(
                dimension="organization_exists",
                question="Does the claimed organization exist?",
                status=q1_status,
                summary=q1_summary,
                source_urls=[e.source_url for e in refined_evidence if e.source_url and e.relationship == "supports"][:3],
            ),
            VerificationQuestionResultDTO(
                dimension="organization_legally_registered",
                question="Is the organization legally registered?",
                status=q2_status,
                summary=q2_summary,
                source_urls=[e.source_url for e in refined_evidence if e.source_url and e.source_type == "official_primary"][:3],
            ),
            VerificationQuestionResultDTO(
                dimension="website_belongs_to_organization",
                question="Does the claimed website belong to the organization?",
                status=q3_status,
                summary=q3_summary,
            ),
            VerificationQuestionResultDTO(
                dimension="issuer_authorized",
                question="Is the named issuer authorized by the organization?",
                status=q4_status,
                summary=q4_summary,
            ),
            VerificationQuestionResultDTO(
                dimension="certificate_id_exists",
                question="Does the certificate or reference ID exist?",
                status=q5_status,
                summary=q5_summary,
            ),
            VerificationQuestionResultDTO(
                dimension="official_portal_confirms_document",
                question="Does an official portal confirm this document?",
                status=q6_status,
                summary=q6_summary,
            ),
            VerificationQuestionResultDTO(
                dimension="document_still_valid",
                question="Is the document still valid?",
                status=q7_status,
                summary=q7_summary,
            ),
        ]

        # 4. Compute VerificationStatus fields cleanly
        company_ver_status = (
            VerificationStatus.CONTRADICTED
            if q1_status == "contradicted" or q2_status == "contradicted"
            else (
                VerificationStatus.CORROBORATED
                if q1_status == "verified" and q2_status == "verified"
                else (
                    VerificationStatus.PARTIALLY_CORROBORATED
                    if q1_status == "verified" or q3_status == "verified"
                    else (
                        VerificationStatus.UNABLE_TO_VERIFY
                        if q1_status == "unavailable"
                        else VerificationStatus.UNVERIFIED
                    )
                )
            )
        )
        issuer_ver_status = (
            VerificationStatus.CONTRADICTED
            if q4_status == "contradicted"
            else (
                VerificationStatus.CORROBORATED
                if q4_status == "verified"
                else VerificationStatus.UNVERIFIED
            )
        )
        cert_ver_status = (
            VerificationStatus.CONTRADICTED
            if q5_status == "contradicted" or q6_status == "contradicted"
            else (
                VerificationStatus.CORROBORATED
                if q5_status == "verified" and q6_status == "verified"
                else (
                    VerificationStatus.PARTIALLY_CORROBORATED
                    if q5_status == "verified"
                    else (
                        VerificationStatus.UNABLE_TO_VERIFY
                        if q5_status in {"unavailable", "manual_required"}
                        else VerificationStatus.UNVERIFIED
                    )
                )
            )
        )

        # 5. Merge Evidence Ledger + Run existing deterministic RiskPolicyEngine
        corr_cov_entry = CheckCoverageDTO(
            check_name="document_claim_correlation",
            category="document_verification",
            status=CheckCoverageStatus.COMPLETED,
            applicable=True,
            detail=f"Evaluated {len(questions)} verification dimensions across {len(refined_evidence)} evidence items.",
        )
        merged_coverage = merge_check_coverage(
            pre_coverage + list(base_report.check_coverage) + list(research_pkg.coverage_entries) + [corr_cov_entry]
        )
        combined_findings = deduplicate_correlated_findings(
            list(base_report.findings) + list(research_pkg.url_findings) + doc_findings
        )

        checks_performed = list(dict.fromkeys(list(base_report.checks_performed) + ["document_claim_correlation"]))
        checks_not_performed = list(base_report.checks_not_performed)
        if not research_pkg.research_summary.live_research_enabled:
            label = f"live_web_research ({research_pkg.research_summary.status_reason})"
            if label not in checks_not_performed:
                checks_not_performed.append(label)
        elif research_pkg.research_summary.live_research_status != "completed":
            label = f"live_web_research ({research_pkg.research_summary.live_research_status})"
            if label not in checks_not_performed:
                checks_not_performed.append(label)
        else:
            checks_performed.append("live_web_research")

        # Keep existing policy logic authoritative; mark critical_checks_failed if base was unable without findings or QR scan failed/unavailable
        qr_cov_incomplete = [
            entry
            for entry in pre_coverage
            if entry.check_name == "document_qr_scan"
            and entry.status in {CheckCoverageStatus.UNAVAILABLE, CheckCoverageStatus.FAILED}
        ]
        for entry in qr_cov_incomplete:
            label = f"document_qr_scan ({entry.status.value})"
            if label not in checks_not_performed:
                checks_not_performed.append(label)
            if entry.detail and entry.detail not in limitations:
                limitations.append(entry.detail)
            unavailable_checks.append(
                "QR code inspection (QR_DECODER_UNAVAILABLE)"
                if entry.status == CheckCoverageStatus.UNAVAILABLE
                else "QR code inspection (QR_DECODER_FAILED)"
            )

        critical_failed = (
            (base_report.status == RiskStatus.UNABLE_TO_VERIFY and not combined_findings)
            or bool(qr_cov_incomplete)
        )
        policy_eval = self._risk_policy.evaluate(
            findings=combined_findings,
            coverage=CoverageTelemetry(
                checks_performed=checks_performed,
                checks_not_performed=checks_not_performed,
                critical_checks_failed=critical_failed,
                extra_limitations=limitations,
                context_category=base_report.context_category,
                is_recruitment_related=(
                    base_report.classification.is_recruitment_related
                    if base_report.classification
                    else False
                ),
                check_coverage=merged_coverage,
            ),
        )

        # Map canonical RiskStatus to consistent DocumentVerificationDTO verification_status
        has_any_contradiction = bool(contradictions) or any(
            q.status == "contradicted" for q in questions
        )
        if policy_eval.status in {RiskStatus.KNOWN_MALICIOUS, RiskStatus.HIGH_RISK_SUSPICIOUS} or has_any_contradiction:
            doc_ver_status: Literal["VERIFIED", "PARTIALLY VERIFIED", "SUSPICIOUS", "UNABLE TO VERIFY"] = "SUSPICIOUS"
            if policy_eval.status == RiskStatus.NO_KNOWN_THREAT_DETECTED and has_any_contradiction:
                # Contradictions found in document claims never pass as NO KNOWN THREAT DETECTED
                policy_eval = self._risk_policy.evaluate(
                    findings=combined_findings,
                    coverage=CoverageTelemetry(
                        checks_performed=checks_performed,
                        checks_not_performed=checks_not_performed,
                        critical_checks_failed=True,
                        extra_limitations=limitations,
                        context_category=base_report.context_category,
                        check_coverage=merged_coverage,
                    ),
                )
        elif (
            company_ver_status == VerificationStatus.CORROBORATED
            and (not cert_id or cert_ver_status == VerificationStatus.CORROBORATED)
            and q3_status == "verified"
            and not qr_cov_incomplete
        ):
            doc_ver_status = "VERIFIED"
        elif verified_claims:
            doc_ver_status = "PARTIALLY VERIFIED"
        else:
            doc_ver_status = "UNABLE TO VERIFY"

        # Add honest reminder when verification is incomplete even if no known threat was flagged
        if doc_ver_status in {"PARTIALLY VERIFIED", "UNABLE TO VERIFY"}:
            gap_note = (
                "Some or all organization, issuer, or certificate claims remain unverified; "
                "absence of contradictory records is not proof of authenticity."
            )
            if gap_note not in policy_eval.confidence_limitations:
                policy_eval.confidence_limitations.append(gap_note)

        doc_verification = DocumentVerificationDTO(
            verification_status=doc_ver_status,
            company_verification=company_ver_status,
            issuer_verification=issuer_ver_status,
            certificate_verification=cert_ver_status,
            extracted_claims=claims,
            verification_questions=questions,
            research_summary=research_pkg.research_summary,
            evidence=refined_evidence[:60],
            verified_claims=verified_claims[:20],
            contradictions=list(dict.fromkeys(contradictions))[:20],
            unresolved_claims=list(dict.fromkeys(unresolved_claims))[:20],
            unavailable_checks=list(dict.fromkeys(unavailable_checks))[:20],
            research_coverage=list(research_pkg.coverage_entries)[:30],
            limitations=policy_eval.confidence_limitations[:30],
            checked_at=now,
        )

        # Build honest document summary aligned with RiskPolicyEngine status
        if doc_ver_status == "SUSPICIOUS":
            summary = base_report.summary
            if contradictions and contradictions[0] not in summary:
                summary = f"Document verification flagged concerns: {contradictions[0]}"
        elif doc_ver_status == "VERIFIED":
            summary = (
                f"Authoritative public records corroborated key claims for '{company_name or 'the entity'}' "
                f"and no threats were detected in completed checks."
            )
        elif doc_ver_status == "PARTIALLY VERIFIED":
            summary = (
                f"Some public signals matched '{company_name or 'the claimed entity'}', while other claims "
                "(such as issuer authorization or certificate ID) remain unresolved."
            )
        else:
            summary = (
                f"Could not independently verify document claims for '{company_name or 'the submitted document'}' "
                f"({research_pkg.research_summary.status_reason})."
            )

        updated_report = base_report.model_copy(
            update={
                "status": policy_eval.status,
                "summary": summary[:1900],
                "findings": policy_eval.deduplicated_findings,
                "urls": (
                    [ex.url_dto for ex in research_pkg.url_executions[:20]]
                    if research_pkg.url_executions
                    else base_report.urls
                ),
                "document_verification": doc_verification,
                "checks_performed": policy_eval.checks_performed,
                "checks_not_performed": policy_eval.checks_not_performed,
                "check_coverage": policy_eval.check_coverage,
                "coverage_ratio": compute_coverage_ratio(policy_eval.check_coverage),
                "confidence_limitations": policy_eval.confidence_limitations,
                "recommended_action": (
                    doc_findings[0].recommended_action
                    if doc_ver_status == "SUSPICIOUS" and doc_findings and doc_findings[0].recommended_action
                    else policy_eval.recommended_action
                ),
            }
        )
        return doc_verification, updated_report
