"""OpportunitySignalEngine producing correlated Evidence Ledger findings across 5 scam categories."""

from __future__ import annotations

from datetime import datetime, timezone

from app.adapters.ai.base import AIAnalysisResult
from app.extraction.opportunity_extractor import OpportunityExtractionResult
from app.opportunity_intel.brand_intelligence import DynamicBrandIntelligenceEngine
from app.schemas.common import (
    CheckCoverageStatus,
    ContextCategory,
    EvidenceStrength,
    Severity,
    SourceType,
    VerificationStatus,
)
from app.schemas.responses import (
    CompanyVerificationDTO,
    ContextClassificationDTO,
    FindingDTO,
    RecruiterVerificationDTO,
    UrlScanDTO,
)

_GENERIC_FORM_DOMAINS = frozenset(
    {"forms.gle", "docs.google.com", "typeform.com", "jotform.com", "airtable.com", "surveymonkey.com"}
)
_FREE_WEBMAIL_DOMAINS = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "yahoo.com",
        "yahoo.co.in",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "proton.me",
        "protonmail.com",
        "icloud.com",
        "rediffmail.com",
        "ymail.com",
        "zoho.com",
    }
)


class OpportunitySignalEngine:
    """Evaluates extracted claims, verification results, and URL scans into FindingDTOs."""

    def evaluate(
        self,
        *,
        classification: ContextClassificationDTO,
        extraction: OpportunityExtractionResult,
        company_verification: CompanyVerificationDTO | None,
        recruiter_verification: RecruiterVerificationDTO | None,
        scanned_urls: list[UrlScanDTO],
        ai_result: AIAnalysisResult | None = None,
    ) -> list[FindingDTO]:
        """Generate Evidence Ledger findings without double-counting correlated signals."""
        now = datetime.now(timezone.utc)
        claims = extraction.claims
        findings: list[FindingDTO] = []
        breakdown = (
            company_verification.verification_breakdown
            if company_verification is not None
            else None
        )

        # A. Financial Risk Signals (correlation_group="financial_fee_demand")
        is_program_context = classification.category in {
            ContextCategory.REFERRAL_PROGRAM,
            ContextCategory.PAID_TRAINING_PROGRAM,
            ContextCategory.EDUCATIONAL_PROMOTION,
        }
        has_fee_request = any(
            req in {"registration_fee", "security_deposit", "training_or_kit_fee", "pay_to_secure"}
            for req in claims.financial_requests
        )
        has_payment_channel = "payment_channel_request" in claims.financial_requests
        outbound_claims = [
            fc for fc in claims.financial_claims if fc.payment_direction == "outbound_from_user"
        ]
        withdrawal_fee_claims = [fc for fc in outbound_claims if fc.claim_type == "withdrawal_fee"]
        task_activation_claims = [fc for fc in outbound_claims if fc.claim_type == "task_activation_fee"]
        program_fees = [
            fc
            for fc in claims.financial_claims
            if fc.claim_type
            in {
                "program_fee",
                "training_fee",
                "registration_fee",
                "application_fee",
                "security_deposit",
                "non_refundable_deposit",
                "installment_schedule",
            }
        ]

        if withdrawal_fee_claims:
            findings.append(
                FindingDTO(
                    signal_code="SEM_WITHDRAWAL_OR_UNLOCK_FEE",
                    title="Fee Demanded to Withdraw or Release Earnings",
                    description=(
                        f"Message requires an upfront fee or tax ({withdrawal_fee_claims[0].amount or 'amount unspecified'}) "
                        "to withdraw, unfreeze, or release claimed earnings. Legitimate payouts never require advance user payment."
                    ),
                    severity=Severity.CRITICAL,
                    evidence_strength=EvidenceStrength.STRONG,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="Rule:SEM_WITHDRAWAL_01",
                    observed_at=now,
                    checked_at=now,
                    method="semantic_financial_rules",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="financial_fee_demand",
                    recommended_action="Do not pay withdrawal, TDS, or unfreeze fees; this matches advance-fee task scam patterns.",
                )
            )
        elif task_activation_claims:
            findings.append(
                FindingDTO(
                    signal_code="SEM_TASK_PAYMENT_DEMAND",
                    title="Payment Required to Unlock or Complete Tasks",
                    description=(
                        f"Submission requires a user recharge or task activation payment "
                        f"({task_activation_claims[0].amount or 'amount unspecified'}) to unlock earnings or tasks."
                    ),
                    severity=Severity.HIGH,
                    evidence_strength=EvidenceStrength.STRONG,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="Rule:SEM_TASK_FEE_01",
                    observed_at=now,
                    checked_at=now,
                    method="semantic_financial_rules",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="financial_fee_demand",
                    recommended_action="Do not pay to unlock tasks, VIP tiers, or merchant orders.",
                )
            )
        elif (
            has_fee_request
            or (
                classification.is_recruitment_related
                and classification.category != ContextCategory.EVENT_CONFIRMATION
                and bool(outbound_claims)
            )
            or (
                classification.category != ContextCategory.EVENT_CONFIRMATION
                and any(
                    fc.payment_timing in {"before_interview", "before_offer", "at_registration"}
                    and (fc.payment_method is not None or extraction.has_urgency_pressure or fc.refundability == "refundable")
                    for fc in outbound_claims
                )
            )
        ):
            has_refundable_manip = any(
                s.signal_type == "refundable_deposit_manipulation" for s in claims.manipulation_signals
            )
            has_pre_interview_fee = any(
                s.signal_type == "upfront_fee_before_interview" for s in claims.manipulation_signals
            )
            is_strong_fee = (
                has_payment_channel
                or extraction.has_urgency_pressure
                or extraction.has_guaranteed_selection
                or has_refundable_manip
                or has_pre_interview_fee
                or bool(claims.financial_requests and claims.role_title)
                or bool(classification.is_recruitment_related and outbound_claims)
            )
            findings.append(
                FindingDTO(
                    signal_code="OPP_REGISTRATION_OR_UPFRONT_FEE",
                    title="Upfront Fee or Security Deposit Requested",
                    description=(
                        f"Content mentions upfront financial charges ({', '.join(claims.financial_requests or [fc.claim_type for fc in outbound_claims])}). "
                        "Legitimate employers rarely require candidates to pay fees to apply or secure internships; "
                        "verify local institutional/exam context if applicable."
                    ),
                    severity=Severity.HIGH if is_strong_fee else Severity.MEDIUM,
                    evidence_strength=(
                        EvidenceStrength.STRONG if is_strong_fee else EvidenceStrength.MODERATE
                    ),
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="Rule:OPP_FEE_01",
                    observed_at=now,
                    checked_at=now,
                    method="opportunity_financial_rules",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="financial_fee_demand",
                    recommended_action="Do not pay any registration, training, or deposit fee.",
                )
            )
        elif has_payment_channel:
            findings.append(
                FindingDTO(
                    signal_code="OPP_SUSPICIOUS_PAYMENT_CHANNEL",
                    title="Personal Payment Channel Referenced",
                    description=(
                        "Submission references UPI, QR, wire, or personal payment transfer channels."
                    ),
                    severity=Severity.MEDIUM,
                    evidence_strength=EvidenceStrength.MODERATE,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="Rule:OPP_PAY_CHANNEL_01",
                    observed_at=now,
                    checked_at=now,
                    method="opportunity_financial_rules",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="financial_fee_demand",
                    recommended_action="Avoid transferring funds via personal payment links or QR codes.",
                )
            )
        elif program_fees and not classification.is_recruitment_related:
            org_uncorroborated = company_verification is None or company_verification.status in {
                VerificationStatus.PARTIALLY_CORROBORATED,
                VerificationStatus.UNVERIFIED,
                VerificationStatus.UNABLE_TO_VERIFY,
            }
            beneficiary_unverified = any(fc.beneficiary is None for fc in program_fees) or (
                breakdown is not None
                and breakdown.payment_beneficiary_verified in {"unverified", "contradicted"}
            )
            unclear_refund = any(fc.refundability == "unknown" for fc in program_fees)
            program_unverified = (
                breakdown is not None
                and breakdown.specific_program_verified in {"unverified", "contradicted"}
            )
            has_referral_reward = any(
                fc.claim_type == "referral_reward" for fc in claims.financial_claims
            )
            org_contradicted = (
                company_verification is not None
                and company_verification.status == VerificationStatus.CONTRADICTED
            )

            is_strong_program = bool(
                extraction.has_urgency_pressure
                or extraction.has_guaranteed_selection
                or org_contradicted
            )
            if is_strong_program:
                findings.append(
                    FindingDTO(
                        signal_code="PROGRAM_FEE_HIGH_RISK_PRESSURE",
                        title="Paid Program Fee Combined With Urgency or Domain Contradiction",
                        description=(
                            "Program or training fees are requested alongside urgent payment pressure, "
                            "guaranteed-outcome phrasing, or a contradicted organization domain."
                        ),
                        severity=Severity.HIGH,
                        evidence_strength=EvidenceStrength.STRONG,
                        source_type=SourceType.DETERMINISTIC_RULE,
                        source_reference="Rule:PRG_FEE_HIGH_01",
                        observed_at=now,
                        checked_at=now,
                        method="program_financial_rules",
                        coverage=CheckCoverageStatus.COMPLETED,
                        correlation_group="program_fee_disclosure",
                        recommended_action=(
                            "Do not pay upfront fees until organizer identity, payment beneficiary, "
                            "and written refund terms are confirmed independently."
                        ),
                    )
                )
            elif org_uncorroborated or beneficiary_unverified or unclear_refund or program_unverified:
                evidence_parts: list[str] = []
                fee_labels = list(
                    dict.fromkeys(
                        f"{fc.claim_type} ({fc.amount or 'amount unspecified'})"
                        for fc in program_fees
                    )
                )[:4]
                evidence_parts.append(f"Outbound fee claims: {', '.join(fee_labels)}")
                if has_referral_reward:
                    evidence_parts.append("conditional referral rewards also offered")
                if org_uncorroborated:
                    st = company_verification.status.value if company_verification else "UNAVAILABLE"
                    evidence_parts.append(
                        f"organization status is {st} (domain existence does not verify offer authorization)"
                    )
                if beneficiary_unverified:
                    evidence_parts.append("payment beneficiary could not be verified")
                if unclear_refund:
                    evidence_parts.append("refund/cancellation policy is not explicitly stated")
                if program_unverified:
                    evidence_parts.append("specific program portal could not be verified")

                findings.append(
                    FindingDTO(
                        signal_code="PROGRAM_FEE_DISCLOSURE",
                        title="Upfront Program Fee With Unverified Organizer, Beneficiary, or Refund Terms",
                        description=(
                            "; ".join(evidence_parts)
                            + ". A training fee alone does not prove fraud, but missing beneficiary and refund verification requires independent checks."
                        ),
                        severity=Severity.MEDIUM,
                        evidence_strength=EvidenceStrength.MODERATE,
                        source_type=SourceType.DETERMINISTIC_RULE,
                        source_reference="Rule:PRG_FEE_01",
                        observed_at=now,
                        checked_at=now,
                        method="program_financial_rules",
                        coverage=CheckCoverageStatus.COMPLETED,
                        correlation_group="program_fee_disclosure",
                        recommended_action=(
                            "Verify official organization authorization, named payment beneficiary, "
                            "and written refund terms before paying fees."
                        ),
                    )
                )

        # B. Identity Risk Signals (Recruiter webmail only fires when recruitment intent is established)
        if (
            classification.is_recruitment_related
            and recruiter_verification is not None
            and recruiter_verification.status == VerificationStatus.CONTRADICTED
        ):
            findings.append(
                FindingDTO(
                    signal_code="OPP_RECRUITER_IDENTITY_CONTRADICTION",
                    title="Recruiter Identity or Header Mismatch",
                    description="; ".join(recruiter_verification.reasons)
                    or "Recruiter domain or email headers contradict the claimed organization.",
                    severity=Severity.HIGH,
                    evidence_strength=EvidenceStrength.MODERATE,
                    source_type=SourceType.OFFICIAL_CORROBORATION,
                    source_reference="Verifier:Recruiter",
                    observed_at=now,
                    checked_at=now,
                    method="recruiter_domain_corroboration",
                    verification_method="recruiter_domain_and_header_corroboration",
                    confidence="high",
                    limitations=list(recruiter_verification.limitations[:3]),
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="recruiter_identity",
                    recommended_action="Verify recruiter directly via the company's official domain directory.",
                )
            )
        elif extraction.free_webmail_recruiter and classification.is_recruitment_related:
            is_named_corp = bool(claims.claimed_company)
            findings.append(
                FindingDTO(
                    signal_code="OPP_FREE_WEBMAIL_RECRUITER",
                    title="Recruitment Uses Free Webmail Address",
                    description=(
                        f"Message claims to represent '{claims.claimed_company}' using free webmail "
                        f"'{claims.sender_email}' rather than an official corporate domain."
                        if is_named_corp
                        else f"Recruitment outreach uses free webmail '{claims.sender_email}' rather than a verifiable corporate domain."
                    ),
                    severity=Severity.MEDIUM if is_named_corp else Severity.LOW,
                    evidence_strength=(
                        EvidenceStrength.MODERATE if is_named_corp else EvidenceStrength.WEAK
                    ),
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="Rule:OPP_WEBMAIL_01",
                    observed_at=now,
                    checked_at=now,
                    method="recruiter_domain_corroboration",
                    verification_method="webmail_provider_domain_check",
                    confidence="medium" if is_named_corp else "low",
                    limitations=["Free webmail usage indicates lack of corporate domain proof, not definitive fraud."],
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="recruiter_identity",
                    recommended_action="Contact the company through its official website to confirm outreach.",
                )
            )

        if company_verification is not None and company_verification.status == VerificationStatus.CONTRADICTED:
            findings.append(
                FindingDTO(
                    signal_code="OPP_COMPANY_DOMAIN_CONTRADICTION",
                    title="Claimed Company Domain Contradiction",
                    description="; ".join(company_verification.contradictions)
                    or "Claimed company domain exhibits spoofing or contradiction signals.",
                    severity=Severity.HIGH,
                    evidence_strength=EvidenceStrength.STRONG,
                    source_type=SourceType.OFFICIAL_CORROBORATION,
                    source_reference="Verifier:Company",
                    observed_at=now,
                    checked_at=now,
                    method="company_domain_corroboration",
                    verification_method="dynamic_company_domain_corroboration",
                    confidence="high",
                    limitations=list(company_verification.limitations[:3]),
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="domain_impersonation",
                    recommended_action="Do not trust impersonated domains; visit the official corporate website.",
                )
            )
        elif (
            classification.is_recruitment_related
            and company_verification is not None
            and company_verification.status == VerificationStatus.UNVERIFIED
            and claims.claimed_company
        ):
            findings.append(
                FindingDTO(
                    signal_code="OPP_UNVERIFIED_COMPANY",
                    title="Claimed Company Could Not Be Corroborated",
                    description=(
                        f"Claimed organization '{claims.claimed_company}' lacked a verifiable official "
                        "corporate domain in the submission."
                    ),
                    severity=Severity.LOW,
                    evidence_strength=EvidenceStrength.WEAK,
                    source_type=SourceType.OFFICIAL_CORROBORATION,
                    source_reference="Verifier:Company",
                    observed_at=now,
                    checked_at=now,
                    method="company_domain_corroboration",
                    verification_method="company_domain_presence_check",
                    confidence="low",
                    limitations=list(company_verification.limitations[:3]),
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="company_identity",
                )
            )

        # B2. Message & Sender Authorization vs Domain Existence (correlation_group="sender_authorization")
        outer_sender_rec = next(
            (r for r in claims.identity_records if r.role in {"outer_sender", "sender"} and r.identifier),
            None,
        )
        body_corp_author = next(
            (
                r
                for r in claims.identity_records
                if r.role in {"forwarded_author", "body_mentioned_author"}
                and r.identifier
                and "@" in r.identifier
                and r.identifier.split("@", 1)[1].lower() not in _FREE_WEBMAIL_DOMAINS
            ),
            None,
        )
        is_personal_outer = bool(
            outer_sender_rec
            and outer_sender_rec.identifier
            and "@" in outer_sender_rec.identifier
            and outer_sender_rec.identifier.split("@", 1)[1].lower() in _FREE_WEBMAIL_DOMAINS
        )
        if is_personal_outer and (
            (
                not classification.is_recruitment_related
                and (
                    body_corp_author is not None
                    or bool(claims.claimed_company_domain)
                    or bool(claims.claimed_company)
                )
            )
            or (
                classification.is_recruitment_related
                and body_corp_author is not None
                and not extraction.free_webmail_recruiter
            )
        ):
            target_label = (
                body_corp_author.identifier
                if body_corp_author is not None
                else (claims.claimed_company_domain or claims.claimed_company or "claimed organization")
            )
            findings.append(
                FindingDTO(
                    signal_code="EMAIL_PERSONAL_SENDER_CORPORATE_CLAIM",
                    title="Personal Email Sender Referencing Corporate Identity",
                    description=(
                        f"Outer message sender '{outer_sender_rec.identifier if outer_sender_rec else 'unknown'}' "
                        f"uses a personal webmail account while referencing '{target_label}'. "
                        "A valid domain or corporate signature inside message text does not prove the sender is authorized."
                    ),
                    severity=Severity.MEDIUM,
                    evidence_strength=EvidenceStrength.MODERATE,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="Rule:MSG_AUTH_01",
                    observed_at=now,
                    checked_at=now,
                    method="sender_provenance_check",
                    verification_method="sender_identity_provenance_comparison",
                    confidence="medium",
                    limitations=["Body corporate signatures cannot authenticate the actual email envelope sender."],
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="sender_authorization",
                    recommended_action="Confirm directly with the organization through its official website before acting on this message.",
                )
            )
        elif (
            company_verification is not None
            and company_verification.status == VerificationStatus.PARTIALLY_CORROBORATED
            and breakdown is not None
            and breakdown.message_sender_authorized in {"unverified", "unavailable"}
            and not (classification.is_recruitment_related and extraction.free_webmail_recruiter)
        ):
            emit_moderate_auth = not bool(program_fees) and not has_fee_request
            findings.append(
                FindingDTO(
                    signal_code="MSG_SENDER_AUTHORIZATION_UNVERIFIED",
                    title="Domain Exists, But Sender Authorization Is Unverified",
                    description=(
                        f"Organization '{company_verification.claimed_company or claims.claimed_company_domain or 'claimed domain'}' "
                        "is PARTIALLY_CORROBORATED by domain/website presence only, which never proves that this message or sender is authorized."
                    ),
                    severity=Severity.MEDIUM if emit_moderate_auth else Severity.LOW,
                    evidence_strength=(
                        EvidenceStrength.MODERATE if emit_moderate_auth else EvidenceStrength.WEAK
                    ),
                    source_type=SourceType.OFFICIAL_CORROBORATION,
                    source_reference="Verifier:SenderAuth",
                    observed_at=now,
                    checked_at=now,
                    method="sender_authorization_separation",
                    verification_method="domain_vs_sender_authorization_check",
                    confidence="medium",
                    limitations=list(company_verification.limitations[:3]),
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="sender_authorization",
                    recommended_action="Verify that this specific offer is listed on the organization's official website.",
                )
            )
        elif (
            classification.is_recruitment_related
            and company_verification is not None
            and company_verification.status != VerificationStatus.CORROBORATED
            and recruiter_verification is not None
            and recruiter_verification.status in {VerificationStatus.UNVERIFIED, VerificationStatus.UNABLE_TO_VERIFY}
            and not extraction.free_webmail_recruiter
            and (
                company_verification.status == VerificationStatus.UNVERIFIED
                or recruiter_verification.status == VerificationStatus.UNVERIFIED
            )
        ):
            findings.append(
                FindingDTO(
                    signal_code="OPP_UNVERIFIED_RECRUITER_IDENTITY",
                    title="Recruiter or Sender Authorization Could Not Be Confirmed",
                    description=(
                        "No verified corporate sender or recruiter email linked to the claimed organization "
                        "could be confirmed for this opportunity."
                    ),
                    severity=Severity.LOW,
                    evidence_strength=EvidenceStrength.WEAK,
                    source_type=SourceType.OFFICIAL_CORROBORATION,
                    source_reference="Verifier:Recruiter",
                    observed_at=now,
                    checked_at=now,
                    method="recruiter_identity_corroboration",
                    verification_method="recruiter_identity_corroboration",
                    confidence="low",
                    limitations=["Public HR directories are unavailable; recruiter identity requires independent verification."],
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="sender_authorization",
                    recommended_action=(
                        "Verify the recruiter and listing directly on the organization's official website "
                        "before applying or sharing personal details."
                    ),
                )
            )

        # Phishing lure detection for non-recruitment phishing emails
        if classification.category == ContextCategory.PHISHING_EMAIL:
            has_phish_corroboration = bool(
                extraction.has_urgency_pressure
                or extraction.from_reply_to_mismatch
                or (company_verification is not None and company_verification.status == VerificationStatus.CONTRADICTED)
                or claims.sensitive_info_requests
            )
            findings.append(
                FindingDTO(
                    signal_code="EMAIL_PHISHING_ACCOUNT_LURE",
                    title="Account Verification or Suspension Phishing Lure",
                    description=(
                        "Content uses urgent account-verification, suspension, or credential-reset "
                        "phrasing commonly associated with phishing attempts."
                    ),
                    severity=Severity.HIGH if has_phish_corroboration else Severity.MEDIUM,
                    evidence_strength=(
                        EvidenceStrength.STRONG if has_phish_corroboration else EvidenceStrength.MODERATE
                    ),
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="Rule:PHISH_LURE_01",
                    observed_at=now,
                    checked_at=now,
                    method="phishing_lure_rules",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="phishing_lure",
                    recommended_action="Navigate directly to the service's official app or website rather than clicking message links.",
                )
            )

        # Unofficial generic form / application destination
        if classification.is_recruitment_related or (is_program_context and program_fees):
            for u in scanned_urls:
                if u.is_user_content_hosting:
                    continue
                dest_domain = u.final_domain or u.registrable_domain
                is_google_form = u.destination_kind == "google_forms" or dest_domain == "forms.gle" or (
                    dest_domain == "google.com" and u.final_url and "docs.google.com/forms" in u.final_url.lower()
                )
                is_third_party_form = u.destination_kind == "third_party_form" or (
                    dest_domain is not None and dest_domain in _GENERIC_FORM_DOMAINS
                )
                if is_google_form or is_third_party_form:
                    signal_code = (
                        "OPP_GENERIC_FORM_APPLICATION"
                        if classification.is_recruitment_related
                        else "PRG_EXTERNAL_FORM_REGISTRATION"
                    )
                    findings.append(
                        FindingDTO(
                            signal_code=signal_code,
                            title=(
                                "Registration Uses Google Forms Instead of Official Portal"
                                if is_google_form
                                else "Registration Uses Generic Third-Party Form"
                            ),
                            description=(
                                f"Registration/application URL resolves to {'Google Forms' if is_google_form else dest_domain} rather than an "
                                "official corporate portal. Third-party forms do not prove fraud alone, "
                                "but cannot verify organizer ownership or payment beneficiary."
                            ),
                            severity=Severity.LOW,
                            evidence_strength=EvidenceStrength.WEAK,
                            source_type=SourceType.DETERMINISTIC_RULE,
                            source_reference=f"URL:{dest_domain or 'google_forms'}",
                            observed_at=now,
                            checked_at=now,
                            method="application_destination_check",
                            verification_method="application_url_destination_check",
                            confidence="medium",
                            limitations=["Third-party forms do not establish official organization ownership."],
                            coverage=CheckCoverageStatus.COMPLETED,
                            correlation_group="application_destination",
                        )
                    )
                    break

            # Detect mismatched third-party ATS slug (e.g., claims AcmeCorp but ATS path is /othercorp)
            if claims.claimed_company and scanned_urls:
                brand_engine = DynamicBrandIntelligenceEngine()
                for u in scanned_urls:
                    app_url_str = u.final_url or u.normalized_url or u.raw_url
                    rel_status, rel_detail = brand_engine.evaluate_ats_relationship(
                        app_url=app_url_str,
                        claimed_company=claims.claimed_company,
                        claimed_domain=claims.claimed_company_domain,
                    )
                    if rel_status == "mismatched_ats_slug":
                        findings.append(
                            FindingDTO(
                                signal_code="OPP_ATS_ORGANIZATION_MISMATCH",
                                title="Third-Party ATS Organization Slug Mismatch",
                                description=rel_detail,
                                severity=Severity.MEDIUM,
                                evidence_strength=EvidenceStrength.MODERATE,
                                source_type=SourceType.OFFICIAL_CORROBORATION,
                                source_reference=f"ATS:{u.final_domain or u.registrable_domain or 'portal'}",
                                observed_at=now,
                                checked_at=now,
                                method="ats_slug_alignment_check",
                                verification_method="ats_organization_alignment",
                                confidence="medium",
                                limitations=[
                                    "Parent companies and subsidiaries occasionally share ATS tenants; confirm via official careers page."
                                ],
                                coverage=CheckCoverageStatus.COMPLETED,
                                correlation_group="application_destination",
                            )
                        )
                        break

        # C. Recruitment Manipulation Signals (correlation_group="recruitment_manipulation")
        if classification.is_recruitment_related and (
            extraction.has_guaranteed_selection or extraction.has_no_interview_claim
        ):
            findings.append(
                FindingDTO(
                    signal_code="OPP_GUARANTEED_SELECTION_CLAIM",
                    title="Guaranteed Selection or No-Interview Claim",
                    description=(
                        "Offer claims guaranteed placement, direct joining, or selection without an interview process."
                    ),
                    severity=Severity.MEDIUM,
                    evidence_strength=EvidenceStrength.MODERATE,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="Rule:OPP_GUARANTEE_01",
                    observed_at=now,
                    checked_at=now,
                    method="opportunity_manipulation_rules",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="recruitment_manipulation",
                )
            )

        if extraction.has_urgency_pressure and (
            classification.is_recruitment_related
            or classification.category == ContextCategory.PHISHING_EMAIL
            or has_fee_request
        ):
            findings.append(
                FindingDTO(
                    signal_code="OPP_URGENCY_PRESSURE",
                    title="Urgency or Immediate-Action Pressure",
                    description="Submission uses urgent deadline pressure urging immediate confirmation or payment.",
                    severity=Severity.MEDIUM if has_fee_request else Severity.LOW,
                    evidence_strength=(
                        EvidenceStrength.MODERATE if has_fee_request else EvidenceStrength.WEAK
                    ),
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="Rule:OPP_URGENCY_01",
                    observed_at=now,
                    checked_at=now,
                    method="opportunity_manipulation_rules",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="recruitment_manipulation",
                )
            )

        task_scam_signals = [
            s
            for s in claims.manipulation_signals
            if s.signal_type
            in {
                "telegram_task_recruitment",
                "pay_to_unlock_task",
                "withdrawal_restriction",
                "multilingual_coercion",
            }
        ]
        if task_scam_signals:
            top_sig = max(
                task_scam_signals,
                key=lambda s: {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(s.severity.value, 1),
            )
            all_ai_task_signals = all(
                s.extraction_method == "ai_structured"
                for s in task_scam_signals
            )
            findings.append(
                FindingDTO(
                    signal_code="SEM_TASK_OR_COERCION_SCAM",
                    title="Task-Scam or Coercive Recruitment Pattern Detected",
                    description="; ".join(s.description for s in task_scam_signals[:2]),
                    severity=Severity.MEDIUM if all_ai_task_signals else top_sig.severity,
                    evidence_strength=(
                        EvidenceStrength.MODERATE
                        if all_ai_task_signals
                        else EvidenceStrength.STRONG
                    ),
                    source_type=(
                        SourceType.AI_EXTRACTOR
                        if all_ai_task_signals
                        else SourceType.DETERMINISTIC_RULE
                    ),
                    source_reference=(
                        f"ai:{ai_result.prompt_version}"
                        if all_ai_task_signals and ai_result is not None
                        else "Rule:SEM_TASK_01"
                    ),
                    observed_at=now,
                    checked_at=now,
                    method=(
                        "ai_structured"
                        if all_ai_task_signals
                        else "semantic_manipulation_rules"
                    ),
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="task_scam_manipulation",
                    recommended_action=(
                        "Avoid Telegram/WhatsApp task offers or messages demanding advance fees to unlock earnings."
                    ),
                )
            )

        if (
            classification.is_recruitment_related
            and not claims.sender_email
            and any(ch in {"whatsapp", "telegram"} for ch in claims.contact_channels)
        ):
            findings.append(
                FindingDTO(
                    signal_code="OPP_OFF_PLATFORM_CHAT_CHANNEL",
                    title="Messaging-App-Only Recruitment Contact",
                    description=(
                        "Opportunity directs applicants to WhatsApp or Telegram without an official corporate email."
                    ),
                    severity=Severity.LOW,
                    evidence_strength=EvidenceStrength.WEAK,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="Rule:OPP_CHANNEL_01",
                    observed_at=now,
                    checked_at=now,
                    method="opportunity_manipulation_rules",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="recruiter_identity",
                )
            )

        # D. Credential & Privacy Risk Signals (correlation_group="credential_privacy_risk")
        org_or_recruiter_contradicted = (
            (company_verification is not None and company_verification.status == VerificationStatus.CONTRADICTED)
            or (recruiter_verification is not None and recruiter_verification.status == VerificationStatus.CONTRADICTED)
        )
        high_risk_identity_reqs = [
            req
            for req in claims.identity_data_requests
            if (req.risk_level == "high")
            or (org_or_recruiter_contradicted and not req.proportionate)
        ]
        legit_verified_onboarding = bool(claims.identity_data_requests) and all(
            req.process_stage == "post_offer_verified_onboarding"
            and req.proportionate
            and req.independently_verifiable
            and not org_or_recruiter_contradicted
            for req in claims.identity_data_requests
        )

        if any(r in {"otp_request", "password_request", "banking_credentials"} for r in claims.sensitive_info_requests):
            findings.append(
                FindingDTO(
                    signal_code="OPP_CREDENTIAL_OR_OTP_REQUEST",
                    title="Request for OTP, Password, or Banking Credentials",
                    description=(
                        f"Content requests sensitive credentials ({', '.join(claims.sensitive_info_requests)}). "
                        "Legitimate employers never ask for OTPs, passwords, or banking PINs."
                    ),
                    severity=Severity.CRITICAL,
                    evidence_strength=EvidenceStrength.STRONG,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="Rule:OPP_CRED_01",
                    observed_at=now,
                    checked_at=now,
                    method="opportunity_privacy_rules",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="credential_privacy_risk",
                    recommended_action="Never share OTPs, passwords, or banking credentials.",
                )
            )
        elif high_risk_identity_reqs:
            req0 = high_risk_identity_reqs[0]
            findings.append(
                FindingDTO(
                    signal_code="SEM_IDENTITY_HARVESTING",
                    title="Unverified Sensitive Identity or Bank Document Harvesting",
                    description=(
                        f"Requests {', '.join(req0.requested_items)} ({req0.process_stage.replace('_', ' ')}) "
                        f"with risk cues: {', '.join(req0.risk_cues or ['unverified_collection'])}."
                    ),
                    severity=Severity.HIGH,
                    evidence_strength=EvidenceStrength.STRONG,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="Rule:SEM_IDENTITY_01",
                    observed_at=now,
                    checked_at=now,
                    method="semantic_identity_privacy_rules",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="credential_privacy_risk",
                    recommended_action=(
                        "Do not submit Aadhaar, PAN, bank passbook, or cancelled cheque scans unless "
                        "post-offer onboarding is independently confirmed on an official employer HR portal."
                    ),
                )
            )
        elif (
            "identity_document_request" in claims.sensitive_info_requests
            and not legit_verified_onboarding
            and (
                classification.is_recruitment_related
                or classification.category == ContextCategory.PHISHING_EMAIL
                or any(req.risk_level == "medium" for req in claims.identity_data_requests)
            )
        ):
            ai_only_identity_request = bool(claims.identity_data_requests) and all(
                req.provenance.startswith("ai_adapter:")
                for req in claims.identity_data_requests
            )
            findings.append(
                FindingDTO(
                    signal_code="OPP_EARLY_IDENTITY_DOC_REQUEST",
                    title="Early Government Identity Document Request",
                    description="Submission mentions Aadhaar, PAN, SSN, or passport copies during initial outreach.",
                    severity=Severity.MEDIUM,
                    evidence_strength=EvidenceStrength.MODERATE,
                    source_type=(
                        SourceType.AI_EXTRACTOR
                        if ai_only_identity_request
                        else SourceType.DETERMINISTIC_RULE
                    ),
                    source_reference=(
                        f"ai:{ai_result.prompt_version}"
                        if ai_only_identity_request and ai_result is not None
                        else "Rule:OPP_PII_01"
                    ),
                    observed_at=now,
                    checked_at=now,
                    method="ai_structured" if ai_only_identity_request else "opportunity_privacy_rules",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="credential_privacy_risk",
                )
            )

        # E. Opportunity Consistency & Prompt-Integrity Signals
        contradiction_texts = [c.description for c in claims.contextual_contradictions] + [
            note for note in extraction.ai_contradictions if note not in {c.description for c in claims.contextual_contradictions}
        ]
        if contradiction_texts:
            has_high_contradiction = any(
                c.severity in {Severity.HIGH, Severity.CRITICAL}
                for c in claims.contextual_contradictions
            )
            deterministic_contradictions = [
                c
                for c in claims.contextual_contradictions
                if c.contradiction_type != "ai_detected_inconsistency"
            ]
            ai_only_contradiction = bool(contradiction_texts) and not bool(
                deterministic_contradictions
            )
            findings.append(
                FindingDTO(
                    signal_code="OPP_CONTRADICTORY_DETAILS",
                    title="Contradictory Opportunity or Payment Claims",
                    description="; ".join(contradiction_texts[:3]),
                    severity=Severity.HIGH if has_high_contradiction else Severity.MEDIUM,
                    evidence_strength=(
                        EvidenceStrength.WEAK
                        if ai_only_contradiction
                        else (
                            EvidenceStrength.STRONG
                            if has_high_contradiction
                            else EvidenceStrength.MODERATE
                        )
                    ),
                    source_type=(
                        SourceType.AI_EXTRACTOR
                        if ai_only_contradiction
                        else SourceType.DETERMINISTIC_RULE
                    ),
                    source_reference=(
                        f"ai:{ai_result.prompt_version}"
                        if ai_only_contradiction and ai_result is not None
                        else "Rule:SEM_CONSISTENCY_01"
                    ),
                    observed_at=now,
                    checked_at=now,
                    method="ai_structured" if ai_only_contradiction else "semantic_consistency_check",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="opportunity_consistency",
                )
            )

        if (
            classification.is_recruitment_related
            and not claims.role_title
            and not claims.claimed_company
            and not claims.application_urls
        ):
            findings.append(
                FindingDTO(
                    signal_code="OPP_INSUFFICIENT_VERIFIABLE_DETAILS",
                    title="Missing Verifiable Company, Role, and Application Details",
                    description="Recruitment message omits verifiable role, company, and official application links.",
                    severity=Severity.LOW,
                    evidence_strength=EvidenceStrength.WEAK,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="Rule:OPP_CONSISTENCY_01",
                    observed_at=now,
                    checked_at=now,
                    method="opportunity_consistency_rules",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="opportunity_consistency",
                )
            )

        if ai_result is not None and ai_result.injection_signals:
            findings.append(
                FindingDTO(
                    signal_code="OPP_PROMPT_INJECTION_PHRASING",
                    title="Instruction-Override Phrasing Detected in Content",
                    description=(
                        "Submitted text contained instruction-override phrasing; ignored by the deterministic policy engine."
                    ),
                    severity=Severity.LOW,
                    evidence_strength=EvidenceStrength.WEAK,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="Security:PromptDefense",
                    observed_at=now,
                    checked_at=now,
                    method="prompt_defense_scan",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="prompt_integrity",
                )
            )

        return findings
