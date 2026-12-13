"""Independent RecruiterVerificationService evaluating recruiter identity claims."""

from __future__ import annotations

from app.extraction.opportunity_extractor import OpportunityExtractionResult
from app.opportunity_intel.brand_intelligence import (
    DynamicBrandIntelligenceEngine,
    RECOGNIZED_ATS_DOMAINS,
    extract_dynamic_brand_slugs,
)
from app.schemas.common import CheckCoverageStatus, VerificationStatus
from app.schemas.responses import CompanyVerificationDTO, RecruiterVerificationDTO, UrlScanDTO
from app.services.domain_dns import DomainDnsService
from app.services.url_normalization import UrlNormalizationService, extract_registrable_domain

_LOOKALIKE_SIGNALS = frozenset(
    {
        "RULE_LOOKALIKE_BRAND_DOMAIN",
        "RULE_LOOKALIKE_TYPOSQUAT",
        "RULE_IDN_HOMOGRAPH_MIXED_SCRIPT",
        "RULE_DECEPTIVE_SUBDOMAIN_BRAND",
    }
)


class RecruiterVerificationService:
    """Evaluates recruiter email domain, header consistency, and company affiliation separately."""

    def __init__(
        self,
        *,
        normalizer: UrlNormalizationService,
        domain_dns: DomainDnsService,
    ) -> None:
        self._normalizer = normalizer
        self._domain_dns = domain_dns

    async def verify(
        self,
        extraction: OpportunityExtractionResult,
        *,
        company_verification: CompanyVerificationDTO,
        scanned_urls: list[UrlScanDTO] | None = None,
    ) -> RecruiterVerificationDTO:
        """Corroborate recruiter identity strictly from verifiable email/domain signals."""
        claims = extraction.claims
        recruiter_email = claims.sender_email
        recruiter_name = claims.recruiter_name
        reasons: list[str] = []
        sources_checked: list[str] = []
        sources_unavailable: list[str] = [
            "internal_hr_directory (not publicly accessible)",
            "linkedin_profile_scraping (prohibited by policy)",
        ]
        limitations: list[str] = [
            "A recruiter name or social profile mention alone never proves employment or authorization.",
        ]

        if not recruiter_email:
            if recruiter_name:
                reasons.append(
                    f"Only recruiter name '{recruiter_name}' was provided without a verifiable corporate email address."
                )
                status = VerificationStatus.UNVERIFIED
            else:
                reasons.append("No recruiter email or identity details were present in the submission.")
                status = VerificationStatus.UNABLE_TO_VERIFY

            return RecruiterVerificationDTO(
                status=status,
                recruiter_name=recruiter_name,
                recruiter_email=None,
                recruiter_domain=None,
                reasons=reasons,
                sources_checked=sources_checked,
                sources_unavailable=sources_unavailable,
                limitations=limitations,
            )

        rec_host = recruiter_email.split("@", 1)[1].lower()
        rec_domain = extract_registrable_domain(rec_host)

        if extraction.from_reply_to_mismatch:
            reasons.append(
                f"Sender '{claims.sender_email}' and Reply-To '{claims.reply_to_email}' use different domains."
            )
            return RecruiterVerificationDTO(
                status=VerificationStatus.CONTRADICTED,
                recruiter_name=recruiter_name,
                recruiter_email=recruiter_email,
                recruiter_domain=rec_domain,
                reasons=reasons,
                sources_checked=["email_header_comparison"],
                sources_unavailable=sources_unavailable,
                limitations=limitations,
            )

        if extraction.free_webmail_recruiter:
            reasons.append(
                f"Recruiter email uses public webmail domain '{rec_domain}' rather than an official corporate domain."
            )
            return RecruiterVerificationDTO(
                status=VerificationStatus.UNVERIFIED,
                recruiter_name=recruiter_name,
                recruiter_email=recruiter_email,
                recruiter_domain=rec_domain,
                reasons=reasons,
                sources_checked=["webmail_domain_check"],
                sources_unavailable=sources_unavailable,
                limitations=limitations,
            )

        # Corporate domain checks: dynamic brand lookalike + DNS/MX/SPF presence
        norm = self._normalizer.normalize(
            f"https://{rec_host}/",
            claimed_company=claims.claimed_company,
            claimed_domain=claims.claimed_company_domain,
            context_is_hiring=True,
        )
        sources_checked.append(f"dns_mx:{rec_host}")
        if not norm.is_valid:
            reasons.append(f"Recruiter domain '{rec_host}' failed URL/domain validation.")
            return RecruiterVerificationDTO(
                status=VerificationStatus.CONTRADICTED,
                recruiter_name=recruiter_name,
                recruiter_email=recruiter_email,
                recruiter_domain=rec_domain,
                reasons=reasons,
                sources_checked=sources_checked,
                sources_unavailable=sources_unavailable,
                limitations=limitations,
            )

        if any(f.signal_code in _LOOKALIKE_SIGNALS for f in norm.findings):
            reasons.append(f"Recruiter email domain '{rec_domain}' matches lookalike, subdomain spoofing, or impersonation patterns.")
            return RecruiterVerificationDTO(
                status=VerificationStatus.CONTRADICTED,
                recruiter_name=recruiter_name,
                recruiter_email=recruiter_email,
                recruiter_domain=rec_domain,
                reasons=reasons,
                sources_checked=sources_checked + ["dynamic_brand_intelligence"],
                sources_unavailable=sources_unavailable,
                limitations=limitations,
            )

        dns_res = await self._domain_dns.analyze(norm)
        has_mx = len(dns_res.records.mx_records) > 0
        has_spf = any("v=spf1" in txt.lower() for txt in dns_res.records.txt_records)
        sources_checked.append(f"dns_txt_spf:{rec_domain}")
        if dns_res.dns_status == CheckCoverageStatus.FAILED:
            sources_unavailable.append(f"dns:{rec_host}")
            reasons.append(f"DNS lookup failed for recruiter domain '{rec_host}'.")
            return RecruiterVerificationDTO(
                status=VerificationStatus.UNABLE_TO_VERIFY,
                recruiter_name=recruiter_name,
                recruiter_email=recruiter_email,
                recruiter_domain=rec_domain,
                reasons=reasons,
                sources_checked=sources_checked,
                sources_unavailable=sources_unavailable,
                limitations=limitations,
            )

        if not dns_res.dns_resolved or not has_mx:
            reasons.append(
                f"Recruiter domain '{rec_domain}' lacks active DNS/MX mail exchange records."
            )
            return RecruiterVerificationDTO(
                status=VerificationStatus.UNVERIFIED,
                recruiter_name=recruiter_name,
                recruiter_email=recruiter_email,
                recruiter_domain=rec_domain,
                reasons=reasons,
                sources_checked=sources_checked,
                sources_unavailable=sources_unavailable,
                limitations=limitations,
            )

        reasons.append(f"Recruiter domain '{rec_domain}' has active DNS and MX records.")
        if not has_spf:
            reasons.append(f"No SPF (v=spf1) TXT policy record found for '{rec_domain}'.")
            limitations.append(
                f"Absence of an SPF policy on '{rec_domain}' weakens sender anti-spoofing guarantees."
            )
        else:
            reasons.append(f"Domain '{rec_domain}' publishes an SPF (v=spf1) TXT record.")

        # Dynamic comparison against claimed company brand even when official domain wasn't extracted cleanly
        dynamic_targets = extract_dynamic_brand_slugs(
            claimed_company=claims.claimed_company,
            claimed_domain=claims.claimed_company_domain,
            official_website=company_verification.official_website,
        )
        brand_match = DynamicBrandIntelligenceEngine().analyze_domain(
            ascii_host=rec_host,
            unicode_host=norm.unicode_host or rec_host,
            registrable_domain=rec_domain,
            dynamic_brands=dynamic_targets or None,
            context_is_hiring=True,
        )
        if any(f.signal_code in _LOOKALIKE_SIGNALS for f in brand_match.findings):
            reasons.append(
                f"Recruiter email domain '{rec_domain}' appears to impersonate '{claims.claimed_company or brand_match.matched_brand}'."
            )
            return RecruiterVerificationDTO(
                status=VerificationStatus.CONTRADICTED,
                recruiter_name=recruiter_name,
                recruiter_email=recruiter_email,
                recruiter_domain=rec_domain,
                reasons=reasons,
                sources_checked=sources_checked + ["dynamic_brand_intelligence"],
                sources_unavailable=sources_unavailable,
                limitations=limitations,
            )

        # Compare against company verification domain and application URLs
        company_domain = claims.claimed_company_domain
        if company_domain and rec_domain != company_domain:
            reasons.append(
                f"Recruiter domain '{rec_domain}' does not match claimed company domain '{company_domain}'."
            )
            return RecruiterVerificationDTO(
                status=VerificationStatus.CONTRADICTED,
                recruiter_name=recruiter_name,
                recruiter_email=recruiter_email,
                recruiter_domain=rec_domain,
                reasons=reasons,
                sources_checked=sources_checked,
                sources_unavailable=sources_unavailable,
                limitations=limitations,
            )

        brand_engine = DynamicBrandIntelligenceEngine()
        app_urls = scanned_urls or []
        app_external_mismatch = False
        for u in app_urls:
            app_url_str = u.final_url or u.normalized_url or u.raw_url
            app_dom = u.final_domain or u.registrable_domain
            rel_status, rel_detail = brand_engine.evaluate_ats_relationship(
                app_url=app_url_str,
                claimed_company=claims.claimed_company,
                claimed_domain=rec_domain,
            )
            if rel_status == "mismatched_ats_slug":
                app_external_mismatch = True
                reasons.append(rel_detail)
            elif rel_status == "external_unknown" and app_dom and app_dom != rec_domain:
                app_external_mismatch = True
                reasons.append(
                    f"Application URL destination '{app_dom}' differs from recruiter domain '{rec_domain}'."
                )

        if company_verification.status == VerificationStatus.CORROBORATED and not app_external_mismatch:
            reasons.append(
                f"Recruiter domain '{rec_domain}' aligns with corroborated company website and application destination."
            )
            limitations.append(
                "Domain alignment supports corporate ownership, though individual account compromise cannot be ruled out without DKIM/SPF headers."
            )
            status = VerificationStatus.CORROBORATED
        else:
            status = VerificationStatus.PARTIALLY_CORROBORATED

        return RecruiterVerificationDTO(
            status=status,
            recruiter_name=recruiter_name,
            recruiter_email=recruiter_email,
            recruiter_domain=rec_domain,
            reasons=reasons,
            sources_checked=sources_checked,
            sources_unavailable=sources_unavailable,
            limitations=limitations,
        )
