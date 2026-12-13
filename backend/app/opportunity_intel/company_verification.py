"""Independent CompanyVerificationService backed by DomainDnsService and SafeHttpClient."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from app.core.exceptions import InkSentryError
from app.extraction.opportunity_extractor import OpportunityExtractionResult
from app.opportunity_intel.brand_intelligence import (
    DynamicBrandIntelligenceEngine,
    RECOGNIZED_ATS_DOMAINS,
    extract_dynamic_brand_slugs,
)
from app.schemas.common import CheckCoverageStatus, VerificationStatus
from app.schemas.responses import (
    CompanyVerificationDTO,
    UrlScanDTO,
    VerificationAxisState,
    VerificationBreakdownDTO,
)
from app.security.ssrf_guard import SafeHttpClient
from app.services.domain_dns import DomainDnsService
from app.services.url_normalization import UrlNormalizationService, extract_registrable_domain

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)

_LOOKALIKE_SIGNALS = frozenset(
    {
        "RULE_LOOKALIKE_BRAND_DOMAIN",
        "RULE_LOOKALIKE_TYPOSQUAT",
        "RULE_IDN_HOMOGRAPH_MIXED_SCRIPT",
        "RULE_DECEPTIVE_SUBDOMAIN_BRAND",
    }
)


class CompanyVerificationService:
    """Verifies claimed company domain, official website, and careers page via SSRF-safe checks."""

    def __init__(
        self,
        *,
        normalizer: UrlNormalizationService,
        domain_dns: DomainDnsService,
        safe_http_client: SafeHttpClient,
    ) -> None:
        self._normalizer = normalizer
        self._domain_dns = domain_dns
        self._safe_http = safe_http_client

    async def verify(
        self,
        extraction: OpportunityExtractionResult,
        *,
        scanned_urls: list[UrlScanDTO] | None = None,
        is_recruitment: bool = True,
    ) -> CompanyVerificationDTO:
        """Corroborate claimed company identity without assuming website == genuine recruiter."""
        claims = extraction.claims
        claimed_company = claims.claimed_company
        candidate_site = extraction.official_website_candidate
        careers_candidate = extraction.careers_page_candidate

        verified_claims: list[str] = []
        unverified_claims: list[str] = []
        contradictions: list[str] = []
        sources_checked: list[str] = []
        sources_unavailable: list[str] = []
        limitations: list[str] = [
            "An existing company website does not prove a specific recruiter or message is authorized by that company."
        ]

        if not claimed_company and not candidate_site:
            return CompanyVerificationDTO(
                status=VerificationStatus.UNABLE_TO_VERIFY,
                claimed_company=None,
                unverified_claims=["No company name or corporate website domain provided."],
                sources_unavailable=["company_website", "careers_page"],
                limitations=limitations,
                verification_breakdown=VerificationBreakdownDTO(
                    domain_exists="unavailable",
                    organization_identity_corroborated="unavailable",
                    sender_domain_authenticated="unavailable",
                    message_sender_authorized="unavailable",
                    specific_program_verified="unavailable",
                    payment_beneficiary_verified="unavailable",
                ),
            )

        if not candidate_site:
            return CompanyVerificationDTO(
                status=VerificationStatus.UNVERIFIED,
                claimed_company=claimed_company,
                unverified_claims=[
                    f"Claimed company '{claimed_company}' has no verifiable corporate domain in submission."
                ],
                sources_unavailable=["official_company_domain", "careers_page"],
                limitations=limitations,
                verification_breakdown=VerificationBreakdownDTO(
                    domain_exists="unavailable",
                    organization_identity_corroborated="unverified",
                    sender_domain_authenticated="unavailable",
                    message_sender_authorized="unverified",
                    specific_program_verified="unverified",
                    payment_beneficiary_verified=(
                        "unverified"
                        if any(
                            fc.payment_direction in {"outbound_from_user", "schedule_or_deadline"}
                            for fc in claims.financial_claims
                        )
                        else "unavailable"
                    ),
                ),
            )

        norm = self._normalizer.normalize(
            candidate_site,
            claimed_company=claimed_company,
            claimed_domain=claims.claimed_company_domain,
            context_is_hiring=is_recruitment,
        )
        if not norm.is_valid or not norm.normalized_url or not norm.registrable_domain:
            is_contradicted = bool(norm.findings)
            return CompanyVerificationDTO(
                status=VerificationStatus.CONTRADICTED if is_contradicted else VerificationStatus.UNVERIFIED,
                claimed_company=claimed_company,
                contradictions=[norm.validation_error or "Claimed company website failed safety validation."],
                sources_checked=["url_normalization"],
                limitations=limitations,
                verification_breakdown=VerificationBreakdownDTO(
                    domain_exists="contradicted" if is_contradicted else "unverified",
                    organization_identity_corroborated="contradicted" if is_contradicted else "unverified",
                    sender_domain_authenticated="unavailable",
                    message_sender_authorized="unavailable",
                    specific_program_verified="contradicted" if is_contradicted else "unverified",
                    payment_beneficiary_verified="unavailable",
                ),
            )

        # Lookalike/homograph/subdomain spoof check on the claimed corporate domain itself
        if any(f.signal_code in _LOOKALIKE_SIGNALS for f in norm.findings):
            contradictions.append(
                f"Domain '{norm.registrable_domain}' exhibits brand lookalike, subdomain spoofing, or homograph indicators."
            )
            return CompanyVerificationDTO(
                status=VerificationStatus.CONTRADICTED,
                claimed_company=claimed_company,
                official_website=norm.normalized_url,
                contradictions=contradictions,
                sources_checked=["url_normalization", "dynamic_brand_intelligence"],
                limitations=limitations,
                verification_breakdown=VerificationBreakdownDTO(
                    domain_exists="unverified",
                    organization_identity_corroborated="contradicted",
                    sender_domain_authenticated="unavailable",
                    message_sender_authorized="contradicted",
                    specific_program_verified="contradicted",
                    payment_beneficiary_verified="unverified" if claims.financial_claims else "unavailable",
                ),
            )

        dns_res = await self._domain_dns.analyze(norm)
        sources_checked.append(f"dns:{norm.registrable_domain}")
        if not dns_res.dns_resolved:
            if dns_res.dns_status == CheckCoverageStatus.FAILED:
                sources_unavailable.append(f"dns:{norm.registrable_domain}")
                return CompanyVerificationDTO(
                    status=VerificationStatus.UNABLE_TO_VERIFY,
                    claimed_company=claimed_company,
                    official_website=norm.normalized_url,
                    unverified_claims=[f"DNS lookup failed for '{norm.registrable_domain}'."],
                    sources_checked=sources_checked,
                    sources_unavailable=sources_unavailable,
                    limitations=limitations + dns_res.limitations,
                    verification_breakdown=VerificationBreakdownDTO(
                        domain_exists="unavailable",
                        organization_identity_corroborated="unavailable",
                        sender_domain_authenticated="unavailable",
                        message_sender_authorized="unavailable",
                        specific_program_verified="unavailable",
                        payment_beneficiary_verified="unavailable",
                    ),
                )
            contradictions.append(f"Claimed company domain '{norm.registrable_domain}' did not resolve in DNS.")
            return CompanyVerificationDTO(
                status=VerificationStatus.UNVERIFIED,
                claimed_company=claimed_company,
                official_website=norm.normalized_url,
                unverified_claims=contradictions,
                sources_checked=sources_checked,
                limitations=limitations,
                verification_breakdown=VerificationBreakdownDTO(
                    domain_exists="unverified",
                    organization_identity_corroborated="unverified",
                    sender_domain_authenticated="unavailable",
                    message_sender_authorized="unverified",
                    specific_program_verified="unverified",
                    payment_beneficiary_verified="unverified" if claims.financial_claims else "unavailable",
                ),
            )

        verified_claims.append(f"Corporate domain '{norm.registrable_domain}' resolves in DNS.")
        if dns_res.domain_age_days is not None and dns_res.domain_age_days < 30:
            unverified_claims.append(
                f"Corporate domain '{norm.registrable_domain}' was registered {dns_res.domain_age_days} day(s) ago."
            )
            limitations.append("Newly registered domains (<30 days) require elevated caution.")

        # Safe HTTP check on official website & optional careers page
        website_reachable = False
        try:
            home_resp = await self._safe_http.fetch(norm.normalized_url, method="GET")
            sources_checked.append(f"https:{norm.registrable_domain}")
            if 200 <= home_resp.status_code < 400:
                website_reachable = True
                verified_claims.append(f"Official website responded with HTTP {home_resp.status_code}.")
                title_m = _TITLE_RE.search(home_resp.body_snippet.decode("utf-8", errors="ignore"))
                if title_m and claimed_company:
                    site_title = re.sub(r"\s+", " ", title_m.group(1)).strip().lower()
                    company_root = claimed_company.lower().split()[0]
                    if len(company_root) >= 3 and company_root in site_title:
                        verified_claims.append(
                            f"Website title references '{claimed_company}'."
                        )
        except InkSentryError:
            sources_unavailable.append(f"https:{norm.registrable_domain}")

        verified_careers_url: str | None = None
        careers_probe_urls: list[str] = []
        if careers_candidate:
            careers_probe_urls.append(careers_candidate)
        if is_recruitment:
            for fallback_path in (
                f"https://{norm.ascii_host}/careers",
                f"https://{norm.ascii_host}/jobs",
            ):
                if fallback_path not in careers_probe_urls:
                    careers_probe_urls.append(fallback_path)

        for c_url in careers_probe_urls:
            if not c_url:
                continue
            try:
                c_parsed = urlsplit(c_url)
                if c_parsed.hostname and extract_registrable_domain(c_parsed.hostname) == norm.registrable_domain:
                    c_resp = await self._safe_http.fetch(c_url, method="GET")
                    sources_checked.append(f"careers:{c_url}")
                    if 200 <= c_resp.status_code < 400:
                        verified_careers_url = c_resp.final_url
                        verified_claims.append(f"Official careers path reachable at '{c_resp.final_url}'.")
                        break
            except InkSentryError:
                sources_unavailable.append(f"careers:{c_url}")

        # Check application URL destination alignment + dynamic brand/ATS verification
        brand_engine = DynamicBrandIntelligenceEngine()
        dynamic_targets = extract_dynamic_brand_slugs(
            claimed_company=claimed_company,
            claimed_domain=norm.registrable_domain,
            official_website=norm.normalized_url,
        )
        app_urls = scanned_urls or []
        has_third_party_form = any(
            u.is_user_content_hosting or u.destination_kind in {"google_forms", "third_party_form"}
            for u in app_urls
        )
        has_official_portal = any(
            not u.is_user_content_hosting and u.destination_kind in {"official_portal", "enterprise_ats"}
            for u in app_urls
        )
        has_aligned_ats = False
        for u in app_urls:
            if u.is_user_content_hosting:
                unverified_claims.append(
                    "User-content hosting does not independently confirm organization ownership."
                )
                continue
            app_url_str = u.final_url or u.normalized_url or u.raw_url
            app_dom = u.final_domain or u.registrable_domain
            if not app_dom:
                continue
            rel_status, rel_detail = brand_engine.evaluate_ats_relationship(
                app_url=app_url_str,
                claimed_company=claimed_company,
                claimed_domain=norm.registrable_domain,
            )
            sources_checked.append(f"app_dest:{app_dom}")
            if rel_status in {"official_domain", "aligned_ats"}:
                verified_claims.append(rel_detail)
                if rel_status == "aligned_ats" and u.dns_resolved:
                    has_aligned_ats = True
            elif rel_status == "mismatched_ats_slug":
                unverified_claims.append(rel_detail)
            elif rel_status == "external_ats_unverified":
                unverified_claims.append(rel_detail)
            else:
                # Check if external destination impersonates the claimed company dynamically
                app_host = ""
                try:
                    app_host = (urlsplit(app_url_str).hostname or app_dom).lower()
                except ValueError:
                    app_host = app_dom.lower()
                app_brand_match = brand_engine.analyze_domain(
                    ascii_host=app_host,
                    unicode_host=app_host,
                    registrable_domain=app_dom.lower(),
                    dynamic_brands=dynamic_targets or None,
                    context_is_hiring=is_recruitment,
                )
                if app_brand_match.findings and any(
                    f.signal_code in _LOOKALIKE_SIGNALS for f in app_brand_match.findings
                ):
                    contradictions.append(
                        f"Application URL '{app_dom}' appears to impersonate '{claimed_company or norm.registrable_domain}'."
                    )
                else:
                    unverified_claims.append(
                        f"Application destination '{app_dom}' is external to '{norm.registrable_domain}'."
                    )

        if is_recruitment and not verified_careers_url and not has_aligned_ats:
            unverified_claims.append("Official careers page could not be independently confirmed.")

        if contradictions:
            status = VerificationStatus.CONTRADICTED
        elif website_reachable and (
            (is_recruitment and (verified_careers_url or has_aligned_ats))
            or (not is_recruitment and has_official_portal and not unverified_claims)
            or not unverified_claims
        ):
            status = VerificationStatus.CORROBORATED
        elif website_reachable or verified_claims:
            status = VerificationStatus.PARTIALLY_CORROBORATED
            limitations.append(
                "PARTIALLY_CORROBORATED reflects partial domain or website checks only and never proves sender authorization, message authenticity, or program legitimacy."
            )
        else:
            status = VerificationStatus.UNVERIFIED

        # Compute granular verification breakdown (never infer sender/beneficiary/program auth from domain alone)
        domain_state: VerificationAxisState = "verified" if dns_res.dns_resolved else "unverified"
        org_state: VerificationAxisState = (
            "verified"
            if status == VerificationStatus.CORROBORATED
            else ("contradicted" if status == VerificationStatus.CONTRADICTED else "unverified")
        )

        # Sender authorization from extracted identity provenance (email_pipeline upgrades if DKIM/SPF verified)
        sender_id_rec = next(
            (r for r in claims.identity_records if r.role in {"outer_sender", "sender"} and r.identifier),
            None,
        )
        sender_dom_auth: VerificationAxisState = "unavailable"
        msg_sender_auth: VerificationAxisState = "unavailable"
        if extraction.from_reply_to_mismatch:
            msg_sender_auth = "contradicted"
        elif sender_id_rec and sender_id_rec.identifier and "@" in sender_id_rec.identifier:
            s_host = sender_id_rec.identifier.split("@", 1)[1].lower()
            s_reg = extract_registrable_domain(s_host)
            if s_reg != norm.registrable_domain:
                msg_sender_auth = "unverified"
                unverified_claims.append(
                    f"Message sender '{sender_id_rec.identifier}' domain differs from '{norm.registrable_domain}'."
                )
            else:
                # Corporate domain match in unauthenticated text/DOM still cannot prove sender authorization alone
                msg_sender_auth = "unverified"

        # Specific program/offer verification (never treat external forms as corroborated official programs)
        if has_third_party_form:
            program_state: VerificationAxisState = "unverified"
        elif verified_careers_url or (website_reachable and has_official_portal and not contradictions):
            program_state = "verified"
        elif website_reachable:
            program_state = "unverified"
        else:
            program_state = "unavailable"

        # Payment beneficiary verification (strictly requires outbound fee beneficiary + corroborated org + no external form)
        outbound_fees = [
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
        if not outbound_fees and not claims.financial_requests:
            beneficiary_state: VerificationAxisState = "unavailable"
        else:
            named_beneficiaries = [fc.beneficiary.strip().lower() for fc in outbound_fees if fc.beneficiary]
            org_tokens = [
                t
                for t in re.split(r"[\s._-]+", (claimed_company or norm.registrable_domain.split(".")[0]).lower())
                if len(t) >= 3
            ]
            beneficiary_matches_org = bool(
                named_beneficiaries
                and org_state == "verified"
                and not has_third_party_form
                and any(tok in ben for ben in named_beneficiaries for tok in org_tokens)
            )
            beneficiary_state = "verified" if beneficiary_matches_org else "unverified"
            if beneficiary_state == "unverified":
                unverified_claims.append(
                    "Payment beneficiary could not be independently verified against an official corporate portal."
                )

        breakdown = VerificationBreakdownDTO(
            domain_exists=domain_state,
            organization_identity_corroborated=org_state,
            sender_domain_authenticated=sender_dom_auth,
            message_sender_authorized=msg_sender_auth,
            specific_program_verified=program_state,
            payment_beneficiary_verified=beneficiary_state,
        )

        return CompanyVerificationDTO(
            status=status,
            claimed_company=claimed_company,
            official_website=norm.normalized_url,
            careers_page_url=verified_careers_url,
            verified_claims=verified_claims,
            unverified_claims=list(dict.fromkeys(unverified_claims)),
            contradictions=contradictions,
            sources_checked=list(dict.fromkeys(sources_checked)),
            sources_unavailable=list(dict.fromkeys(sources_unavailable)),
            limitations=list(dict.fromkeys(limitations)),
            verification_breakdown=breakdown,
        )
