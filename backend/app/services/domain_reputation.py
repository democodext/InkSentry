"""Domain Reputation, Compromised Website Path Detection & Threat Campaign Correlation (Phase 9)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import re
import time
from urllib.parse import urlsplit
from uuid import uuid4

from app.opportunity_intel.brand_intelligence import RECOGNIZED_ATS_DOMAINS
from app.schemas.common import CheckCoverageStatus, EvidenceStrength, Severity, SourceType
from app.schemas.responses import DomainReputationDTO, FindingDTO, ThreatCampaignHintDTO
from app.services.domain_dns import DomainDnsResult
from app.services.redirect_analysis import RedirectAnalysisResult
from app.services.threat_intel import ThreatIntelResult
from app.services.url_normalization import NormalizedUrlResult
from app.storage.repositories import (
    DomainObservationRecord,
    SqliteThreatCorrelationRepository,
    ThreatIndicatorRecord,
    hash_cache_key,
)

_SHARED_HOSTING_SUFFIXES = frozenset(
    {
        "github.io",
        "gitlab.io",
        "netlify.app",
        "vercel.app",
        "pages.dev",
        "herokuapp.com",
        "blogspot.com",
        "wordpress.com",
        "sites.google.com",
        "wixsite.com",
        "webflow.io",
        "firebaseapp.com",
        "web.app",
        "cloudfront.net",
        "azurewebsites.net",
    }
)

_SHARED_CDN_IP_PREFIXES = (
    "104.16.",
    "104.17.",
    "104.18.",
    "104.19.",
    "172.64.",
    "172.67.",
    "185.199.108.",
    "185.199.109.",
    "185.199.110.",
    "185.199.111.",
)

_LEGITIMATE_AUTH_DOMAINS = frozenset(
    {
        "accounts.google.com",
        "login.microsoftonline.com",
        "login.live.com",
        "auth0.com",
        "okta.com",
        "oktapreview.com",
        "onelogin.com",
        "pingidentity.com",
        "duosecurity.com",
        "github.com",
        "linkedin.com",
        "appleid.apple.com",
    }
)

# Compromised CMS/static upload paths unexpectedly serving credential-harvesting pages
_CMS_COMPROMISED_PATH_RE = re.compile(
    r"(?i)^/(?:wp-content|wp-includes|uploads|assets/tmp|\.well-known)/(?:.*/)?"
    r"[a-z0-9._-]*(?:login|signin|hr[-_]?login|webmail|verify|kyc|payroll|wallet|sso|office365|password|auth)"
    r"[a-z0-9._-]*\.(?:html?|php|jsp|asp)$"
)

_DISGUISED_SSO_LURE_PATH_RE = re.compile(
    r"(?i)^/(?:webmail[-_]?login|owa[-_]?verify|office365[-_]?(?:login|signin)|"
    r"microsoft[-_]?(?:verify|login)|payroll[-_]?(?:kyc|login|verify))(?:\.[a-z]+)?/?$"
)

_CREDENTIAL_DEST_PATH_RE = re.compile(
    r"(?i)/(?:login|signin|verify|kyc|password|hr[-_]?login|webmail|auth)(?:/|\.html?|\.php|$)"
)


def _is_shared_hosting(domain: str | None, ips: list[str]) -> bool:
    if domain:
        d = domain.lower().strip(".")
        if any(d == suf or d.endswith(f".{suf}") for suf in _SHARED_HOSTING_SUFFIXES):
            return True
    return any(ip.startswith(_SHARED_CDN_IP_PREFIXES) for ip in ips)


def _is_legitimate_auth_portal(host: str | None) -> bool:
    if not host:
        return False
    h = host.lower().strip(".")
    if any(h == d or h.endswith(f".{d}") for d in _LEGITIMATE_AUTH_DOMAINS):
        return True
    return any(h == ats or h.endswith(f".{ats}") for ats in RECOGNIZED_ATS_DOMAINS)


@dataclass(frozen=True, slots=True)
class ReputationAnalysisResult:
    """Structured output of DomainReputationService & ThreatCampaignCorrelator."""

    reputation: DomainReputationDTO | None = None
    campaign_hints: list[ThreatCampaignHintDTO] = field(default_factory=list)
    findings: list[FindingDTO] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    history_coverage: CheckCoverageStatus = CheckCoverageStatus.SKIPPED


class DomainReputationService:
    """Evaluates compromised website indicators, credential-harvesting paths, and campaign history."""

    def __init__(
        self,
        *,
        correlation_repo: SqliteThreatCorrelationRepository | None = None,
    ) -> None:
        self._repo = correlation_repo

    async def evaluate(
        self,
        *,
        normalized: NormalizedUrlResult,
        dns_result: DomainDnsResult | None,
        redir_result: RedirectAnalysisResult | None,
        ti_result: ThreatIntelResult,
        is_known_malicious_or_high_risk: bool = False,
    ) -> ReputationAnalysisResult:
        """Analyze compromised-path patterns, redirect credential lures, domain age cautions, and DB history."""
        if not normalized.is_valid or not normalized.registrable_domain:
            return ReputationAnalysisResult(history_coverage=CheckCoverageStatus.SKIPPED)

        now = datetime.now(timezone.utc)
        now_epoch = int(time.time())
        findings: list[FindingDTO] = []
        limitations: list[str] = []
        hints: list[ThreatCampaignHintDTO] = []
        notes: list[str] = []

        target_url = (redir_result.final_url if redir_result and redir_result.final_url else None) or normalized.normalized_url or ""
        parsed_final = urlsplit(target_url)
        final_host = (parsed_final.hostname or normalized.ascii_host or "").lower()
        final_domain = (
            redir_result.final_registrable_domain if redir_result and redir_result.final_registrable_domain else None
        ) or normalized.registrable_domain
        final_path = parsed_final.path or "/"
        initial_path = urlsplit(normalized.normalized_url or "").path or "/"

        ips = list(dns_result.records.a_records + dns_result.records.aaaa_records) if dns_result else []
        mx = list(dns_result.records.mx_records) if dns_result else []
        has_spf = dns_result.has_spf if dns_result else False
        age_days = dns_result.domain_age_days if dns_result else None
        uses_https = parsed_final.scheme == "https"
        shared_hosting = _is_shared_hosting(final_domain, ips)
        legit_auth = _is_legitimate_auth_portal(final_host)

        if uses_https:
            notes.append("HTTPS is enabled; TLS encryption alone never establishes domain legitimacy.")
        if age_days is not None and age_days >= 365:
            notes.append(f"Aged domain ({age_days} days); historical age does not rule out site compromise.")
        if shared_hosting:
            notes.append("Hosted on shared cloud/CDN infrastructure; shared IP alone never implies common ownership.")

        # 1. Compromised CMS/upload credential-harvesting paths (H-SCM-01 class; never fires on normal /login)
        compromised_path = False
        if not legit_auth:
            for candidate_path in {initial_path, final_path}:
                if _CMS_COMPROMISED_PATH_RE.match(candidate_path):
                    compromised_path = True
                    findings.append(
                        FindingDTO(
                            signal_code="REP_COMPROMISED_CMS_CREDENTIAL_PATH",
                            title="Unexpected Credential Page Hosted Inside Static/CMS Directory",
                            description=(
                                f"Path '{candidate_path}' on '{final_domain}' serves a login or verification lure "
                                "from a CMS plugin/upload directory, strongly indicative of a compromised host."
                            ),
                            severity=Severity.HIGH,
                            evidence_strength=EvidenceStrength.STRONG,
                            source_type=SourceType.DETERMINISTIC_RULE,
                            source_reference=f"ReputationPath:{final_domain}",
                            observed_at=now,
                            checked_at=now,
                            method="compromised_path_detection",
                            verification_method="cms_upload_credential_path_check",
                            confidence="high",
                            limitations=[
                                "Heuristic detects static/CMS upload directories serving HTML login lures; inspect origin site notices."
                            ],
                            provider="inksentry_reputation",
                            indicator_type="path_pattern",
                            indicator_value=candidate_path[:320],
                            match_category="compromised_credential_drop",
                            freshness="live",
                            coverage=CheckCoverageStatus.COMPLETED,
                            correlation_group="compromised_infrastructure",
                            recommended_action="Do not enter credentials on unexpected static CMS paths of third-party blogs or domains.",
                        )
                    )
                    break

            if not compromised_path and any(_DISGUISED_SSO_LURE_PATH_RE.match(p) for p in (initial_path, final_path)):
                compromised_path = True
                findings.append(
                    FindingDTO(
                        signal_code="REP_SUSPICIOUS_CREDENTIAL_PATH",
                        title="Disguised Webmail or Enterprise SSO Lure Path",
                        description=(
                            f"Unrecognized domain '{final_domain}' exposes an impersonated SSO/webmail path ('{final_path}')."
                        ),
                        severity=Severity.MEDIUM,
                        evidence_strength=EvidenceStrength.MODERATE,
                        source_type=SourceType.DETERMINISTIC_RULE,
                        source_reference=f"ReputationPath:{final_domain}",
                        observed_at=now,
                        checked_at=now,
                        method="compromised_path_detection",
                        verification_method="disguised_sso_path_check",
                        confidence="medium",
                        limitations=["Confirm the domain officially hosts corporate webmail or SSO before logging in."],
                        provider="inksentry_reputation",
                        indicator_type="path_pattern",
                        indicator_value=final_path[:320],
                        match_category="disguised_sso_lure",
                        freshness="live",
                        coverage=CheckCoverageStatus.COMPLETED,
                        correlation_group="compromised_infrastructure",
                    )
                )

        # 2. Cross-domain redirect into an unverified credential-harvesting destination
        cross_domain_redirect = bool(
            redir_result
            and redir_result.final_registrable_domain
            and normalized.registrable_domain
            and redir_result.final_registrable_domain != normalized.registrable_domain
        )
        if cross_domain_redirect and not legit_auth and _CREDENTIAL_DEST_PATH_RE.search(final_path):
            findings.append(
                FindingDTO(
                    signal_code="REP_CREDENTIAL_REDIRECT_DESTINATION",
                    title="Cross-Domain Redirect to Credential-Harvesting Path",
                    description=(
                        f"Link redirected from '{normalized.registrable_domain}' to external credential/login path "
                        f"'{final_domain}{final_path}'."
                    ),
                    severity=Severity.MEDIUM,
                    evidence_strength=EvidenceStrength.MODERATE,
                    source_type=SourceType.REDIRECT_TRACER,
                    source_reference=f"RedirectCred:{normalized.registrable_domain}->{final_domain}",
                    observed_at=now,
                    checked_at=now,
                    method="redirect_credential_check",
                    verification_method="redirect_destination_path_inspection",
                    confidence="medium",
                    limitations=["Verify whether an external SSO redirect is expected for this service."],
                    provider="inksentry_reputation",
                    indicator_type="url",
                    indicator_value=f"{final_domain}{final_path}"[:320],
                    match_category="credential_redirect_destination",
                    freshness="live",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="redirect_destination",
                )
            )

        # Build lightweight correlation hints
        for ip in ips[:3]:
            hints.append(
                ThreatCampaignHintDTO(
                    relationship_type="shared_infrastructure_context" if shared_hosting else "domain_to_ip",
                    target_value=ip,
                    confidence="low" if shared_hosting else "medium",
                    shared_infrastructure_only=shared_hosting,
                    observed_at=now,
                )
            )
        if cross_domain_redirect and redir_result and redir_result.final_registrable_domain:
            hints.append(
                ThreatCampaignHintDTO(
                    relationship_type="domain_to_redirect",
                    target_value=redir_result.final_registrable_domain,
                    confidence="medium",
                    observed_at=now,
                )
            )

        # 3. Historical domain observations & campaign indicator correlation in SQLite
        history_cov = CheckCoverageStatus.SKIPPED
        prior_count = 0
        infra_drift = False
        if self._repo is not None:
            history_cov = CheckCoverageStatus.COMPLETED
            domains_to_check = list(dict.fromkeys([normalized.registrable_domain, final_domain]))
            history = await self._repo.list_domain_history(final_domain, limit=5)
            prior_count = len(history)
            if history:
                prev = history[0]
                if prev.resolved_ips and ips and set(prev.resolved_ips).isdisjoint(set(ips)) and not shared_hosting:
                    infra_drift = True
                    notes.append(
                        f"Resolved IP changed from {', '.join(prev.resolved_ips[:2])} to {', '.join(ips[:2])}."
                    )
                    if compromised_path or cross_domain_redirect or prev.last_reputation_status in {"KNOWN MALICIOUS", "HIGH RISK / SUSPICIOUS"}:
                        findings.append(
                            FindingDTO(
                                signal_code="REP_INFRASTRUCTURE_DRIFT",
                                title="Unexpected Hosting IP Shift Paired With Risk Indicators",
                                description=(
                                    f"Domain '{final_domain}' shifted hosting IP(s) from {prev.resolved_ips[:2]} "
                                    f"to {ips[:2]} alongside suspicious path or redirect activity."
                                ),
                                severity=Severity.MEDIUM,
                                evidence_strength=EvidenceStrength.MODERATE,
                                source_type=SourceType.DNS_RDAP,
                                source_reference=f"History:{final_domain}",
                                observed_at=now,
                                checked_at=now,
                                method="historical_dns_comparison",
                                verification_method="sqlite_domain_observation_history",
                                confidence="medium",
                                limitations=["CDN rotations can alter IPs on legitimate sites; drift alone is never proof of attack."],
                                provider="inksentry_history",
                                indicator_type="ip",
                                indicator_value=",".join(ips[:2])[:320],
                                match_category="infrastructure_drift",
                                freshness="historical",
                                coverage=CheckCoverageStatus.COMPLETED,
                                correlation_group="infrastructure_history",
                            )
                        )

            related_inds = await self._repo.find_related_indicators(
                domains=domains_to_check,
                ips=[] if shared_hosting else ips,
                now_epoch=now_epoch,
            )
            # Only flag historical campaign correlation if TI didn't already hit live for the exact same domain
            live_ti_hit = bool(ti_result.hits)
            for ind in related_inds[:4]:
                hints.append(
                    ThreatCampaignHintDTO(
                        relationship_type="domain_to_campaign" if ind.campaign_id else "domain_to_threat_feed",
                        target_value=ind.registrable_domain,
                        campaign_id=ind.campaign_id,
                        provider=ind.provider,
                        confidence="high" if ind.severity in {"critical", "high"} else "medium",
                        shared_infrastructure_only=False,
                    )
                )
            if related_inds and not live_ti_hit:
                top_ind = related_inds[0]
                is_strong_ind = top_ind.severity in {"critical", "high"}
                findings.append(
                    FindingDTO(
                        signal_code="CORR_KNOWN_CAMPAIGN_LINK",
                        title="Linked to Prior Threat Feed or Phishing Campaign Indicator",
                        description=(
                            f"Infrastructure for '{final_domain}' correlates with recorded indicator "
                            f"({top_ind.match_category}"
                            f"{f', campaign {top_ind.campaign_id}' if top_ind.campaign_id else ''}) "
                            f"from {top_ind.provider}."
                        ),
                        severity=Severity.HIGH if is_strong_ind else Severity.MEDIUM,
                        evidence_strength=EvidenceStrength.STRONG if is_strong_ind else EvidenceStrength.MODERATE,
                        source_type=SourceType.DETERMINISTIC_RULE,
                        source_reference=f"Campaign:{top_ind.campaign_id or top_ind.provider}",
                        observed_at=datetime.fromisoformat(top_ind.observed_at),
                        checked_at=now,
                        method="threat_campaign_correlation",
                        verification_method="sqlite_campaign_indicator_correlation",
                        confidence="high" if is_strong_ind else "medium",
                        limitations=["Historical correlation reflects prior non-expired feed observations and does not replace live reputation confirmation."],
                        provider=top_ind.provider,
                        indicator_type="campaign" if top_ind.campaign_id else "domain",
                        indicator_value=(top_ind.campaign_id or top_ind.registrable_domain)[:320],
                        match_category=top_ind.match_category[:100],
                        freshness="historical",
                        coverage=CheckCoverageStatus.COMPLETED,
                        correlation_group="campaign_correlation",
                    )
                )

            # Persist current live malicious feed verdicts as correlated indicators for campaign linking
            for verdict in ti_result.verdicts:
                if verdict.status == "malicious":
                    ind_key = hash_cache_key(f"ind:domain:{final_domain}")
                    await self._repo.upsert_indicator(
                        ThreatIndicatorRecord(
                            indicator_key=ind_key,
                            indicator_type="domain",
                            registrable_domain=final_domain,
                            campaign_id=verdict.campaign_id,
                            provider=verdict.provider,
                            match_category=verdict.match_category or "malicious_url",
                            severity="high",
                            observed_at=(verdict.observed_at or verdict.checked_at).isoformat(),
                            expires_at_epoch=now_epoch + 86_400,
                        )
                    )
                    hints.append(
                        ThreatCampaignHintDTO(
                            relationship_type="domain_to_campaign" if verdict.campaign_id else "domain_to_threat_feed",
                            target_value=final_domain,
                            campaign_id=verdict.campaign_id,
                            provider=verdict.provider,
                            confidence="high",
                            observed_at=verdict.observed_at or verdict.checked_at,
                        )
                    )

            # Record privacy-safe domain observation snapshot
            rep_label = (
                "KNOWN MALICIOUS"
                if ti_result.hits
                else ("HIGH RISK / SUSPICIOUS" if (compromised_path or is_known_malicious_or_high_risk) else "NO KNOWN THREAT DETECTED")
            )
            await self._repo.record_domain_observation(
                DomainObservationRecord(
                    observation_id=str(uuid4()),
                    domain_sha256=hash_cache_key(final_domain),
                    registrable_domain=final_domain,
                    resolved_ips=ips[:10],
                    mx_records=mx[:10],
                    spf_present=has_spf,
                    domain_age_days=age_days,
                    cert_summary="https_tls_present" if uses_https else "http_plaintext",
                    last_reputation_status=rep_label,
                    observed_at_epoch=now_epoch,
                )
            )

        reputation = DomainReputationDTO(
            registrable_domain=final_domain,
            domain_age_days=age_days,
            has_spf=has_spf if dns_result else None,
            has_mx=bool(mx) if dns_result else None,
            uses_https=uses_https,
            infrastructure_drift_detected=infra_drift,
            compromised_path_suspected=compromised_path,
            shared_hosting_detected=shared_hosting,
            prior_observations_count=prior_count,
            notes=notes[:12],
        )

        return ReputationAnalysisResult(
            reputation=reputation,
            campaign_hints=hints[:10],
            findings=findings,
            limitations=list(dict.fromkeys(limitations)),
            history_coverage=history_cov,
        )
