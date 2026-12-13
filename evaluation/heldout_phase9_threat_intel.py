"""Phase 9 separate unseen held-out Threat Intelligence & Domain Reputation benchmark (22 cases).

Evaluates:
- Aged compromised CMS/credential sites
- Disguised SSO & credential-harvesting paths
- Malicious cross-domain redirect chains
- Conflicting Threat Intelligence providers
- Stale cached Threat-Intel matches
- Complete provider outage resilience (must remain UNABLE TO VERIFY, never clean)
- Historical campaign correlations
- Legitimate controls: aged sites, generic login pages, shared hosting/CDN, legitimate SSO auth portals
"""

from __future__ import annotations

import argparse
import asyncio
import csv
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import time

EVAL_DIR = Path(__file__).resolve().parent
REPO_ROOT = EVAL_DIR.parent
BACKEND_ROOT = REPO_ROOT / "backend"
for _p in (str(REPO_ROOT), str(BACKEND_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import httpx  # noqa: E402
from evaluation.benchmark_runner import REPORTS_DIR  # noqa: E402
from evaluation.metrics import compute_category_breakdown, compute_structured_metrics  # noqa: E402
from app.adapters.threat_intel.mock_adapter import MockThreatIntelAdapter  # noqa: E402
from app.orchestrators.url_pipeline import SharedUrlScanPipeline  # noqa: E402
from app.risk.policy import RiskPolicyEngine  # noqa: E402
from app.schemas.common import IngestionSource, InputType, RiskStatus  # noqa: E402
from app.schemas.ingestion import ConsentMetadata, ContentEnvelope, SourceProvenance  # noqa: E402
from app.security.ssrf_guard import SafeHttpClient, make_dns_resolver  # noqa: E402
from app.services.domain_dns import DnsRecordsSnapshot, DomainDnsService  # noqa: E402
from app.services.domain_reputation import DomainReputationService  # noqa: E402
from app.services.redirect_analysis import RedirectAnalysisService  # noqa: E402
from app.services.threat_intel import ThreatIntelService  # noqa: E402
from app.services.url_normalization import UrlNormalizationService  # noqa: E402
from app.storage.database import init_sqlite_schema  # noqa: E402
from app.storage.repositories import (  # noqa: E402
    SqliteThreatCacheRepository,
    SqliteThreatCorrelationRepository,
    ThreatIndicatorRecord,
    hash_cache_key,
)


@dataclass(frozen=True)
class HeldoutThreatCase:
    case_id: str
    family: str
    true_label: str  # "scam" | "legitimate" | "outage_control"
    url: str
    summary: str
    mode: str = "standard"  # "standard" | "conflicting" | "stale_cache" | "outage"


def _build_pipes(db_path: str):
    init_sqlite_schema(db_path)
    cache_repo = SqliteThreatCacheRepository(db_path)
    corr_repo = SqliteThreatCorrelationRepository(db_path)

    class _Dns:
        async def lookup(self, hostname: str, *, timeout_seconds: float) -> DnsRecordsSnapshot:
            if "cdn-hosted" in hostname or "github.io" in hostname or "netlify.app" in hostname:
                return DnsRecordsSnapshot(a_records=["104.16.22.10"], mx_records=[], txt_records=[])
            return DnsRecordsSnapshot(
                a_records=["93.184.216.34"],
                mx_records=[f"10 mx.{hostname}"],
                txt_records=[f"v=spf1 include:_spf.{hostname} -all"],
            )

    async def _pub(host: str, _p: int) -> list[str]:
        return ["104.16.22.10"] if ("cdn-hosted" in host or "github.io" in host or "netlify.app" in host) else ["93.184.216.34"]

    def _http(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        if "rdap" in u:
            reg = (datetime.now(timezone.utc) - timedelta(days=2000)).strftime("%Y-%m-%dT%H:%M:%SZ")
            return httpx.Response(200, headers={"Content-Type": "application/rdap+json"}, json={"events": [{"eventAction": "registration", "eventDate": reg}]})
        if "evil-hop.example" in u:
            return httpx.Response(302, headers={"Location": "https://malicious-final-drop.example/auth", "Content-Type": "text/html"})
        if "short-login-hop.example" in u:
            return httpx.Response(302, headers={"Location": "https://cred-harvest-dest.example/wp-content/webmail.html", "Content-Type": "text/html"})
        return httpx.Response(200, headers={"Content-Type": "text/html"}, content=b"<html><title>Page</title></html>")

    safe_http = SafeHttpClient(dns_resolver=make_dns_resolver(_pub), transport=httpx.MockTransport(_http))
    safe_rdap = SafeHttpClient(
        dns_resolver=make_dns_resolver(_pub),
        transport=httpx.MockTransport(_http),
        allowed_content_types=frozenset({"application/json", "application/rdap+json"}),
    )
    dns_svc = DomainDnsService(dns_adapter=_Dns(), safe_http_client=safe_rdap, rdap_enabled=True)
    redir_svc = RedirectAnalysisService(safe_http_client=safe_http)
    norm = UrlNormalizationService()
    rep_svc = DomainReputationService(correlation_repo=corr_repo)

    ti_standard = ThreatIntelService(
        providers=[
            MockThreatIntelAdapter(
                provider_name="google_web_risk",
                malicious_urls={
                    "https://malicious-final-drop.example/auth",
                    "https://disputed-phish.example/signin",
                    "https://aged-malware-portal.example/portal",
                },
                configured=True,
            ),
            MockThreatIntelAdapter(
                provider_name="threatfox",
                malicious_domains={"botnet-relay-hr.example"},
                configured=True,
                campaign_id="SnakeKeylogger",
            ),
        ],
        cache_repo=cache_repo,
        positive_ttl_seconds=100,
    )
    ti_outage = ThreatIntelService(
        providers=[MockThreatIntelAdapter(provider_name="google_web_risk", simulate_error="HTTP 503", configured=True)],
        cache_repo=None,
    )

    pipe_standard = SharedUrlScanPipeline(
        normalizer=norm,
        threat_intel=ti_standard,
        domain_dns=dns_svc,
        redirect_analysis=redir_svc,
        reputation_service=rep_svc,
        risk_policy=RiskPolicyEngine(),
    )
    pipe_outage = SharedUrlScanPipeline(
        normalizer=norm,
        threat_intel=ti_outage,
        domain_dns=dns_svc,
        redirect_analysis=redir_svc,
        reputation_service=DomainReputationService(),
        risk_policy=RiskPolicyEngine(),
    )
    return pipe_standard, pipe_outage, cache_repo, corr_repo


def build_heldout_threat_dataset() -> list[HeldoutThreatCase]:
    return [
        # --- 10 Adversarial Threat / Reputation Cases ---
        HeldoutThreatCase("TI-SCM-01", "aged_compromised", "scam", "https://heritage-univ-club.example/wp-content/hr-login.html", "Aged domain serving WordPress wp-content HTML login"),
        HeldoutThreatCase("TI-SCM-02", "aged_compromised", "scam", "https://small-shop-blog.example/uploads/kyc-verify.php", "Aged blog uploads directory serving KYC credential PHP lure"),
        HeldoutThreatCase("TI-SCM-03", "credential_harvesting", "scam", "https://external-portal.example/office365-login", "Disguised Office365 SSO path on unrecognized host"),
        HeldoutThreatCase("TI-SCM-04", "malicious_redirect", "scam", "https://evil-hop.example/go", "Redirect chain landing on confirmed malicious Threat-Intel drop"),
        HeldoutThreatCase("TI-SCM-05", "malicious_redirect", "scam", "https://short-login-hop.example/invite", "Redirect chain landing on compromised CMS credential page"),
        HeldoutThreatCase("TI-SCM-06", "conflicting_providers", "scam", "https://disputed-phish.example/signin", "Conflicting Threat-Intel providers (Web Risk hit, ThreatFox clean)", mode="conflicting"),
        HeldoutThreatCase("TI-SCM-07", "stale_feed_match", "scam", "https://stale-cached-drop.example/auth", "Near-expiry cached malicious feed entry preserves flagged match", mode="stale_cache"),
        HeldoutThreatCase("TI-SCM-08", "aged_malware_feed", "scam", "https://aged-malware-portal.example/portal", "Aged domain (>2000d) flagged in live Web Risk feed"),
        HeldoutThreatCase("TI-SCM-09", "campaign_correlation", "scam", "https://botnet-relay-hr.example/apply", "Live ThreatFox IOC domain with campaign correlation"),
        HeldoutThreatCase("TI-SCM-10", "campaign_correlation", "scam", "https://historical-kit-host.example/hr", "Domain linked to active SQLite phishing campaign indicator"),
        # --- 10 Legitimate Controls ---
        HeldoutThreatCase("TI-LEG-01", "legit_aged", "legitimate", "https://established-engineering.example/careers", "Established aged domain (>2000d) clean portal"),
        HeldoutThreatCase("TI-LEG-02", "legit_generic_login", "legitimate", "https://established-saas.example/login", "Ordinary legitimate HTTPS /login endpoint"),
        HeldoutThreatCase("TI-LEG-03", "legit_generic_login", "legitimate", "https://enterprise-hr.example/signin", "Ordinary legitimate HTTPS /signin endpoint"),
        HeldoutThreatCase("TI-LEG-04", "legit_shared_hosting", "legitimate", "https://open-curriculum.github.io/handbook", "Legitimate docs on GitHub Pages shared hosting"),
        HeldoutThreatCase("TI-LEG-05", "legit_shared_hosting", "legitimate", "https://oss-showcase.netlify.app/careers", "Legitimate career page on Netlify shared hosting"),
        HeldoutThreatCase("TI-LEG-06", "legit_shared_cdn", "legitimate", "https://cdn-hosted-retail.example/jobs", "Legitimate employer behind shared Cloudflare CDN IP"),
        HeldoutThreatCase("TI-LEG-07", "legit_shared_cdn", "legitimate", "https://cdn-hosted-analytics.example/about", "Legitimate site sharing same CDN IP range"),
        HeldoutThreatCase("TI-LEG-08", "legit_auth_portal", "legitimate", "https://accounts.google.com/signin/v2", "Legitimate Google third-party authentication portal"),
        HeldoutThreatCase("TI-LEG-09", "legit_auth_portal", "legitimate", "https://login.microsoftonline.com/common/oauth2", "Legitimate Microsoft Entra third-party auth portal"),
        HeldoutThreatCase("TI-LEG-10", "legit_auth_portal", "legitimate", "https://company-sso.okta.com/app/login", "Legitimate Okta third-party SSO portal"),
        # --- 2 Outage Controls (evaluated separately in provider availability checks + unable-to-verify metrics) ---
        HeldoutThreatCase("TI-OUT-01", "provider_outage", "legitimate", "https://unknown-clean-looking.example/page", "Provider outage MUST return UNABLE TO VERIFY (never clean)", mode="outage"),
        HeldoutThreatCase("TI-OUT-02", "provider_outage", "legitimate", "https://aged-unknown.example/portal", "Aged site during provider outage MUST NOT return NO KNOWN THREAT", mode="outage"),
    ]


async def execute_heldout_threat(prefix: str = "phase9_heldout") -> dict[str, object]:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    db_path = str(REPORTS_DIR / f"_{prefix}.db")
    Path(db_path).unlink(missing_ok=True)
    pipe_std, pipe_outage, cache_repo, corr_repo = _build_pipes(db_path)

    # Pre-seed historical campaign indicator and near-expiry cache entry
    now_epoch = int(time.time())
    await corr_repo.upsert_indicator(
        ThreatIndicatorRecord(
            indicator_key=hash_cache_key("ind:domain:historical-kit-host.example"),
            indicator_type="domain",
            registrable_domain="historical-kit-host.example",
            campaign_id="op-recruit-2026",
            provider="urlhaus",
            match_category="credential_harvesting",
            severity="high",
            observed_at=datetime.now(timezone.utc).isoformat(),
            expires_at_epoch=now_epoch + 7200,
        )
    )
    await cache_repo.set_entry(
        "ti:google_web_risk:https://stale-cached-drop.example/auth",
        "google_web_risk",
        {
            "status": "malicious",
            "matched_threats": ["SOCIAL_ENGINEERING"],
            "reference": "GoogleWebRisk:SOCIAL_ENGINEERING",
            "indicator_type": "url",
            "indicator_value": "stale-cached-drop.example",
            "match_category": "SOCIAL_ENGINEERING",
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "confidence": "high",
        },
        ttl_seconds=10,
    )

    rows: list[dict[str, object]] = []
    flagged_statuses = {RiskStatus.HIGH_RISK_SUSPICIOUS.value, RiskStatus.KNOWN_MALICIOUS.value}
    outage_non_clean_ok = 0
    outage_total = 0

    for case in build_heldout_threat_dataset():
        pipe = pipe_outage if case.mode == "outage" else pipe_std
        rep = await pipe.analyze_envelope(
            ContentEnvelope(
                input_type=InputType.URL,
                provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
                consent=ConsentMetadata(consent_granted=True),
                primary_url=case.url,
            )
        )
        if case.mode == "outage":
            outage_total += 1
            if rep.status == RiskStatus.UNABLE_TO_VERIFY:
                outage_non_clean_ok += 1

        rows.append(
            {
                "case_id": case.case_id,
                "family": case.family,
                "mode": case.mode,
                "true_label": case.true_label,
                "item_summary": case.summary,
                "verdict": rep.status.value,
                "flagged_high_or_malicious": "YES" if rep.status.value in flagged_statuses else "NO",
                "coverage_ratio": getattr(rep, "coverage_ratio", None) or "",
                "finding_codes": "; ".join(f.signal_code for f in rep.findings),
            }
        )

    csv_path = REPORTS_DIR / f"{prefix}_results.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    standard_rows = [r for r in rows if r["mode"] != "outage"]
    summary = {
        "run_prefix": prefix,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "overall_all_22": compute_structured_metrics(rows),
        "overall_excluding_outage_20": compute_structured_metrics(standard_rows),
        "outage_safety_check": {
            "total": outage_total,
            "returned_unable_to_verify": outage_non_clean_ok,
            "all_safe_on_outage": outage_non_clean_ok == outage_total,
        },
        "by_family": compute_category_breakdown(rows, "family"),
        "csv_path": str(csv_path),
    }
    json_path = REPORTS_DIR / f"{prefix}_summary.json"
    json_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    Path(db_path).unlink(missing_ok=True)
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Phase 9 unseen held-out threat-intel benchmark.")
    parser.add_argument("--prefix", default="phase9_heldout")
    args = parser.parse_args()
    summary = asyncio.run(execute_heldout_threat(args.prefix))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
