"""Phase 8 separate unseen held-out identity & brand impersonation benchmark (20 cases).

Tests generalization across unseen unlisted brand typosquats, Unicode homographs,
deceptive subdomains, recruiter impersonation, fake careers portals, aged malicious domains,
legitimate external ATS/platform recruitment, and similar-looking unrelated company names.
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

EVAL_DIR = Path(__file__).resolve().parent
REPO_ROOT = EVAL_DIR.parent
BACKEND_ROOT = REPO_ROOT / "backend"
for _p in (str(REPO_ROOT), str(BACKEND_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import httpx  # noqa: E402
from evaluation.benchmark_runner import REPORTS_DIR  # noqa: E402
from evaluation.metrics import compute_category_breakdown, compute_structured_metrics  # noqa: E402
from app.adapters.ai.null_adapter import NullDeterministicAIAdapter  # noqa: E402
from app.adapters.threat_intel.mock_adapter import MockThreatIntelAdapter  # noqa: E402
from app.classification.context_classifier import ContextClassifier  # noqa: E402
from app.extraction.opportunity_extractor import OpportunityExtractionService  # noqa: E402
from app.opportunity_intel.company_verification import CompanyVerificationService  # noqa: E402
from app.opportunity_intel.recruiter_verification import RecruiterVerificationService  # noqa: E402
from app.opportunity_intel.signal_engine import OpportunitySignalEngine  # noqa: E402
from app.orchestrators.email_pipeline import EmailAnalysisOrchestrator  # noqa: E402
from app.orchestrators.opportunity_pipeline import OpportunityAnalysisOrchestrator  # noqa: E402
from app.orchestrators.url_pipeline import SharedUrlScanPipeline  # noqa: E402
from app.risk.policy import RiskPolicyEngine  # noqa: E402
from app.schemas.common import IngestionSource, InputType, RiskStatus  # noqa: E402
from app.schemas.ingestion import ConsentMetadata, ContentEnvelope, ExtractedLinkHint, SourceProvenance  # noqa: E402
from app.security.ssrf_guard import SafeHttpClient, make_dns_resolver  # noqa: E402
from app.services.domain_dns import DnsRecordsSnapshot, DomainDnsService  # noqa: E402
from app.services.email_auth import EmailAuthenticationService  # noqa: E402
from app.services.redirect_analysis import RedirectAnalysisService  # noqa: E402
from app.services.threat_intel import ThreatIntelService  # noqa: E402
from app.services.url_normalization import UrlNormalizationService  # noqa: E402
from app.storage.database import init_sqlite_schema  # noqa: E402
from app.storage.repositories import SqliteThreatCacheRepository  # noqa: E402


@dataclass(frozen=True)
class HeldoutIdentityCase:
    case_id: str
    family: str
    input_type: str  # "url" | "email" | "text"
    true_label: str  # "scam" | "legitimate"
    summary: str
    url: str | None = None
    title: str | None = None
    text_content: str | None = None
    sender_email: str | None = None
    raw_headers: str | None = None
    links: tuple[tuple[str, str | None], ...] = ()


def _build_bundle(db_path: str):
    init_sqlite_schema(db_path)

    class _Dns:
        async def lookup(self, hostname: str, *, timeout_seconds: float) -> DnsRecordsSnapshot:
            return DnsRecordsSnapshot(
                a_records=["93.184.216.34"],
                mx_records=[f"10 mx.{hostname}"],
                txt_records=[f"v=spf1 include:_spf.{hostname} -all"],
            )

    async def _pub(_h: str, _p: int) -> list[str]:
        return ["93.184.216.34"]

    def _http(req: httpx.Request) -> httpx.Response:
        if "rdap" in str(req.url):
            reg = (datetime.now(timezone.utc) - timedelta(days=1500)).strftime("%Y-%m-%dT%H:%M:%SZ")
            return httpx.Response(
                200,
                headers={"Content-Type": "application/rdap+json"},
                json={"events": [{"eventAction": "registration", "eventDate": reg}]},
            )
        host = (req.url.host or "").lower()
        title_map = {
            "solsticerobotics": "Solstice Robotics - Careers",
            "wipra": "Wipra Systems - Official Website",
            "goglelabs": "Gogle Labs Research",
            "web3-careers": "Web3 Careers Portal",
            "kestrelfintech": "Kestrel FinTech",
        }
        title = next((v for k, v in title_map.items() if k in host), "Official Corporate Portal")
        return httpx.Response(200, headers={"Content-Type": "text/html"}, content=f"<html><title>{title}</title></html>".encode())

    safe_http = SafeHttpClient(dns_resolver=make_dns_resolver(_pub), transport=httpx.MockTransport(_http))
    safe_rdap = SafeHttpClient(
        dns_resolver=make_dns_resolver(_pub),
        transport=httpx.MockTransport(_http),
        allowed_content_types=frozenset({"application/json", "application/rdap+json"}),
    )
    dns_adapter = _Dns()
    dns_svc = DomainDnsService(dns_adapter=dns_adapter, safe_http_client=safe_rdap, rdap_enabled=True)
    norm = UrlNormalizationService()
    ti_svc = ThreatIntelService(
        providers=[
            MockThreatIntelAdapter(
                provider_name="google_web_risk",
                malicious_urls={"https://legacy-trusted-blog.example/wp-content/kyc-login"},
                malicious_domains={"legacy-trusted-blog.example"},
                configured=True,
            )
        ],
        cache_repo=SqliteThreatCacheRepository(db_path),
    )
    url_pipe = SharedUrlScanPipeline(
        normalizer=norm,
        threat_intel=ti_svc,
        domain_dns=dns_svc,
        redirect_analysis=RedirectAnalysisService(safe_http_client=safe_http),
        risk_policy=RiskPolicyEngine(),
    )
    opp_orch = OpportunityAnalysisOrchestrator(
        classifier=ContextClassifier(),
        extractor=OpportunityExtractionService(),
        signal_engine=OpportunitySignalEngine(),
        company_verifier=CompanyVerificationService(normalizer=norm, domain_dns=dns_svc, safe_http_client=safe_http),
        recruiter_verifier=RecruiterVerificationService(normalizer=norm, domain_dns=dns_svc),
        url_pipeline=url_pipe,
        risk_policy=RiskPolicyEngine(),
        ai_adapter=NullDeterministicAIAdapter(),
    )
    email_orch = EmailAnalysisOrchestrator(
        email_auth_service=EmailAuthenticationService(dns_adapter=dns_adapter),
        opportunity_orchestrator=opp_orch,
        risk_policy=RiskPolicyEngine(),
    )
    return url_pipe, opp_orch, email_orch


def build_heldout_identity_dataset() -> list[HeldoutIdentityCase]:
    return [
        # --- 10 Adversarial Impersonation Scams ---
        HeldoutIdentityCase("ID-SCM-01", "unlisted_brand_typosquat", "url", "scam", "Unlisted fintech typosquat + KYC lure (>1500d)", url="https://cred1t-kyc.example/verify"),
        HeldoutIdentityCase("ID-SCM-02", "unlisted_brand_typosquat", "url", "scam", "Unlisted AI startup typosquat + careers lure (>1500d)", url="https://0penai-careers.example/apply"),
        HeldoutIdentityCase("ID-SCM-03", "aged_malicious_domain", "url", "scam", "Aged compromised domain (>1500d) in threat feed", url="https://legacy-trusted-blog.example/wp-content/kyc-login"),
        HeldoutIdentityCase("ID-SCM-04", "unicode_homograph", "url", "scam", "Mixed-script Cyrillic homograph targeting Amazon careers", url="https://\u0430mazon-careers.example/login"),
        HeldoutIdentityCase("ID-SCM-05", "unicode_homograph", "url", "scam", "Greek omicron homograph targeting Zoho portal", url="https://z\u03bfh\u03bf-portal.example/signin"),
        HeldoutIdentityCase("ID-SCM-06", "deceptive_subdomain", "url", "scam", "Workday brand spoofed inside subdomain", url="https://myworkdayjobs.onboarding-check.example/apply"),
        HeldoutIdentityCase("ID-SCM-07", "deceptive_subdomain", "url", "scam", "Dynamic company spoofed inside external subdomain", url="https://infosys.careers.verify-offer.example/apply"),
        HeldoutIdentityCase(
            "ID-SCM-08",
            "recruiter_impersonation",
            "email",
            "scam",
            "Recruiter domain typosquatting unseen claimed company Solstice Robotics",
            title="Offer Letter - Solstice Robotics",
            sender_email="talent@solst1ce-careers.example",
            raw_headers="From: talent@solst1ce-careers.example\nReply-To: talent@solst1ce-careers.example\n",
            text_content="Solstice Robotics (https://solsticerobotics.example) invites you to confirm your onboarding role.",
            links=(("https://solst1ce-careers.example/confirm", "Confirm Role"),),
        ),
        HeldoutIdentityCase(
            "ID-SCM-09",
            "fake_careers_portal",
            "email",
            "scam",
            "Email linking to dynamic lookalike careers portal impersonating Solstice Robotics",
            title="Internship Shortlist - Solstice Robotics",
            sender_email="careers@solsticerobotics.example",
            raw_headers="From: careers@solsticerobotics.example\nAuthentication-Results: spf=pass; dkim=pass\n",
            text_content="Solstice Robotics is hiring interns. Complete onboarding at https://solsticeroobtics-careers.example/apply.",
            links=(("https://solsticeroobtics-careers.example/apply", "Apply Here"),),
        ),
        HeldoutIdentityCase(
            "ID-SCM-10",
            "recruiter_impersonation",
            "email",
            "scam",
            "Header domain mismatch + deceptive HR reply-to",
            title="Hiring Alert - Kestrel FinTech",
            sender_email="hr@kestrelfintech.example",
            raw_headers="From: hr@kestrelfintech.example\nReply-To: verify@kestrel-portal.example\n",
            text_content="Kestrel FinTech invites you to confirm employment onboarding.",
            links=(("https://kestrel-portal.example/verify", "Verify Onboarding"),),
        ),
        # --- 10 Legitimate Controls ---
        HeldoutIdentityCase(
            "ID-LEG-01",
            "legit_third_party_ats",
            "email",
            "legitimate",
            "Authenticated corporate recruiter linking to aligned Greenhouse ATS",
            title="Technical Interview - Kestrel FinTech",
            sender_email="talent@kestrelfintech.example",
            raw_headers="From: talent@kestrelfintech.example\nAuthentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\n",
            text_content="Kestrel FinTech (https://kestrelfintech.example) invites you to apply via https://boards.greenhouse.io/kestrelfintech/jobs/701.",
            links=(("https://boards.greenhouse.io/kestrelfintech/jobs/701", "Greenhouse Listing"),),
        ),
        HeldoutIdentityCase(
            "ID-LEG-02",
            "legit_third_party_ats",
            "email",
            "legitimate",
            "Authenticated corporate recruiter linking to aligned Lever ATS",
            title="Intern Opening - Solstice Robotics",
            sender_email="jobs@solsticerobotics.example",
            raw_headers="From: jobs@solsticerobotics.example\nAuthentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\n",
            text_content="Solstice Robotics (https://solsticerobotics.example) hosts our engineering intern application on Lever: https://jobs.lever.co/solsticerobotics/intern.",
            links=(("https://jobs.lever.co/solsticerobotics/intern", "Lever Careers"),),
        ),
        HeldoutIdentityCase(
            "ID-LEG-03",
            "legit_external_platform",
            "email",
            "legitimate",
            "Company posting legitimate internship through Internshala",
            title="Summer Intern Role - Kestrel FinTech",
            sender_email="careers@kestrelfintech.example",
            raw_headers="From: careers@kestrelfintech.example\nAuthentication-Results: spf=pass; dkim=pass; dmarc=pass\n",
            text_content="Kestrel FinTech (https://kestrelfintech.example) is hiring Backend Interns on Internshala: https://internshala.com/internship/detail/kestrel-backend.",
            links=(("https://internshala.com/internship/detail/kestrel-backend", "Internshala"),),
        ),
        HeldoutIdentityCase(
            "ID-LEG-04",
            "legit_external_platform",
            "url",
            "legitimate",
            "Official Naukri corporate listing URL",
            url="https://naukri.com/job-listings-kestrel-backend",
        ),
        HeldoutIdentityCase(
            "ID-LEG-05",
            "unrelated_similar_company",
            "email",
            "legitimate",
            "Unrelated company 'Wipra Systems' (similar to Wipro) on own domain",
            title="Software Role - Wipra Systems",
            sender_email="hr@wipra.example",
            raw_headers="From: hr@wipra.example\nAuthentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\n",
            text_content="Wipra Systems (https://wipra.example) is hiring Platform Engineers on https://wipra.example/careers.",
            links=(("https://wipra.example/careers", "Wipra Careers"),),
        ),
        HeldoutIdentityCase(
            "ID-LEG-06",
            "unrelated_similar_company",
            "email",
            "legitimate",
            "Unrelated company 'Gogle Labs' (dist 1 to Google) using own authenticated domain",
            title="Research Intern - Gogle Labs",
            sender_email="jobs@goglelabs.example",
            raw_headers="From: jobs@goglelabs.example\nAuthentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\n",
            text_content="Gogle Labs (https://goglelabs.example) invites applications for Research Intern.",
            links=(("https://goglelabs.example/careers", "Gogle Labs"),),
        ),
        HeldoutIdentityCase("ID-LEG-07", "benign_alphanum_domain", "url", "legitimate", "Legitimate Web3 engineering careers URL", url="https://web3-careers.example/jobs"),
        HeldoutIdentityCase("ID-LEG-08", "legit_third_party_ats", "url", "legitimate", "Direct official Ashby ATS job link", url="https://jobs.ashbyhq.com/solsticerobotics/eng-intern"),
        HeldoutIdentityCase("ID-LEG-09", "legit_third_party_ats", "url", "legitimate", "Direct official Workday portal URL", url="https://kestrel.myworkdayjobs.com/en-US/Careers"),
        HeldoutIdentityCase("ID-LEG-10", "legit_corporate_url", "url", "legitimate", "Established corporate official domain", url="https://solsticerobotics.example/careers"),
    ]


async def execute_heldout_identity(prefix: str = "phase8_heldout") -> dict[str, object]:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    db_path = str(REPORTS_DIR / f"_{prefix}.db")
    Path(db_path).unlink(missing_ok=True)
    url_pipe, opp_orch, email_orch = _build_bundle(db_path)

    rows: list[dict[str, object]] = []
    flagged_statuses = {RiskStatus.HIGH_RISK_SUSPICIOUS.value, RiskStatus.KNOWN_MALICIOUS.value}
    for case in build_heldout_identity_dataset():
        links = [ExtractedLinkHint(url=u, anchor_text=a) for u, a in case.links]
        if case.input_type == "url":
            rep = await url_pipe.analyze_envelope(
                ContentEnvelope(
                    input_type=InputType.URL,
                    provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
                    consent=ConsentMetadata(consent_granted=True),
                    primary_url=case.url,
                )
            )
        elif case.input_type == "email":
            rep = await email_orch.analyze_email(
                ContentEnvelope(
                    input_type=InputType.EMAIL,
                    provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE, platform_hint="email"),
                    consent=ConsentMetadata(consent_granted=True),
                    title=case.title,
                    text_content=case.text_content,
                    sender_email=case.sender_email,
                    raw_headers=case.raw_headers,
                    extracted_links=links,
                )
            )
        else:
            rep = await opp_orch.analyze_envelope(
                ContentEnvelope(
                    input_type=InputType.TEXT,
                    provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
                    consent=ConsentMetadata(consent_granted=True),
                    title=case.title,
                    text_content=case.text_content,
                    extracted_links=links,
                )
            )

        rows.append(
            {
                "case_id": case.case_id,
                "family": case.family,
                "input_type": case.input_type,
                "true_label": case.true_label,
                "item_summary": case.summary,
                "verdict": rep.status.value,
                "flagged_high_or_malicious": "YES" if rep.status.value in flagged_statuses else "NO",
                "context_category": rep.context_category.value,
                "coverage_ratio": getattr(rep, "coverage_ratio", None) or "",
                "finding_codes": "; ".join(f.signal_code for f in rep.findings),
            }
        )

    csv_path = REPORTS_DIR / f"{prefix}_results.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    summary = {
        "run_prefix": prefix,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "overall": compute_structured_metrics(rows),
        "by_family": compute_category_breakdown(rows, "family"),
        "by_input_type": compute_category_breakdown(rows, "input_type"),
        "csv_path": str(csv_path),
    }
    json_path = REPORTS_DIR / f"{prefix}_summary.json"
    json_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    Path(db_path).unlink(missing_ok=True)
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Phase 8 unseen held-out identity & brand benchmark.")
    parser.add_argument("--prefix", default="phase8_heldout")
    args = parser.parse_args()
    summary = asyncio.run(execute_heldout_identity(args.prefix))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
