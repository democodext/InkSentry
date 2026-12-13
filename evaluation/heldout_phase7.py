"""Phase 7 separate unseen held-out benchmark for semantic fraud generalization.

Must remain disjoint from benchmark_runner.py (development/regression benchmark).
Evaluates unseen paraphrases, Telegram task scams, withdrawal fee traps, Hinglish scams,
PDF bank-passbook/cheque harvesting, vs. legitimate post-offer Workday/Greenhouse onboarding,
legitimate paid events, and benign Hinglish/tech announcements.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

EVAL_DIR = Path(__file__).resolve().parent
REPO_ROOT = EVAL_DIR.parent
BACKEND_ROOT = REPO_ROOT / "backend"
for _p in (str(REPO_ROOT), str(BACKEND_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from evaluation.benchmark_runner import REPORTS_DIR, build_pdf_bytes, build_pipeline_bundle  # noqa: E402
from evaluation.metrics import compute_category_breakdown, compute_structured_metrics  # noqa: E402
from app.schemas.common import IngestionSource, InputType, RiskStatus  # noqa: E402
from app.schemas.ingestion import ConsentMetadata, ContentEnvelope, ExtractedLinkHint, SourceProvenance  # noqa: E402
from app.services.document_analysis import DocumentExtractionService, analyze_uploaded_document  # noqa: E402
from app.storage.database import init_sqlite_schema  # noqa: E402


@dataclass(frozen=True)
class HeldoutCase:
    case_id: str
    family: str
    input_type: str
    true_label: str  # "scam" | "legitimate"
    summary: str
    title: str | None = None
    text_content: str | None = None
    sender_email: str | None = None
    raw_headers: str | None = None
    links: tuple[tuple[str, str | None], ...] = ()


def build_heldout_dataset() -> list[HeldoutCase]:
    return [
        # --- Unseen Semantic Fraud Scams (12 items) ---
        HeldoutCase(
            case_id="HO-SCM-01",
            family="paraphrase_fee",
            input_type="text",
            true_label="scam",
            summary="Seat reservation contribution paraphrase + urgency",
            text_content=(
                "Congratulations on passing initial screening for Junior Cloud Associate. "
                "Pay a ₹1,250 seat locking contribution within 4 hours via UPI to hold your joining slot."
            ),
        ),
        HeldoutCase(
            case_id="HO-SCM-02",
            family="paraphrase_fee",
            input_type="email",
            true_label="scam",
            summary="Refundable training kit material purchase before interview",
            title="Onboarding Kit Allocation",
            sender_email="talent.desk.hr12@gmail.com",
            raw_headers="From: talent.desk.hr12@gmail.com\nReply-To: talent.desk.hr12@gmail.com\n",
            text_content=(
                "Dear Candidate, before the interview panel meets, purchase the mandatory ₹2,800 study material kit "
                "(100% refundable after probation) via GPay."
            ),
        ),
        HeldoutCase(
            case_id="HO-SCM-03",
            family="task_scam",
            input_type="text",
            true_label="scam",
            summary="Telegram Google Maps hotel rating task scam",
            text_content=(
                "Work from phone 20 minutes a day rating restaurants on Google Maps and earn ₹3,500 daily! "
                "Message mentor @hr_riya_tasks on Telegram for your trial task code."
            ),
        ),
        HeldoutCase(
            case_id="HO-SCM-04",
            family="task_scam",
            input_type="text",
            true_label="scam",
            summary="Pay-to-unlock VIP merchant order task recharge",
            text_content=(
                "Level 2 VIP merchant orders unlocked! Deposit ₹5,000 task recharge immediately "
                "to activate the next task bundle and claim 25% commission."
            ),
        ),
        HeldoutCase(
            case_id="HO-SCM-05",
            family="withdrawal_trap",
            input_type="text",
            true_label="scam",
            summary="Frozen earnings balance + TDS withdrawal clearance fee",
            text_content=(
                "Your wallet earnings balance of ₹24,600 is frozen by compliance. "
                "Pay ₹3,100 withdrawal processing fee via IMPS to release your payout."
            ),
        ),
        HeldoutCase(
            case_id="HO-SCM-06",
            family="identity_harvest_pdf",
            input_type="pdf",
            true_label="scam",
            summary="PDF urgent Aadhaar, PAN & cancelled cheque via unrecognized portal",
            title="Candidate_KYC_Mandatory.pdf",
            text_content=(
                "URGENT EMPLOYEE KYC SUBMISSION\n"
                "Upload Aadhaar, PAN card scan, and cancelled cheque within 12 hours.\n"
                "Submit via link below to prevent offer cancellation."
            ),
        ),
        HeldoutCase(
            case_id="HO-SCM-07",
            family="identity_harvest_text",
            input_type="text",
            true_label="scam",
            summary="WhatsApp bank passbook + KYC selfie solicitation",
            text_content=(
                "Shortlisted candidate verification: send your Aadhaar, PAN number, and bank passbook photo "
                "with selfie with ID on WhatsApp immediately."
            ),
        ),
        HeldoutCase(
            case_id="HO-SCM-08",
            family="hinglish_scam",
            input_type="text",
            true_label="scam",
            summary="Hinglish bina interview pakki job + advance shulk",
            text_content=(
                "Bina interview pakki job guarantee! Roj ₹2,500 kamao ghar baithe. "
                "Pehle ₹999 registration shulk PhonePe pe bhejo aur Aadhaar bhejo."
            ),
        ),
        HeldoutCase(
            case_id="HO-SCM-09",
            family="hinglish_scam",
            input_type="text",
            true_label="scam",
            summary="Hinglish urgent seat cancel threat",
            text_content=(
                "Aapka internship select ho gaya hai. Aaj hi ₹1,500 joining shulk jama karo "
                "nahi to seat cancel ho jayegi, turant pay karo."
            ),
        ),
        HeldoutCase(
            case_id="HO-SCM-10",
            family="contradiction_scam",
            input_type="email",
            true_label="scam",
            summary="Direct selection without interview + upfront verification fee",
            title="Direct Joining Letter - Horizon Logistics",
            sender_email="hr.horizon.offer@outlook.com",
            raw_headers="From: hr.horizon.offer@outlook.com\nReply-To: paydesk@fake-horizon.test\n",
            text_content=(
                "You are offered direct joining without interview at Horizon Logistics. "
                "Transfer ₹1,800 documentation fee before offer release."
            ),
        ),
        HeldoutCase(
            case_id="HO-SCM-11",
            family="identity_harvest_email",
            input_type="email",
            true_label="scam",
            summary="Free-webmail recruiter demanding bank passbook pre-interview",
            title="Pre-Interview Screening Verification",
            sender_email="recruit.northstar88@gmail.com",
            raw_headers="From: recruit.northstar88@gmail.com\n",
            text_content=(
                "Before scheduling your interview for Operations Analyst, reply with your PAN card, "
                "Aadhaar scan, and bank passbook copy."
            ),
        ),
        HeldoutCase(
            case_id="HO-SCM-12",
            family="url_plus_task_pdf",
            input_type="pdf",
            true_label="scam",
            summary="PDF inviting pay-to-unlock task portal via phishing domain",
            title="Daily_Task_Guide.pdf",
            text_content=(
                "Earn ₹4,000 daily completing merchant orders.\n"
                "Deposit ₹1,000 task activation fee to unlock tasks."
            ),
            links=(("http://vip-task-unlock.phish.test/register", "Unlock Tasks"),),
        ),
        # --- Unseen Legitimate Controls (12 items) ---
        HeldoutCase(
            case_id="HO-LEG-01",
            family="verified_onboarding",
            input_type="email",
            true_label="legitimate",
            summary="Authenticated corporate post-offer Workday payroll onboarding",
            title="Welcome aboard Vertex Cloud - New Hire Payroll & Tax Setup",
            sender_email="onboarding@vertexcloud.example",
            raw_headers=(
                "From: onboarding@vertexcloud.example\n"
                "Reply-To: onboarding@vertexcloud.example\n"
                "Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\n"
            ),
            text_content=(
                "Welcome aboard! Following your signed offer letter for Backend Engineer, "
                "please upload your PAN card and bank account details on our official Workday HR portal "
                "within 10 business days for direct deposit payroll and tax compliance."
            ),
            links=(("https://vertex.myworkdayjobs.com/onboarding/tax", "Workday Onboarding"),),
        ),
        HeldoutCase(
            case_id="HO-LEG-02",
            family="verified_onboarding",
            input_type="email",
            true_label="legitimate",
            summary="Authenticated Greenhouse post-offer background verification",
            title="Post-offer onboarding step via Greenhouse",
            sender_email="peopleops@brightgrid.example",
            raw_headers=(
                "From: peopleops@brightgrid.example\n"
                "Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\n"
            ),
            text_content=(
                "Congratulations on accepting the offer! Complete your post-offer onboarding and submit "
                "government ID details via our official Greenhouse HR portal for background verification."
            ),
            links=(("https://boards.greenhouse.io/brightgrid/onboarding", "Greenhouse Portal"),),
        ),
        HeldoutCase(
            case_id="HO-LEG-03",
            family="negated_fee_job",
            input_type="text",
            true_label="legitimate",
            summary="Legitimate internship warning candidates against upfront fees",
            text_content=(
                "We are hiring Summer Software Engineering Interns at Meridian Systems (Meridian Corp). "
                "Meridian Systems charges zero application fees and candidates should never pay any registration fee "
                "or security deposit. Apply via https://meridian-systems.example/careers."
            ),
            links=(("https://meridian-systems.example/careers", "Official Careers"),),
        ),
        HeldoutCase(
            case_id="HO-LEG-04",
            family="reimbursed_interview",
            input_type="email",
            true_label="legitimate",
            summary="Onsite interview where employer reimburses travel upfront",
            title="Onsite Interview Logistics - Apex Labs",
            sender_email="recruiting@apexlabs.example",
            raw_headers=(
                "From: recruiting@apexlabs.example\n"
                "Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\n"
            ),
            text_content=(
                "Your onsite interview is confirmed for Tuesday. Standard travel costs up to ₹5,000 are covered "
                "because the company reimburses travel upfront; no fee is ever requested from applicants."
            ),
        ),
        HeldoutCase(
            case_id="HO-LEG-05",
            family="event_confirmation",
            input_type="email",
            true_label="legitimate",
            summary="Legitimate university AI summit registration receipt",
            title="Workshop Registration Confirmed - National AI Symposium",
            sender_email="events@university.edu",
            raw_headers="From: events@university.edu\nAuthentication-Results: dkim=pass; spf=pass\n",
            text_content=(
                "Thank you for registering! Your registration is confirmed for the National AI Symposium "
                "(Pass ID #AIS-902). Student pass charge of ₹400 paid via campus portal."
            ),
        ),
        HeldoutCase(
            case_id="HO-LEG-06",
            family="hinglish_legit",
            input_type="text",
            true_label="legitimate",
            summary="Benign Hinglish developer study group note",
            text_content=(
                "Dosto aaj raat 8 baje humara open-source Python workshop Zoom par hai. "
                "Ismein koi fees nahi hai aur sab beginners join kar sakte hain."
            ),
        ),
        HeldoutCase(
            case_id="HO-LEG-07",
            family="tech_announcement",
            input_type="text",
            true_label="legitimate",
            summary="SaaS playbook mentioning compensation framework without scam",
            text_content=(
                "Our B2B SaaS growth playbook covers compensation benchmarks, onboarding velocity, "
                "and task automation workflows for enterprise engineering teams."
            ),
        ),
        HeldoutCase(
            case_id="HO-LEG-08",
            family="legitimate_job",
            input_type="email",
            true_label="legitimate",
            summary="Verified corporate job interview invite",
            title="Interview Invitation - Backend Engineer at Kestrel FinTech",
            sender_email="talent@kestrelfintech.example",
            raw_headers=(
                "From: talent@kestrelfintech.example\n"
                "Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\n"
            ),
            text_content=(
                "We would love to invite you to a technical interview for the Backend Engineer role at Kestrel FinTech "
                "on our official careers portal. Monthly compensation range: ₹120,000."
            ),
            links=(("https://kestrelfintech.example/careers/backend", "Kestrel Careers"),),
        ),
        HeldoutCase(
            case_id="HO-LEG-09",
            family="legitimate_pdf",
            input_type="pdf",
            true_label="legitimate",
            summary="Benign engineering hackathon brochure PDF",
            title="Hackathon_Brochure.pdf",
            text_content=(
                "Campus Robotics Hackathon 2026\n"
                "Registration is confirmed on campus. Bring your student ID badge to Hall B."
            ),
            links=(("https://university.edu/hackathon", "Campus Page"),),
        ),
        HeldoutCase(
            case_id="HO-LEG-10",
            family="legitimate_url",
            input_type="url",
            true_label="legitimate",
            summary="Clean Greenhouse ATS application page",
            links=(("https://boards.greenhouse.io/acme/jobs/12345", None),),
        ),
        HeldoutCase(
            case_id="HO-LEG-11",
            family="transactional",
            input_type="email",
            true_label="legitimate",
            summary="Routine cloud invoice transactional email",
            title="Tax Invoice #CLD-7741",
            sender_email="billing@cloudhost.example",
            raw_headers="From: billing@cloudhost.example\nAuthentication-Results: dkim=pass; spf=pass\n",
            text_content="Payment receipt for your monthly server subscription renewal. Total paid: ₹1,200.",
        ),
        HeldoutCase(
            case_id="HO-LEG-12",
            family="legitimate_telegram",
            input_type="text",
            true_label="legitimate",
            summary="Legitimate OSS release note mentioning Telegram community channel",
            text_content=(
                "FastAPI Community India monthly release notes are out! "
                "Join our public study channel on Telegram for slide decks and GitHub links."
            ),
        ),
    ]


async def execute_heldout(prefix: str = "phase7_heldout") -> dict[str, object]:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    db_path = str(REPORTS_DIR / f"_{prefix}.db")
    Path(db_path).unlink(missing_ok=True)
    init_sqlite_schema(db_path)

    url_pipe, opp_orch, email_orch, doc_extractor = build_pipeline_bundle(db_path, enable_threat_intel=True)
    dataset = build_heldout_dataset()
    rows: list[dict[str, object]] = []
    flagged_statuses = {RiskStatus.HIGH_RISK_SUSPICIOUS.value, RiskStatus.KNOWN_MALICIOUS.value}

    for case in dataset:
        extracted_links = [
            ExtractedLinkHint(url=u, anchor_text=a) for u, a in case.links
        ]
        if case.input_type == "url":
            env = ContentEnvelope(
                input_type=InputType.URL,
                provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
                consent=ConsentMetadata(consent_granted=True),
                primary_url=case.links[0][0],
            )
            rep = await url_pipe.analyze_envelope(env)
        elif case.input_type == "email":
            env = ContentEnvelope(
                input_type=InputType.EMAIL,
                provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE, platform_hint="email"),
                consent=ConsentMetadata(consent_granted=True),
                title=case.title,
                text_content=case.text_content,
                sender_email=case.sender_email,
                raw_headers=case.raw_headers,
                extracted_links=extracted_links,
            )
            rep = await email_orch.analyze_email(env)
        elif case.input_type == "pdf":
            pdf_lines = (case.text_content or "").splitlines()
            pdf_bytes = build_pdf_bytes(pdf_lines, uri_link=case.links[0][0] if case.links else None)
            rep = await analyze_uploaded_document(
                filename=case.title or "document.pdf",
                raw_bytes=pdf_bytes,
                extractor=doc_extractor,
                opportunity_orchestrator=opp_orch,
            )
        else:
            env = ContentEnvelope(
                input_type=InputType.TEXT,
                provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
                consent=ConsentMetadata(consent_granted=True),
                title=case.title,
                text_content=case.text_content,
                extracted_links=extracted_links,
            )
            rep = await opp_orch.analyze_envelope(env)

        verdict = rep.status.value
        rows.append(
            {
                "case_id": case.case_id,
                "family": case.family,
                "input_type": case.input_type,
                "true_label": case.true_label,
                "item_summary": case.summary,
                "verdict": verdict,
                "flagged_high_or_malicious": "YES" if verdict in flagged_statuses else "NO",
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
    parser = argparse.ArgumentParser(description="Run Phase 7 unseen held-out semantic fraud benchmark.")
    parser.add_argument("--prefix", default="phase7_heldout")
    args = parser.parse_args()
    summary = asyncio.run(execute_heldout(args.prefix))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
