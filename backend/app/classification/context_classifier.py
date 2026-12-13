"""Deterministic-first ContextClassifier distinguishing URLs, websites, webmail, transactional, and recruitment contexts."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from app.adapters.ai.base import AIAnalysisResult
from app.schemas.common import ContextCategory, InputType
from app.schemas.ingestion import ContentEnvelope
from app.schemas.responses import ContextClassificationDTO

_URL_RE = re.compile(r"https?://[^\s<>\"'`)\]]+|hxxps?://[^\s<>\"'`)\]]+", re.I)

_WEBMAIL_HOSTS = frozenset(
    {
        "mail.google.com",
        "outlook.live.com",
        "outlook.office.com",
        "outlook.office365.com",
        "mail.yahoo.com",
        "mail.proton.me",
        "proton.me",
    }
)

_INTERNSHIP_KEYWORDS = (
    r"\binternship\b",
    r"\bstipend\b",
    r"\btrainee\b",
    r"\bsummer\s+program\b",
    r"\bcampus\s+ambassador\b",
    r"\b(?:software|engineering|data|marketing|hr|design|product|finance|summer|winter|paid|unpaid)\s+intern\b",
    r"\bintern\s+(?:role|position|opening|offer|candidate|selection|applicant)\b",
    r"\bhiring\s+interns?\b",
)

_REFERRAL_PROGRAM_PATTERNS = (
    r"\breferral\s+(?:program|reward|bonus|campaign|code|link|payout|incentive)\b",
    r"\brefer\s+(?:a\s+friend|your\s+friends|and\s+earn|peers?)\b",
    r"\bper\s+successful\s+(?:referral|enrol(?:l)?ment)\b",
    r"\bfor\s+(?:every|each)\s+(?:successful\s+)?referral\b",
    r"\bearn\s+.{0,30}\breferral\b",
)

_PAID_TRAINING_PATTERNS = (
    r"\b(?:training|certification|upskilling|coaching|workshop)\s+(?:program|course|bootcamp|cohort|batch)\b",
    r"\b(?:total\s+)?(?:program|course|tuition|enrol(?:l)?ment|training)\s+(?:fee|fees|cost)\b",
    r"\bremaining\s+.{0,20}\bpayable\s+later\b",
    r"\b(?:syllabus|curriculum|hands[- ]on\s+training|certificate\s+of\s+completion)\b",
)

_EDUCATIONAL_PROMO_PATTERNS = (
    r"\benrol(?:l)?\s+now\b",
    r"\bmasterclass\b",
    r"\bcertification\s+course\b",
    r"\bcareer\s+bootcamp\b",
    r"\bregister\s+for\s+(?:the\s+)?(?:workshop|webinar|bootcamp|cohort)\b",
)

_STRONG_JOB_AD_KEYWORDS = (
    r"\bapply\s+now\b",
    r"\bjob\s+(?:description|opening|opportunity|role|posting)\b",
    r"\babout\s+the\s+role\b",
    r"\bexperience\s+required\b",
    r"\bctc\b",
    r"\blpa\b",
    r"\b(?:we\s+are|now)\s+(?:hiring|recruiting)\b",
    r"\bis\s+hiring\b",
    r"\bhiring\s+(?:for\s+|[A-Za-z]+\s+(?:engineers?|developers?|analysts?|managers?|roles?|interns?))\b",
    r"\binterview\s+(?:offer|invite|invitation|schedule|round)\b",
    r"\binvit(?:e|es|ed)\s+you\s+(?:for|to)\s+(?:an?\s+|the\s+)?(?:technical\s+)?interview\b",
    r"(?im)^\s*(?:role|job\s+title|position)\s*[:\-]",
)

_JOB_AD_KEYWORDS = (
    *_STRONG_JOB_AD_KEYWORDS,
    r"\bresponsibilities\b",
    r"\bqualifications\b",
    r"\brequirements\b",
    r"\bfull[- ]time\b",
    r"\bpart[- ]time\b",
    r"\bsalary\b",
    r"\bcompensation\b",
    r"\bhiring\b",
)

_NON_RECRUITMENT_ARTICLE_PATTERNS = (
    r"\b(?:saas|gtm|growth|product|marketing|sales|founder|engineering|b2b)\s+(?:playbook|guide|framework|benchmark|metrics|strategy|roadmap)\b",
    r"\b(?:case\s+study|key\s+takeaways?|lessons?\s+learned|industry\s+report|whitepaper|blog\s+post)\b",
    r"\b(?:reactions?|reposts?|followers?)\b",
)

_DIRECT_MESSAGE_KEYWORDS = (
    r"\bdear\s+(?:candidate|applicant|student)\b",
    r"\byou\s+have\s+been\s+(?:selected|shortlisted)\s+(?:for|as)\b",
    r"\brecruit(?:er|ment)\s+(?:team|desk|outreach)\b",
    r"\bhr\s+(?:team|desk|manager)\b",
    r"\boffer\s+letter\b",
    r"\bimmediate\s+(?:joining|offer)\b",
    r"\bkindly\s+(?:reply|share|send|confirm)\b",
    r"\bdm\s+(?:me|us)\b",
)

_TASK_SCAM_CLASSIFICATION_PATTERNS = (
    r"(?i)\b(?:earn|make)\s+(?:₹|rs\.?|inr|\$)?\s*\d[\d,]*\s*(?:daily|per\s+day|/day)\b.{0,80}\b(?:liking|rating|reviewing|tasks?|telegram|whatsapp)\b",
    r"(?i)\b(?:message|contact|dm)\s+(?:mentor|manager|receptionist|hr)\s+@[A-Za-z0-9_]{3,}\s+on\s+telegram\b",
    r"(?i)\b(?:trial|prepaid|vip|merchant)\s+(?:task|tasks|order)\s+(?:code|bonus|activation)\b",
    r"(?i)\b(?:unlock|activate)\s+(?:the\s+)?(?:next\s+)?(?:task|tasks|withdrawal)\b",
    r"(?i)\b(?:bina\s+interview|pakki\s+(?:job|naukri)|ghar\s+baithe\s+(?:kamao|kamaye))\b",
)

_EVENT_CONFIRMATION_PATTERNS = (
    r"\bbooking\s+confirm(?:ed|ation)\b",
    r"\bbooking\s+(?:id|ref|reference|number|details|summary|status)\b",
    r"\b(?:your\s+)?(?:booking|reservation|ticket|seat|registration)\s+(?:is|are)\s+confirmed\b",
    r"\bconfirmed\s+(?:booking|reservation|tickets?|seats?|registration)\b",
    r"\b(?:confirmation|booking)\s*(?:code|number|id|#)\b",
    r"\breservation\s+confirm(?:ed|ation)\b",
    r"\bticket(?:s)?\s+(?:confirm(?:ed|ation)|booked|issued|details|summary)\b",
    r"\b(?:registration|booking)\s+(?:successful|complete|completed)\b",
    r"\b(?:registration|ticket|pass|attendee|seat|pnr)\s*(?:id|code|number|no\.?|#)\b",
    r"\bevent\s+(?:pass|ticket|booking|confirmation|itinerary|date|time|location|details|summary)\b",
    r"\b(?:movie|concert|event|workshop|webinar|conference|fest)\s+(?:ticket|booking|pass|confirmation)\b",
    r"\b(?:e-?ticket|m-?ticket|entry\s+pass|boarding\s+pass|show\s+time|doors\s+open)\b",
    r"\b(?:download|view|show)\s+(?:your\s+)?(?:e-?)?ticket\b",
    r"\bthank\s+you\s+for\s+(?:booking|registering)\b",
    r"\bbooked\s+(?:on|via|successfully)\b",
    r"\byou(?:'re|\s+are)\s+(?:going|registered)\b",
    r"\bseat\s+(?:number|no\.?|assigned|confirmed)\b",
    r"\badmit\s+one\b",
    r"\brsvp\s+confirm(?:ed|ation)\b",
    r"\badd\s+to\s+(?:google\s+)?calendar\b",
    r"\bvenue\s*[:\-]\b",
    r"\bcheck[- ]in\s+(?:opens|time|code|pass)\b",
    r"\byour\s+(?:event|show|workshop|webinar|conference)\s+(?:registration|booking|pass)\b",
)

_TRANSACTIONAL_EMAIL_PATTERNS = (
    r"\border\s*(?:#|number|id|confirm(?:ed|ation))\b",
    r"\btax\s+invoice\b",
    r"\bpayment\s+receipt\b",
    r"\breceipt\s+for\s+your\b",
    r"\btracking\s+(?:number|id|link)\b",
    r"\bpackage\s+(?:shipped|dispatched|delivered)\b",
    r"\bout\s+for\s+delivery\b",
    r"\bsubscription\s+renewal\b",
    r"\bbilling\s+statement\b",
    r"\byour\s+(?:flight|hotel|cab|bus|train)\s+(?:booking|ticket|itinerary)\b",
)

_NEWSLETTER_PATTERNS = (
    r"\bunsubscribe\b",
    r"\bview\s+(?:this\s+)?(?:email\s+)?in\s+(?:your\s+)?browser\b",
    r"\b(?:weekly|daily|monthly)\s+(?:digest|newsletter|roundup|briefing)\b",
    r"\bmanage\s+(?:your\s+)?(?:email\s+)?preferences\b",
    r"\byou\s+are\s+receiving\s+this\s+(?:email|message)\s+because\b",
    r"\bissue\s*#\s*\d+\b",
)

_MARKETING_PATTERNS = (
    r"\b\d{1,2}%\s+off\b",
    r"\bpromo\s+code\b",
    r"\bcoupon\s+code\b",
    r"\bflash\s+sale\b",
    r"\blimited[- ]time\s+(?:offer|deal|discount)\b",
    r"\bshop\s+now\b",
    r"\bexclusive\s+(?:deal|offer|discount)\b",
    r"\bspecial\s+discount\b",
)

_PHISHING_PATTERNS = (
    r"\bverify\s+your\s+(?:account|identity|mailbox|banking|wallet)\b",
    r"\baccount\s+(?:has\s+been\s+|will\s+be\s+)?(?:suspended|locked|disabled|compromised)\b",
    r"\bunusual\s+(?:sign[- ]?in|login|activity)\s+(?:detected|attempt)\b",
    r"\breset\s+your\s+password\s+immediately\b",
    r"\bupdate\s+(?:your\s+)?(?:billing|payment)\s+(?:details|information)\s+immediately\b",
    r"\b(?:share|send|enter|confirm)\s+(?:your\s+)?(?:otp|one[- ]time[- ]password|pin|cvv|password)\b",
)

_WEBMAIL_INBOX_PATTERNS = (
    r"\binbox\b",
    r"\bstarred\b",
    r"\bsnoozed\b",
    r"\bdrafts\b",
    r"\bcompose\b",
)

_EMAIL_HEADER_RE = re.compile(r"(?im)^(from|reply-to|subject|return-path|dkim-signature)\s*:")


def _count_matches(patterns: tuple[str, ...], text: str) -> int:
    return sum(1 for pat in patterns if re.search(pat, text, re.I))


def _is_webmail_page_url(url: str | None) -> bool:
    if not url:
        return False
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    return host in _WEBMAIL_HOSTS


class ContextClassifier:
    """Classifies incoming ContentEnvelope into standardized ContextCategory with reasons."""

    def classify(
        self,
        envelope: ContentEnvelope,
        *,
        ai_result: AIAnalysisResult | None = None,
    ) -> ContextClassificationDTO:
        """Deterministically classify content, optionally refined by validated AI output when ambiguous."""
        title = (envelope.title or "").strip()
        text = (envelope.text_content or "").strip()
        combined = f"{title}\n{text}".strip()
        reasons: list[str] = []

        contains_app_link = bool(
            envelope.extracted_links
            or (text and _URL_RE.search(text))
            or (envelope.primary_url and envelope.input_type != InputType.URL)
        )

        # Pure URL submission without text body
        if envelope.input_type == InputType.URL and not text:
            reasons.append("Input envelope carries a primary URL without text body.")
            return ContextClassificationDTO(
                category=ContextCategory.URL,
                confidence="high",
                is_recruitment_related=False,
                communication_style="unknown",
                contains_application_link=True,
                reasons=reasons,
                method="deterministic",
            )

        is_webmail_page = _is_webmail_page_url(envelope.provenance.page_url or envelope.primary_url)

        if not combined and not envelope.raw_headers and not envelope.sender_email:
            if envelope.primary_url:
                return ContextClassificationDTO(
                    category=(
                        ContextCategory.EMAIL_INBOX
                        if is_webmail_page
                        else (ContextCategory.WEBSITE if envelope.input_type == InputType.PAGE else ContextCategory.URL)
                    ),
                    confidence="medium",
                    is_recruitment_related=False,
                    communication_style="email" if is_webmail_page else ("web_page" if envelope.input_type == InputType.PAGE else "unknown"),
                    contains_application_link=bool(envelope.extracted_links or envelope.primary_url),
                    reasons=["Page URL provided with minimal visible text."],
                    method="deterministic",
                )
            return ContextClassificationDTO(
                category=ContextCategory.UNKNOWN,
                confidence="low",
                is_recruitment_related=False,
                communication_style="unknown",
                contains_application_link=False,
                reasons=["Submitted content was empty."],
                method="deterministic",
            )

        intern_hits = _count_matches(_INTERNSHIP_KEYWORDS, combined)
        job_hits = _count_matches(_JOB_AD_KEYWORDS, combined)
        strong_job_hits = _count_matches(_STRONG_JOB_AD_KEYWORDS, combined)
        article_hits = _count_matches(_NON_RECRUITMENT_ARTICLE_PATTERNS, combined)
        msg_hits = _count_matches(_DIRECT_MESSAGE_KEYWORDS, combined)
        task_scam_hits = _count_matches(_TASK_SCAM_CLASSIFICATION_PATTERNS, combined)

        event_hits = _count_matches(_EVENT_CONFIRMATION_PATTERNS, combined)
        transactional_hits = _count_matches(_TRANSACTIONAL_EMAIL_PATTERNS, combined)
        referral_hits = _count_matches(_REFERRAL_PROGRAM_PATTERNS, combined)
        paid_training_hits = _count_matches(_PAID_TRAINING_PATTERNS, combined)
        edu_promo_hits = _count_matches(_EDUCATIONAL_PROMO_PATTERNS, combined)
        newsletter_hits = _count_matches(_NEWSLETTER_PATTERNS, combined)
        marketing_hits = _count_matches(_MARKETING_PATTERNS, combined)
        phishing_hits = _count_matches(_PHISHING_PATTERNS, combined)
        inbox_ui_hits = _count_matches(_WEBMAIL_INBOX_PATTERNS, combined) if is_webmail_page else 0

        is_email_structured = (
            envelope.input_type == InputType.EMAIL
            or bool(envelope.raw_headers)
            or bool(envelope.sender_email)
            or len(_EMAIL_HEADER_RE.findall(combined)) >= 2
            or is_webmail_page
        )

        # Require explicit opportunity InputType, strong recruitment signals, or corroborated job-ad phrasing.
        # Isolated generic words ("hiring", "compensation", "full-time") inside SaaS playbooks / social posts
        # or LinkedIn /jobs/ URL paths alone must never establish a Job Opportunity.
        has_explicit_opp_type = envelope.input_type in {
            InputType.OPPORTUNITY,
            InputType.JOB_OPPORTUNITY,
            InputType.INTERNSHIP_OPPORTUNITY,
            InputType.RECRUITMENT_MESSAGE,
        }
        has_strong_non_recruitment_context = (
            event_hits >= 1
            or transactional_hits >= 1
            or referral_hits >= 1
            or paid_training_hits >= 1
            or newsletter_hits >= 2
            or marketing_hits >= 2
            or (article_hits >= 1 and strong_job_hits == 0 and msg_hits == 0)
        )

        has_real_intern_context = intern_hits >= 2 or (
            intern_hits == 1
            and not (article_hits >= 1 and strong_job_hits == 0 and msg_hits == 0)
        )
        has_real_job_context = (
            (strong_job_hits >= 2)
            or (
                strong_job_hits >= 1
                and not has_strong_non_recruitment_context
                and (job_hits >= 2 or len(combined) < 500 or intern_hits >= 1 or msg_hits >= 1)
            )
            or (
                job_hits >= 3
                and not has_strong_non_recruitment_context
                and event_hits < 2
                and referral_hits == 0
                and paid_training_hits == 0
            )
        )

        is_recruitment = (
            has_explicit_opp_type
            or has_real_intern_context
            or has_real_job_context
            or (task_scam_hits >= 1 and not has_strong_non_recruitment_context)
            or msg_hits >= 2
            or (
                msg_hits == 1
                and not has_strong_non_recruitment_context
                and re.search(
                    r"(?i)\b(?:offer\s+letter|hr\s+(?:team|desk|manager)|recruiter|interview(?:\s+panel)?|shortlist(?:ed)?|joining\s+(?:slot|date|letter)|probation)\b",
                    combined,
                )
                is not None
            )
        )

        # Non-recruitment structured email/webmail subtypes (prevent Gmail/transactional/training false positives)
        if not is_recruitment:
            if event_hits >= 1:
                reasons.append("Event booking or reservation confirmation markers detected without recruitment terms.")
                return ContextClassificationDTO(
                    category=ContextCategory.EVENT_CONFIRMATION,
                    confidence="high" if event_hits >= 2 else "medium",
                    is_recruitment_related=False,
                    communication_style="email" if is_email_structured else "web_page",
                    contains_application_link=contains_app_link,
                    reasons=reasons,
                    method="deterministic",
                )

            if phishing_hits >= 1:
                reasons.append("Account verification, suspension, or credential phishing lure patterns detected.")
                return ContextClassificationDTO(
                    category=ContextCategory.PHISHING_EMAIL,
                    confidence="high" if phishing_hits >= 2 else "medium",
                    is_recruitment_related=False,
                    communication_style="email" if is_email_structured else "unknown",
                    contains_application_link=contains_app_link,
                    reasons=reasons,
                    method="deterministic",
                )

            if transactional_hits >= 1:
                reasons.append("Transactional order, receipt, invoice, or delivery notification markers detected.")
                return ContextClassificationDTO(
                    category=ContextCategory.TRANSACTIONAL_EMAIL,
                    confidence="high" if transactional_hits >= 2 else "medium",
                    is_recruitment_related=False,
                    communication_style="email" if is_email_structured else "web_page",
                    contains_application_link=contains_app_link,
                    reasons=reasons,
                    method="deterministic",
                )

            if referral_hits >= 1:
                reasons.append(
                    "Referral reward or affiliate-enrolment promotion detected without a job or internship hire offer."
                )
                return ContextClassificationDTO(
                    category=ContextCategory.REFERRAL_PROGRAM,
                    confidence="high" if (referral_hits >= 2 or paid_training_hits >= 1) else "medium",
                    is_recruitment_related=False,
                    communication_style="email" if is_email_structured else "advertisement_post",
                    contains_application_link=contains_app_link,
                    reasons=reasons,
                    method="deterministic",
                )

            if paid_training_hits >= 1:
                reasons.append("Paid training course or program-fee structure detected without employment hiring claims.")
                return ContextClassificationDTO(
                    category=ContextCategory.PAID_TRAINING_PROGRAM,
                    confidence="high" if paid_training_hits >= 2 else "medium",
                    is_recruitment_related=False,
                    communication_style="email" if is_email_structured else "advertisement_post",
                    contains_application_link=contains_app_link,
                    reasons=reasons,
                    method="deterministic",
                )

            if newsletter_hits >= 1:
                reasons.append("Newsletter digest or subscription management markers detected.")
                return ContextClassificationDTO(
                    category=ContextCategory.NEWSLETTER,
                    confidence="high" if newsletter_hits >= 2 else "medium",
                    is_recruitment_related=False,
                    communication_style="email" if is_email_structured else "web_page",
                    contains_application_link=contains_app_link,
                    reasons=reasons,
                    method="deterministic",
                )

            if marketing_hits >= 1:
                reasons.append("Promotional or marketing campaign terminology detected.")
                return ContextClassificationDTO(
                    category=ContextCategory.MARKETING_MESSAGE,
                    confidence="high" if marketing_hits >= 2 else "medium",
                    is_recruitment_related=False,
                    communication_style="email" if is_email_structured else "web_page",
                    contains_application_link=contains_app_link,
                    reasons=reasons,
                    method="deterministic",
                )

            if edu_promo_hits >= 1:
                reasons.append("Educational course or workshop promotion markers detected.")
                return ContextClassificationDTO(
                    category=ContextCategory.EDUCATIONAL_PROMOTION,
                    confidence="medium",
                    is_recruitment_related=False,
                    communication_style="email" if is_email_structured else "advertisement_post",
                    contains_application_link=contains_app_link,
                    reasons=reasons,
                    method="deterministic",
                )

            if is_webmail_page and inbox_ui_hits >= 3 and len(text) < 2500:
                reasons.append("Webmail inbox navigation UI detected without open recruitment content.")
                return ContextClassificationDTO(
                    category=ContextCategory.EMAIL_INBOX,
                    confidence="high",
                    is_recruitment_related=False,
                    communication_style="email",
                    contains_application_link=contains_app_link,
                    reasons=reasons,
                    method="deterministic",
                )

        if is_email_structured:
            reasons.append("Email headers, sender fields, or webmail interface detected.")
            if is_recruitment:
                reasons.append("Email contains job/internship or recruiter terminology.")
            else:
                reasons.append("Routine or personal email content without recruitment indicators.")
            return ContextClassificationDTO(
                category=ContextCategory.EMAIL,
                confidence="high",
                is_recruitment_related=is_recruitment,
                communication_style="email",
                contains_application_link=contains_app_link,
                reasons=reasons,
                method="deterministic",
            )

        # Direct recruiter communication vs. advertisement/job post
        if task_scam_hits >= 1 and not has_strong_non_recruitment_context:
            reasons.append("Matched online task-earning or Hindi/Hinglish direct recruitment solicitation cues.")
            return ContextClassificationDTO(
                category=ContextCategory.RECRUITMENT_MESSAGE,
                confidence="high" if task_scam_hits >= 2 else "medium",
                is_recruitment_related=True,
                communication_style="direct_message",
                contains_application_link=contains_app_link,
                reasons=reasons,
                method="deterministic",
            )

        if msg_hits >= 2 and msg_hits >= job_hits:
            reasons.append("Direct outreach phrasing detected (salutation, shortlist, or chat channel prompt).")
            if intern_hits > 0:
                reasons.append("References internship or stipend terms within direct message.")
            return ContextClassificationDTO(
                category=ContextCategory.RECRUITMENT_MESSAGE,
                confidence="high" if msg_hits >= 3 else "medium",
                is_recruitment_related=True,
                communication_style="direct_message",
                contains_application_link=contains_app_link,
                reasons=reasons,
                method="deterministic",
            )

        if has_real_intern_context and (intern_hits >= job_hits or envelope.input_type == InputType.INTERNSHIP_OPPORTUNITY):
            reasons.append(f"Matched {intern_hits} internship/stipend indicator(s).")
            style = "web_page" if envelope.input_type == InputType.PAGE else "advertisement_post"
            return ContextClassificationDTO(
                category=ContextCategory.INTERNSHIP_OPPORTUNITY,
                confidence="high" if (intern_hits + job_hits) >= 2 else "medium",
                is_recruitment_related=True,
                communication_style=style,
                contains_application_link=contains_app_link,
                reasons=reasons,
                method="deterministic",
            )

        if has_real_job_context or envelope.input_type in {InputType.JOB_OPPORTUNITY, InputType.OPPORTUNITY}:
            reasons.append(f"Matched {job_hits} job-posting indicator(s).")
            style = "web_page" if envelope.input_type == InputType.PAGE else "advertisement_post"
            return ContextClassificationDTO(
                category=ContextCategory.JOB_OPPORTUNITY,
                confidence="high" if job_hits >= 2 else "medium",
                is_recruitment_related=True,
                communication_style=style,
                contains_application_link=contains_app_link,
                reasons=reasons,
                method="deterministic",
            )

        if envelope.input_type == InputType.RECRUITMENT_MESSAGE:
            return ContextClassificationDTO(
                category=ContextCategory.RECRUITMENT_MESSAGE,
                confidence="medium",
                is_recruitment_related=True,
                communication_style="direct_message",
                contains_application_link=contains_app_link,
                reasons=["Explicitly submitted as recruitment message."],
                method="deterministic",
            )

        # Ambiguous text: allow validated AI output to refine recruitment vs. general text
        if (
            ai_result is not None
            and ai_result.used_ai
            and ai_result.output is not None
            and ai_result.output.suggested_category
            in {
                ContextCategory.JOB_OPPORTUNITY,
                ContextCategory.INTERNSHIP_OPPORTUNITY,
                ContextCategory.RECRUITMENT_MESSAGE,
            }
        ):
            reasons.append("AI structured extraction identified recruitment context in ambiguous text.")
            return ContextClassificationDTO(
                category=ai_result.output.suggested_category,
                confidence="medium",
                is_recruitment_related=True,
                communication_style="unknown",
                contains_application_link=contains_app_link,
                reasons=reasons,
                method="deterministic_plus_ai",
            )

        if envelope.input_type == InputType.PAGE:
            reasons.append("Webpage content without clear recruitment indicators.")
            return ContextClassificationDTO(
                category=ContextCategory.WEBSITE,
                confidence="high",
                is_recruitment_related=False,
                communication_style="web_page",
                contains_application_link=contains_app_link,
                reasons=reasons,
                method="deterministic",
            )

        if len(combined) < 5:
            return ContextClassificationDTO(
                category=ContextCategory.UNKNOWN,
                confidence="low",
                is_recruitment_related=False,
                communication_style="unknown",
                contains_application_link=contains_app_link,
                reasons=["Submitted text too short for reliable context classification."],
                method="deterministic",
            )

        reasons.append("Text submitted without strong job, internship, or email markers.")
        return ContextClassificationDTO(
            category=ContextCategory.GENERAL_TEXT,
            confidence="medium",
            is_recruitment_related=False,
            communication_style="unknown",
            contains_application_link=contains_app_link,
            reasons=reasons,
            method="deterministic",
        )
