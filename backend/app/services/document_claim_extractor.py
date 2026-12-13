"""Structured document claim extraction with provenance, PII scrubbing, and prompt isolation."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import TYPE_CHECKING, Literal
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from app.services.document_analysis import ExtractedDocumentPayload

from app.schemas.document_research import (
    ClaimProvenanceDTO,
    DocumentArtifactClaimsDTO,
    DocumentIssuerClaimsDTO,
    DocumentOrganizationClaimsDTO,
    StructuredDocumentClaimsDTO,
)
from app.security.pii_scrubber import PIIScrubber
from app.security.prompt_defense import PromptDefenseBoundary

_PAGE_SPLIT_RE = re.compile(r"(?:^|\n)\[Page (\d+)\]\n")
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,}))\b")
_DOMAIN_RE = re.compile(r"\b(?:https?://)?(?:www\.)?([a-z0-9][a-z0-9-]{1,62}(?:\.[a-z0-9-]{2,})+)\b", re.I)

_CIN_RE = re.compile(r"\b([UL]\d{5}[A-Z]{2}\d{4}[A-Z]{3}\d{6})\b")
_LLPIN_RE = re.compile(r"\bLLPIN\s*[:#-]?\s*([A-Z]{3}-\d{4})\b", re.I)
_GSTIN_RE = re.compile(r"\b(\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z])\b")
_REG_NO_RE = re.compile(
    r"(?:Registration\s*(?:No\.?|Number|ID)|Reg\.?\s*(?:No\.?|Number)|CIN|Company\s*No\.?)\s*[:#-]?\s*([A-Z0-9/-]{6,32})",
    re.I,
)
_COMPANY_LABEL_RE = re.compile(
    r"(?:Company|Organization|Organisation|Issued\s+by|Employer)\s*[:\-]\s*([^\n,;]{2,120})",
    re.I,
)
_LEGAL_ENTITY_RE = re.compile(
    r"\b([A-Z][A-Za-z0-9&.,' -]{2,80}?\s+(?:Private Limited|Pvt\.?\s*Ltd\.?|Limited|LLP|Inc\.?|Corp\.?|Corporation|GmbH|PLC))\b"
)
_PARENT_ORG_RE = re.compile(
    r"(?:subsidiary\s+of|a\s+division\s+of|powered\s+by|affiliated\s+with)\s+([A-Z][A-Za-z0-9&.,' -]{2,100})",
    re.I,
)
_ADDRESS_RE = re.compile(
    r"(?:Registered\s+Office|Address|Location|Headquarters)\s*[:\-]\s*([^\n]{6,220})",
    re.I,
)
_ACCREDITATION_RE = re.compile(
    r"\b(AICTE|UGC|NSDC|MCA|Ministry of Corporate Affairs|ISO\s*\d{4,5}(?::\d{4})?|Skill India|DPIIT|MSME|NAAC|NBA)\b",
    re.I,
)
_ISSUER_NAME_RE = re.compile(
    r"(?:Issued\s+by|Authorized\s+Signatory|Signatory|Program\s+Director|Issuer|Signed\s+by)\s*[:\-]\s*([^\n,;]{2,120})",
    re.I,
)
_DESIGNATION_RE = re.compile(
    r"\b(Authorized\s+Signatory|HR\s+Manager|Talent\s+Acquisition\s+Lead|Program\s+Director|Managing\s+Director|CEO|Founder|Dean|Registrar|Coordinator)\b",
    re.I,
)
_CERT_ID_RE = re.compile(
    r"(?:Certificate\s*(?:ID|No\.?|Number)|Credential\s*(?:ID|No\.?)|Reference\s*(?:ID|No\.?)|Ref\.?\s*(?:No\.?|ID)|Verification\s*(?:ID|Code))\s*[:#-]?\s*([A-Z0-9][A-Z0-9/_-]{3,40})",
    re.I,
)
_ISSUE_DATE_RE = re.compile(
    r"(?:Issue\s*Date|Date\s+of\s+Issue|Issued\s+on|Dated)\s*[:\-]?\s*([A-Za-z0-9,./ -]{6,32})",
    re.I,
)
_EXPIRY_DATE_RE = re.compile(
    r"(?:Expiry\s*Date|Valid\s*(?:Until|Till|Through)|Expires\s+on)\s*[:\-]?\s*([A-Za-z0-9,./ -]{6,32})",
    re.I,
)
_RECIPIENT_RE = re.compile(
    r"(?:Awarded\s+to|Issued\s+to|Certifies\s+that|Candidate\s*Name|Dear)\s*[:\-]?\s*([A-Z][A-Za-z .'-]{2,80})",
    re.I,
)
_SIGNATURE_RE = re.compile(
    r"((?:Digitally\s+)?[Ss]igned\s+by[^\n]{2,100}|Authorized\s+Signatory[^\n]{0,80})"
)
_INDIA_GEO_RE = re.compile(
    r"\b(India|Bengaluru|Bangalore|Hyderabad|Mumbai|Delhi|Chennai|Pune|Noida|Gurugram|MCA|AICTE|UGC|NSDC|INR|₹|Rs\.?)\b",
    re.I,
)
_AADHAAR_RE = re.compile(
    r"(?:(?:Aadhaar|Aadhar|UIDAI)\s*(?:No\.?|Number|#|:)?\s*)?\b(\d{4}[\s-]\d{4}[\s-]\d{4})\b",
    re.I,
)
_FREE_WEBMAIL = frozenset({"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "proton.me", "protonmail.com"})


@dataclass(frozen=True, slots=True)
class _PageChunk:
    page_number: int
    text: str
    ocr_confidence: float | None


def _split_pages(payload: ExtractedDocumentPayload) -> list[_PageChunk]:
    text = payload.extracted_text or ""
    if not text.strip():
        return []
    conf_by_page = {p.page_number: p.ocr_confidence for p in payload.page_coverage}
    parts = _PAGE_SPLIT_RE.split(text)
    if len(parts) <= 1:
        return [_PageChunk(page_number=1, text=text, ocr_confidence=conf_by_page.get(1))]
    chunks: list[_PageChunk] = []
    if parts[0].strip():
        chunks.append(_PageChunk(page_number=1, text=parts[0].strip(), ocr_confidence=conf_by_page.get(1)))
    idx = 1
    while idx + 1 < len(parts):
        try:
            pno = int(parts[idx])
        except ValueError:
            pno = 1
        body = parts[idx + 1].strip()
        if body:
            chunks.append(_PageChunk(page_number=pno, text=body, ocr_confidence=conf_by_page.get(pno)))
        idx += 2
    return chunks


def _infer_document_type(
    text: str,
    filename: str,
) -> Literal[
    "certificate",
    "offer_letter",
    "internship_letter",
    "experience_letter",
    "invoice_or_fee_receipt",
    "general_document",
]:
    low = f"{filename} {text[:2500]}".lower()
    if any(k in low for k in ("certificate of completion", "certificate of internship", "certifies that", "certificate id", "credential id")):
        return "certificate"
    if any(k in low for k in ("internship offer", "intern offer", "stipend", "internship letter")):
        return "internship_letter"
    if any(k in low for k in ("offer of employment", "offer letter", "appointment letter", "compensation", "ctc")):
        return "offer_letter"
    if any(k in low for k in ("experience letter", "relieving letter", "service certificate")):
        return "experience_letter"
    if any(k in low for k in ("invoice", "receipt", "payment confirmation", "registration fee")):
        return "invoice_or_fee_receipt"
    return "general_document"


class DocumentClaimExtractor:
    """Extracts typed organization, issuer, and document claims with strict PII scrubbing and provenance."""

    def __init__(self) -> None:
        self._scrubber = PIIScrubber()
        self._prompt_defense = PromptDefenseBoundary()

    def scrub_sensitive_document_text(self, raw_text: str) -> tuple[str, int]:
        """Mask Aadhaar numbers, OTPs, keys, cards, and secrets before logs/AI calls."""
        base = self._scrubber.scrub(raw_text)
        redacted_count = base.total_redactions
        aadhaar_hits = len(_AADHAAR_RE.findall(base.scrubbed_text))
        if aadhaar_hits:
            cleaned = _AADHAAR_RE.sub("[REDACTED_AADHAAR]", base.scrubbed_text)
            redacted_count += aadhaar_hits
        else:
            cleaned = base.scrubbed_text
        return cleaned, redacted_count

    def extract_claims(
        self,
        payload: ExtractedDocumentPayload,
    ) -> StructuredDocumentClaimsDTO:
        """Deterministically extract structured document claims with per-field provenance."""
        pages = _split_pages(payload)
        scrubbed_full, pii_count = self.scrub_sensitive_document_text(payload.extracted_text or "")
        injection_signals = self._prompt_defense.detect_injection_signals(scrubbed_full)

        provenance: list[ClaimProvenanceDTO] = []
        claim_counter = 0

        def _add_prov(
            field_name: str,
            value: str,
            source_text: str,
            page: _PageChunk | None,
            method: str = "deterministic_regex",
            confidence: Literal["high", "medium", "low"] = "medium",
        ) -> None:
            nonlocal claim_counter
            if len(provenance) >= 60:
                return
            claim_counter += 1
            safe_source, _ = self.scrub_sensitive_document_text(source_text.strip()[:480])
            provenance.append(
                ClaimProvenanceDTO(
                    claim_id=f"doc_claim_{claim_counter}",
                    field_name=field_name,
                    value=value.strip()[:380],
                    source_text=safe_source or value.strip()[:380],
                    page_number=page.page_number if page else None,
                    bounding_box=None,
                    extraction_method=method,
                    ocr_confidence=page.ocr_confidence if page else None,
                    claim_confidence=confidence,
                    is_ai_extracted=False,
                )
            )

        claimed_company: str | None = None
        legal_company: str | None = None
        company_domain: str | None = None
        reg_number: str | None = None
        country: str | None = None
        jurisdiction: str | None = None
        address: str | None = None
        parent_org: str | None = None

        cert_issuer: str | None = None
        issuer_domain: str | None = None
        issuer_desig: str | None = None
        claimed_rel: str | None = None
        accreditation: str | None = None

        cert_id: str | None = None
        issue_date: str | None = None
        expiry_date: str | None = None
        recipient_name: str | None = None
        signature_claims: list[str] = []
        program_details: str | None = None

        for page in pages:
            txt = page.text
            if legal_company is None:
                m = _LEGAL_ENTITY_RE.search(txt)
                if m:
                    legal_company = re.sub(r"\s+", " ", m.group(1)).strip()
                    _add_prov("legal_company_name", legal_company, m.group(0), page, confidence="high")

            if claimed_company is None:
                m = _COMPANY_LABEL_RE.search(txt)
                if m:
                    claimed_company = m.group(1).strip(" .:-")
                    _add_prov("claimed_company_name", claimed_company, m.group(0), page, confidence="high")

            if parent_org is None:
                m = _PARENT_ORG_RE.search(txt)
                if m:
                    parent_org = m.group(1).strip(" .:-")
                    _add_prov("parent_organization", parent_org, m.group(0), page)

            if reg_number is None:
                for pat, conf in ((_CIN_RE, "high"), (_LLPIN_RE, "high"), (_GSTIN_RE, "high"), (_REG_NO_RE, "medium")):
                    m = pat.search(txt)
                    if m:
                        reg_number = m.group(1).strip()
                        _add_prov("company_registration_number", reg_number, m.group(0), page, confidence=conf)
                        break

            if address is None:
                m = _ADDRESS_RE.search(txt)
                if m:
                    address = m.group(1).strip()
                    _add_prov("claimed_address", address, m.group(0), page, confidence="low")

            if accreditation is None:
                m = _ACCREDITATION_RE.search(txt)
                if m:
                    accreditation = m.group(1).strip()
                    _add_prov("accreditation_or_licensing_body", accreditation, m.group(0), page, confidence="medium")

            if cert_issuer is None:
                m = _ISSUER_NAME_RE.search(txt)
                if m:
                    cert_issuer = m.group(1).strip(" .:-")
                    _add_prov("certificate_issuer", cert_issuer, m.group(0), page, confidence="medium")

            if issuer_desig is None:
                m = _DESIGNATION_RE.search(txt)
                if m:
                    issuer_desig = m.group(1).strip()
                    _add_prov("issuer_designation", issuer_desig, m.group(0), page, confidence="medium")

            if cert_id is None:
                m = _CERT_ID_RE.search(txt)
                if m:
                    cert_id = m.group(1).strip()
                    _add_prov("certificate_or_reference_id", cert_id, m.group(0), page, confidence="high")

            if issue_date is None:
                m = _ISSUE_DATE_RE.search(txt)
                if m:
                    issue_date = m.group(1).strip(" .,")
                    _add_prov("issue_date", issue_date, m.group(0), page, confidence="medium")

            if expiry_date is None:
                m = _EXPIRY_DATE_RE.search(txt)
                if m:
                    expiry_date = m.group(1).strip(" .,")
                    _add_prov("expiry_date", expiry_date, m.group(0), page, confidence="medium")

            if recipient_name is None:
                m = _RECIPIENT_RE.search(txt)
                if m:
                    cand = m.group(1).strip()
                    if len(cand.split()) <= 5 and not any(w in cand.lower() for w in ("company", "organization")):
                        recipient_name = cand
                        _add_prov("recipient_name", recipient_name, m.group(0), page, confidence="low")

            for sig_m in _SIGNATURE_RE.finditer(txt):
                val = re.sub(r"\s+", " ", sig_m.group(1)).strip()
                if val not in signature_claims and len(signature_claims) < 10:
                    signature_claims.append(val)
                    _add_prov("signature_claims", val, sig_m.group(0), page, confidence="medium")

            if issuer_domain is None:
                for em in _EMAIL_RE.finditer(txt):
                    dom = em.group(2).lower()
                    issuer_domain = dom
                    _add_prov("issuer_domain", dom, em.group(0), page, confidence="high")
                    if dom not in _FREE_WEBMAIL and company_domain is None:
                        company_domain = dom
                        _add_prov("company_domain", dom, em.group(0), page, confidence="medium")
                    break

        if claimed_company is None and legal_company is not None:
            claimed_company = legal_company
        if cert_issuer is None and claimed_company is not None:
            cert_issuer = claimed_company

        if company_domain is None:
            for url in payload.extracted_urls:
                host = (urlsplit(url).hostname or "").lower()
                if host.startswith("www."):
                    host = host[4:]
                if host and host not in _FREE_WEBMAIL and not any(
                    host.endswith(suffix) for suffix in ("forms.gle", "docs.google.com", "bit.ly", "tinyurl.com")
                ):
                    company_domain = host
                    _add_prov("company_domain", host, url, pages[0] if pages else None, method="extracted_url_host")
                    break
            if company_domain is None:
                for m in _DOMAIN_RE.finditer(scrubbed_full):
                    host = m.group(1).lower()
                    if "." in host and host not in _FREE_WEBMAIL and not host.endswith((".png", ".jpg", ".pdf")):
                        company_domain = host
                        _add_prov("company_domain", host, m.group(0), pages[0] if pages else None)
                        break

        if issuer_domain is None and company_domain is not None and not payload.extracted_urls:
            issuer_domain = company_domain

        if _INDIA_GEO_RE.search(scrubbed_full) or (reg_number and (_CIN_RE.match(reg_number) or _GSTIN_RE.match(reg_number))):
            country = "India"
            jurisdiction = "India (MCA / Corporate Registry)"

        if claimed_company and issuer_desig:
            claimed_rel = f"{issuer_desig} at {claimed_company}"

        doc_kind = _infer_document_type(scrubbed_full, payload.filename)
        for line in scrubbed_full.splitlines():
            low_line = line.lower()
            if any(k in low_line for k in ("program", "internship", "training", "role", "position", "course")):
                if len(line.strip()) >= 12:
                    program_details = line.strip()[:450]
                    break

        for qr_item in payload.qr_code_contents if hasattr(payload, "qr_code_contents") else payload.qr_contents:
            _add_prov(
                "qr_code_contents",
                qr_item[:380],
                qr_item[:380],
                pages[0] if pages else None,
                method="qr_decoder",
                confidence="high",
            )

        return StructuredDocumentClaimsDTO(
            organization=DocumentOrganizationClaimsDTO(
                claimed_company_name=claimed_company,
                legal_company_name=legal_company,
                company_domain=company_domain,
                company_registration_number=reg_number,
                country=country,
                jurisdiction=jurisdiction,
                claimed_address=address,
                parent_organization=parent_org,
            ),
            issuer=DocumentIssuerClaimsDTO(
                certificate_issuer=cert_issuer,
                issuer_domain=issuer_domain,
                issuer_designation=issuer_desig,
                claimed_relationship=claimed_rel,
                accreditation_or_licensing_body=accreditation,
            ),
            document=DocumentArtifactClaimsDTO(
                document_type=doc_kind,
                certificate_or_reference_id=cert_id,
                issue_date=issue_date,
                expiry_date=expiry_date,
                recipient_name=recipient_name,
                signature_claims=signature_claims,
                qr_code_contents=list(payload.qr_contents[:20]),
                embedded_urls=list(payload.extracted_urls[:50]),
                program_or_employment_details=program_details,
            ),
            provenance=provenance,
            pii_redacted_count=pii_count,
            prompt_injection_signals=injection_signals[:20],
        )
