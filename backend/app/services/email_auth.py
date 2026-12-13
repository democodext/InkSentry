"""EmailAuthenticationService inspecting SPF, DKIM, DMARC, headers, and attachment metadata."""

from __future__ import annotations

import asyncio
import email.utils
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.parser import HeaderParser
import re

from app.schemas.common import CheckCoverageStatus, EvidenceStrength, Severity, SourceType
from app.schemas.responses import EmailAttachmentMetaDTO, EmailAuthSummaryDTO, FindingDTO
from app.services.domain_dns import DnsLookupPort, DnspythonLookupAdapter
from app.services.url_normalization import extract_registrable_domain

_HIGH_RISK_EXTENSIONS = frozenset(
    {".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".hta", ".scr", ".lnk", ".iso", ".img"}
)
_MODERATE_RISK_EXTENSIONS = frozenset({".zip", ".rar", ".7z", ".html", ".htm", ".svg", ".xlsm", ".docm"})

_SPF_RE = re.compile(r"\bspf\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.I)
_DKIM_RE = re.compile(r"\bdkim\s*=\s*(pass|fail|none|temperror|permerror)\b", re.I)
_DMARC_RE = re.compile(r"\bdmarc\s*=\s*(pass|fail|bestguesspass|none|temperror|permerror)\b", re.I)
_DKIM_DOMAIN_RE = re.compile(r"\bd\s*=\s*([A-Za-z0-9.-]+)", re.I)
_DMARC_POLICY_RE = re.compile(r"\bp\s*=\s*(none|quarantine|reject)\b", re.I)


def _extract_email_domain(raw_val: str | None) -> str | None:
    if not raw_val:
        return None
    _, addr = email.utils.parseaddr(raw_val)
    addr = addr.strip().lower()
    if "@" not in addr:
        return None
    host = addr.split("@", 1)[1]
    return extract_registrable_domain(host) if host else None


@dataclass(frozen=True, slots=True)
class EmailAuthAnalysisResult:
    """Output of EmailAuthenticationService."""

    summary: EmailAuthSummaryDTO
    findings: list[FindingDTO] = field(default_factory=list)
    checks_performed: list[str] = field(default_factory=list)
    checks_not_performed: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)


class EmailAuthenticationService:
    """Inspects email headers, SPF/DKIM/DMARC evidence, DNS TXT policies, and attachment metadata."""

    def __init__(
        self,
        *,
        dns_adapter: DnsLookupPort | None = None,
        dns_timeout_seconds: float = 3.0,
    ) -> None:
        self._dns = dns_adapter or DnspythonLookupAdapter()
        self._dns_timeout = dns_timeout_seconds

    async def analyze(
        self,
        *,
        sender_email: str | None,
        reply_to_email: str | None,
        raw_headers: str | None,
        attachments: list[EmailAttachmentMetaDTO] | None = None,
    ) -> EmailAuthAnalysisResult:
        """Evaluate email authentication evidence without treating passing checks as proof of legitimacy."""
        now = datetime.now(timezone.utc)
        findings: list[FindingDTO] = []
        checks_performed: list[str] = []
        checks_not_performed: list[str] = []
        limitations: list[str] = [
            "Passing SPF, DKIM, or DMARC does not prove that an email sender or recruitment offer is legitimate."
        ]
        provider_sources: list[str] = []
        dns_checked: list[str] = []
        unavailable: list[str] = []
        alignment_notes: list[str] = []

        parsed_headers = HeaderParser().parsestr(raw_headers) if raw_headers and raw_headers.strip() else None

        header_from = parsed_headers.get("From") if parsed_headers else None
        header_reply_to = parsed_headers.get("Reply-To") if parsed_headers else None
        header_return_path = parsed_headers.get("Return-Path") if parsed_headers else None
        auth_results_list = parsed_headers.get_all("Authentication-Results", []) if parsed_headers else []
        dkim_sig_list = parsed_headers.get_all("DKIM-Signature", []) if parsed_headers else []
        received_list = parsed_headers.get_all("Received", []) if parsed_headers else []

        from_domain = _extract_email_domain(sender_email) or _extract_email_domain(header_from)
        reply_to_domain = _extract_email_domain(reply_to_email) or _extract_email_domain(header_reply_to)
        return_path_domain = _extract_email_domain(header_return_path)

        from_reply_mismatch = bool(from_domain and reply_to_domain and from_domain != reply_to_domain)
        if from_reply_mismatch:
            findings.append(
                FindingDTO(
                    signal_code="EMAIL_FROM_REPLY_TO_MISMATCH",
                    title="Email From and Reply-To Domains Differ",
                    description=(
                        f"Visible From domain '{from_domain}' differs from Reply-To domain '{reply_to_domain}'."
                    ),
                    severity=Severity.HIGH,
                    evidence_strength=EvidenceStrength.MODERATE,
                    source_type=SourceType.EMAIL_AUTH,
                    source_reference="Header:From/Reply-To",
                    observed_at=now,
                    checked_at=now,
                    method="email_header_consistency",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="recruiter_identity",
                )
            )
            alignment_notes.append(f"From ({from_domain}) and Reply-To ({reply_to_domain}) domains mismatch.")

        if from_domain and return_path_domain and from_domain != return_path_domain:
            findings.append(
                FindingDTO(
                    signal_code="EMAIL_RETURN_PATH_MISMATCH",
                    title="Return-Path Differs from From Domain",
                    description=(
                        f"Envelope Return-Path domain '{return_path_domain}' differs from From domain '{from_domain}'."
                    ),
                    severity=Severity.LOW,
                    evidence_strength=EvidenceStrength.WEAK,
                    source_type=SourceType.EMAIL_AUTH,
                    source_reference="Header:Return-Path",
                    observed_at=now,
                    checked_at=now,
                    method="email_header_consistency",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="email_auth_alignment",
                )
            )

        # Parse provider-reported Authentication-Results (untrusted unless validated by mail provider)
        spf_result: str = "unavailable"
        dkim_result: str = "unavailable"
        dmarc_result: str = "unavailable"
        dkim_signing_domain: str | None = None

        if dkim_sig_list:
            m_dom = _DKIM_DOMAIN_RE.search(dkim_sig_list[0])
            if m_dom:
                dkim_signing_domain = m_dom.group(1).lower().rstrip(".")

        if auth_results_list:
            checks_performed.append("email_authentication_results_header")
            combined_auth = "\n".join(str(x) for x in auth_results_list)
            provider_sources.append("Authentication-Results header (provider-reported)")

            if m_spf := _SPF_RE.search(combined_auth):
                val = m_spf.group(1).lower()
                spf_result = val if val in {"pass", "fail", "softfail", "neutral", "none"} else "unavailable"
            if m_dkim := _DKIM_RE.search(combined_auth):
                val = m_dkim.group(1).lower()
                dkim_result = val if val in {"pass", "fail", "none"} else "unavailable"
            if m_dmarc := _DMARC_RE.search(combined_auth):
                val = m_dmarc.group(1).lower()
                dmarc_result = val if val in {"pass", "fail", "bestguesspass", "none"} else "unavailable"

            if spf_result in {"fail", "softfail"}:
                findings.append(
                    FindingDTO(
                        signal_code="EMAIL_AUTH_SPF_FAIL",
                        title=f"Email SPF Check Reported '{spf_result}'",
                        description=(
                            f"Provider Authentication-Results reported SPF='{spf_result}' for '{from_domain or 'sender'}'."
                        ),
                        severity=Severity.MEDIUM,
                        evidence_strength=EvidenceStrength.MODERATE,
                        source_type=SourceType.EMAIL_AUTH,
                        source_reference="Header:Authentication-Results:SPF",
                        observed_at=now,
                        checked_at=now,
                        method="email_auth_header_parse",
                        coverage=CheckCoverageStatus.COMPLETED,
                        correlation_group="email_auth_spf",
                    )
                )

            if dkim_result == "fail":
                findings.append(
                    FindingDTO(
                        signal_code="EMAIL_AUTH_DKIM_FAIL",
                        title="Email DKIM Verification Reported 'fail'",
                        description="Provider Authentication-Results reported DKIM='fail'.",
                        severity=Severity.MEDIUM,
                        evidence_strength=EvidenceStrength.MODERATE,
                        source_type=SourceType.EMAIL_AUTH,
                        source_reference="Header:Authentication-Results:DKIM",
                        observed_at=now,
                        checked_at=now,
                        method="email_auth_header_parse",
                        coverage=CheckCoverageStatus.COMPLETED,
                        correlation_group="email_auth_dkim",
                    )
                )

            if dmarc_result == "fail":
                findings.append(
                    FindingDTO(
                        signal_code="EMAIL_AUTH_DMARC_FAIL",
                        title="Email DMARC Check Reported 'fail'",
                        description="Provider Authentication-Results reported DMARC='fail'.",
                        severity=Severity.HIGH,
                        evidence_strength=EvidenceStrength.MODERATE,
                        source_type=SourceType.EMAIL_AUTH,
                        source_reference="Header:Authentication-Results:DMARC",
                        observed_at=now,
                        checked_at=now,
                        method="email_auth_header_parse",
                        coverage=CheckCoverageStatus.COMPLETED,
                        correlation_group="email_auth_dmarc",
                    )
                )
        else:
            unavailable.append("Authentication-Results header not supplied")
            checks_not_performed.append("email_authentication_results_header")
            if not raw_headers:
                limitations.append(
                    "Raw email headers were not provided; SPF/DKIM/DMARC header checks could not be evaluated."
                )

        # Cryptographic DKIM body verification is never claimed without full raw RFC5322 stream
        unavailable.append("cryptographic_dkim_body_signature (header-metadata inspection only)")

        # Independently check DNS TXT SPF & DMARC records for from_domain
        dns_spf_present: bool | None = None
        dns_dmarc_policy: str | None = None
        if from_domain:
            checks_performed.append("dns_spf_dmarc_policy_check")

            async def lookup_or_none(hostname: str) -> DnsRecordsSnapshot | None:
                try:
                    return await self._dns.lookup(
                        hostname,
                        timeout_seconds=self._dns_timeout,
                    )
                except Exception:
                    return None

            spf_snap, dmarc_snap = await asyncio.gather(
                lookup_or_none(from_domain),
                lookup_or_none(f"_dmarc.{from_domain}"),
            )

            if spf_snap is None:
                unavailable.append(f"dns_spf_txt:{from_domain}")
            elif spf_snap.lookup_error:
                unavailable.append(f"dns_spf_txt:{from_domain} ({spf_snap.lookup_error})")
            else:
                dns_checked.append(f"DNS TXT SPF ({from_domain})")
                dns_spf_present = any("v=spf1" in txt.lower() for txt in spf_snap.txt_records)

            if dmarc_snap is None:
                unavailable.append(f"dns_dmarc_txt:_dmarc.{from_domain}")
            elif dmarc_snap.lookup_error:
                unavailable.append(f"dns_dmarc_txt:_dmarc.{from_domain}")
            else:
                dns_checked.append(f"DNS TXT DMARC (_dmarc.{from_domain})")
                for txt in dmarc_snap.txt_records:
                    if "v=dmarc1" in txt.lower():
                        pm = _DMARC_POLICY_RE.search(txt)
                        dns_dmarc_policy = pm.group(1).lower() if pm else "present_no_policy_tag"
                        break
                if dns_dmarc_policy is None:
                    dns_dmarc_policy = "missing"

            if dns_dmarc_policy in {"none", "missing"}:
                alignment_notes.append(
                    f"Domain '{from_domain}' has DMARC policy '{dns_dmarc_policy}', offering limited spoofing enforcement."
                )

        # Evaluate attachment metadata ONLY (never downloads/executes attachments)
        safe_attachments = attachments or []
        if safe_attachments:
            checks_performed.append("email_attachment_metadata_check")
            for att in safe_attachments:
                lower_name = att.filename.lower()
                if any(lower_name.endswith(ext) for ext in _HIGH_RISK_EXTENSIONS):
                    findings.append(
                        FindingDTO(
                            signal_code="EMAIL_SUSPICIOUS_ATTACHMENT_TYPE",
                            title="High-Risk Executable or Script Attachment Metadata",
                            description=(
                                f"Email includes potentially dangerous attachment '{att.filename}'. "
                                "Do not open or execute this file."
                            ),
                            severity=Severity.HIGH,
                            evidence_strength=EvidenceStrength.STRONG,
                            source_type=SourceType.DETERMINISTIC_RULE,
                            source_reference=f"Attachment:{att.filename[:80]}",
                            observed_at=now,
                            checked_at=now,
                            method="attachment_metadata_inspection",
                            coverage=CheckCoverageStatus.COMPLETED,
                            correlation_group="attachment_risk",
                        )
                    )
                elif any(lower_name.endswith(ext) for ext in _MODERATE_RISK_EXTENSIONS):
                    findings.append(
                        FindingDTO(
                            signal_code="EMAIL_RISKY_ARCHIVE_OR_HTML_ATTACHMENT",
                            title="Archive or Active HTML Attachment Metadata",
                            description=(
                                f"Email includes archive/HTML attachment '{att.filename}', commonly used to bypass link scanners."
                            ),
                            severity=Severity.MEDIUM,
                            evidence_strength=EvidenceStrength.MODERATE,
                            source_type=SourceType.DETERMINISTIC_RULE,
                            source_reference=f"Attachment:{att.filename[:80]}",
                            observed_at=now,
                            checked_at=now,
                            method="attachment_metadata_inspection",
                            coverage=CheckCoverageStatus.COMPLETED,
                            correlation_group="attachment_risk",
                        )
                    )

        summary = EmailAuthSummaryDTO(
            spf_header_result=spf_result,  # type: ignore[arg-type]
            dkim_header_result=dkim_result,  # type: ignore[arg-type]
            dmarc_header_result=dmarc_result,  # type: ignore[arg-type]
            dkim_signature_present=bool(dkim_sig_list),
            dkim_signing_domain=dkim_signing_domain,
            dns_spf_policy_present=dns_spf_present,
            dns_dmarc_policy=dns_dmarc_policy,
            from_domain=from_domain,
            reply_to_domain=reply_to_domain,
            return_path_domain=return_path_domain,
            received_hop_count=len(received_list),
            from_reply_to_mismatch=from_reply_mismatch,
            provider_reported_sources=provider_sources,
            independently_checked_dns=dns_checked,
            unavailable_checks=unavailable,
            attachments=safe_attachments,
            alignment_notes=alignment_notes,
        )

        return EmailAuthAnalysisResult(
            summary=summary,
            findings=findings,
            checks_performed=checks_performed,
            checks_not_performed=checks_not_performed,
            limitations=limitations,
        )
