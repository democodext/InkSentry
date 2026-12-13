"""URL normalization, IDN/homograph analysis, and lookalike domain detection."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

import idna

from app.core.exceptions import SSRFBlockedError, UnsafeUrlError
from app.opportunity_intel.brand_intelligence import (
    DynamicBrandIntelligenceEngine,
    ECOSYSTEM_BRAND_DOMAINS as _TARGET_BRAND_DOMAINS,
    detect_label_scripts as _detect_label_scripts,
    extract_dynamic_brand_slugs,
    normalize_confusables as _normalize_confusables,
)
from app.schemas.common import CheckCoverageStatus, EvidenceStrength, Severity, SourceType
from app.schemas.responses import FindingDTO
from app.security.ssrf_guard import validate_url_syntax

_TWO_LEVEL_SUFFIXES = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "co.in",
        "ac.in",
        "edu.in",
        "gov.in",
        "org.in",
        "net.in",
        "com.au",
        "net.au",
        "org.au",
        "edu.au",
        "co.jp",
        "ne.jp",
        "or.jp",
        "com.br",
        "co.za",
        "co.nz",
        "com.sg",
        "com.mx",
    }
)

_KNOWN_SHORTENERS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "rb.gy",
        "cutt.ly",
        "shorturl.at",
        "ow.ly",
        "is.gd",
        "rebrand.ly",
        "goo.gl",
        "tiny.cc",
    }
)

_DANGEROUS_SCHEMES = frozenset({"javascript", "data", "vbscript", "file", "gopher"})

_SENSITIVE_HTTP_PATH_RE = re.compile(
    r"(?i)/(?:login|signin|verify|kyc|password|banking|sso|auth|account|payment|payroll)(?:/|$|\?)"
)


def extract_registrable_domain(ascii_host: str) -> str:
    """Extract eTLD+1 registrable domain cleanly without external suffix downloads."""
    try:
        ipaddress.ip_address(ascii_host)
        return ascii_host
    except ValueError:
        pass

    parts = [p for p in ascii_host.lower().split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)

    last_two = ".".join(parts[-2:])
    if last_two in _TWO_LEVEL_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def refang_url(raw_url: str) -> str:
    """Safely refang common text-defanging markers without altering query/path targets."""
    candidate = raw_url.strip()
    candidate = re.sub(r"^hxxps://", "https://", candidate, flags=re.IGNORECASE)
    candidate = re.sub(r"^hxxp://", "http://", candidate, flags=re.IGNORECASE)
    if "://" in candidate:
        scheme, rest = candidate.split("://", 1)
        # Only replace [.] or (.) inside the authority section before path/query/fragment.
        split_idx = len(rest)
        for sep in ("/", "?", "#"):
            idx = rest.find(sep)
            if idx != -1 and idx < split_idx:
                split_idx = idx
        authority = rest[:split_idx].replace("[.]", ".").replace("(.)", ".")
        suffix = rest[split_idx:]
        return f"{scheme}://{authority}{suffix}"
    return candidate


@dataclass(frozen=True, slots=True)
class NormalizedUrlResult:
    """Structured output of UrlNormalizationService."""

    raw_url: str
    is_valid: bool
    normalized_url: str | None = None
    scheme: str | None = None
    ascii_host: str | None = None
    unicode_host: str | None = None
    registrable_domain: str | None = None
    port: int | None = None
    is_idn_punycode: bool = False
    is_ip_literal: bool = False
    is_shortener: bool = False
    validation_error: str | None = None
    findings: list[FindingDTO] = field(default_factory=list)


class UrlNormalizationService:
    """Canonicalizes URLs safely and extracts IDN, lookalike, and structural findings."""

    def normalize(
        self,
        raw_url: str,
        *,
        claimed_company: str | None = None,
        claimed_domain: str | None = None,
        context_is_hiring: bool = False,
    ) -> NormalizedUrlResult:
        """Validate, canonicalize, and inspect URL structure without modifying destination."""
        now = datetime.now(timezone.utc)
        findings: list[FindingDTO] = []

        if not isinstance(raw_url, str) or not raw_url.strip():
            return NormalizedUrlResult(
                raw_url=str(raw_url),
                is_valid=False,
                validation_error="URL cannot be empty.",
            )

        refanged = refang_url(raw_url)
        try:
            parsed = urlsplit(refanged)
        except ValueError:
            return NormalizedUrlResult(
                raw_url=raw_url,
                is_valid=False,
                validation_error="Malformed URL syntax.",
            )

        scheme_lower = parsed.scheme.lower()
        if scheme_lower and scheme_lower not in {"http", "https"}:
            is_dangerous = scheme_lower in _DANGEROUS_SCHEMES
            findings.append(
                FindingDTO(
                    signal_code="RULE_UNSUPPORTED_OR_DANGEROUS_SCHEME",
                    title="Unsupported or Dangerous URL Scheme",
                    description=(
                        f"Submitted URL uses '{scheme_lower}:' scheme instead of http/https."
                    ),
                    severity=Severity.HIGH if is_dangerous else Severity.MEDIUM,
                    evidence_strength=(
                        EvidenceStrength.STRONG if is_dangerous else EvidenceStrength.MODERATE
                    ),
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="Rule:URL_SCHEME_01",
                    observed_at=now,
                    checked_at=now,
                    method="url_normalization",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="url_scheme",
                )
            )
            return NormalizedUrlResult(
                raw_url=raw_url,
                is_valid=False,
                scheme=scheme_lower,
                validation_error=f"Unsupported URL scheme '{scheme_lower}'.",
                findings=findings,
            )

        if parsed.username is not None or parsed.password is not None:
            findings.append(
                FindingDTO(
                    signal_code="RULE_EMBEDDED_URL_CREDENTIALS",
                    title="Embedded Credentials in URL Authority",
                    description=(
                        "URL contains embedded user/password authority ('@'), commonly used to spoof trusted domains."
                    ),
                    severity=Severity.HIGH,
                    evidence_strength=EvidenceStrength.STRONG,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="Rule:URL_CRED_01",
                    observed_at=now,
                    checked_at=now,
                    method="url_normalization",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="url_obfuscation",
                )
            )
            return NormalizedUrlResult(
                raw_url=raw_url,
                is_valid=False,
                scheme=scheme_lower or None,
                validation_error="URLs containing embedded credentials are not allowed.",
                findings=findings,
            )

        try:
            validated = validate_url_syntax(refanged)
        except SSRFBlockedError as exc:
            findings.append(
                FindingDTO(
                    signal_code="RULE_SSRF_INTERNAL_TARGET",
                    title="Blocked Internal or Localhost URL Target",
                    description=str(exc),
                    severity=Severity.HIGH,
                    evidence_strength=EvidenceStrength.STRONG,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="Rule:SSRF_BLOCK_01",
                    observed_at=now,
                    checked_at=now,
                    method="url_normalization",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="ssrf_target",
                )
            )
            return NormalizedUrlResult(
                raw_url=raw_url,
                is_valid=False,
                scheme=scheme_lower or None,
                validation_error=str(exc),
                findings=findings,
            )
        except UnsafeUrlError as exc:
            return NormalizedUrlResult(
                raw_url=raw_url,
                is_valid=False,
                scheme=scheme_lower or None,
                validation_error=str(exc),
                findings=findings,
            )

        # Canonicalize: strip fragment, omit default port, normalize empty path to '/'.
        default_port = 443 if validated.scheme == "https" else 80
        netloc = (
            f"[{validated.ascii_host}]"
            if ":" in validated.ascii_host
            else validated.ascii_host
        )
        if validated.port != default_port:
            netloc = f"{netloc}:{validated.port}"

        canonical_path = parsed.path or "/"
        normalized_url = urlunsplit(
            (validated.scheme, netloc, canonical_path, parsed.query, "")
        )

        # Decode IDN Unicode form safely for homograph checks.
        is_idn_punycode = "xn--" in validated.ascii_host
        unicode_host = validated.ascii_host
        if not validated.is_ip_literal:
            try:
                unicode_host = idna.decode(validated.ascii_host)
                if unicode_host != validated.ascii_host:
                    is_idn_punycode = True
            except idna.IDNAError:
                unicode_host = validated.ascii_host

        registrable = extract_registrable_domain(validated.ascii_host)
        is_shortener = registrable in _KNOWN_SHORTENERS

        self._collect_idn_findings(
            ascii_host=validated.ascii_host,
            unicode_host=unicode_host,
            is_idn_punycode=is_idn_punycode,
            now=now,
            findings=findings,
        )
        self._collect_lookalike_findings(
            ascii_host=validated.ascii_host,
            unicode_host=unicode_host,
            registrable=registrable,
            is_ip_literal=validated.is_ip_literal,
            claimed_company=claimed_company,
            claimed_domain=claimed_domain,
            context_is_hiring=context_is_hiring or bool(parsed.path and _SENSITIVE_HTTP_PATH_RE.search(parsed.path)),
            now=now,
            findings=findings,
        )
        self._collect_structure_findings(
            scheme=validated.scheme,
            path=canonical_path,
            ascii_host=validated.ascii_host,
            registrable=registrable,
            port=validated.port,
            default_port=default_port,
            is_ip_literal=validated.is_ip_literal,
            is_shortener=is_shortener,
            now=now,
            findings=findings,
        )

        return NormalizedUrlResult(
            raw_url=raw_url,
            is_valid=True,
            normalized_url=normalized_url,
            scheme=validated.scheme,
            ascii_host=validated.ascii_host,
            unicode_host=unicode_host,
            registrable_domain=registrable,
            port=validated.port,
            is_idn_punycode=is_idn_punycode,
            is_ip_literal=validated.is_ip_literal,
            is_shortener=is_shortener,
            findings=findings,
        )

    @staticmethod
    def _collect_idn_findings(
        *,
        ascii_host: str,
        unicode_host: str,
        is_idn_punycode: bool,
        now: datetime,
        findings: list[FindingDTO],
    ) -> None:
        if not is_idn_punycode:
            return

        mixed_script_detected = False
        non_ascii_label = False
        for label in unicode_host.split("."):
            if any(ord(ch) > 127 for ch in label):
                non_ascii_label = True
            scripts = _detect_label_scripts(label)
            if len(scripts) > 1:
                mixed_script_detected = True

        if mixed_script_detected:
            findings.append(
                FindingDTO(
                    signal_code="RULE_IDN_HOMOGRAPH_MIXED_SCRIPT",
                    title="Mixed-Script IDN Homograph Domain",
                    description=(
                        f"Domain '{unicode_host}' ({ascii_host}) mixes multiple Unicode scripts in a single label, "
                        "a strong indicator of homograph spoofing."
                    ),
                    severity=Severity.HIGH,
                    evidence_strength=EvidenceStrength.STRONG,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="Rule:IDN_HOMOGRAPH_01",
                    observed_at=now,
                    checked_at=now,
                    method="idna_script_check",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="idn_homograph",
                )
            )
        elif non_ascii_label or "xn--" in ascii_host:
            findings.append(
                FindingDTO(
                    signal_code="RULE_IDN_PUNYCODE_DOMAIN",
                    title="Internationalized (Punycode) Domain",
                    description=(
                        f"Domain '{unicode_host}' uses Punycode/IDN encoding ('{ascii_host}'). "
                        "Verify visually against lookalike character substitutions."
                    ),
                    severity=Severity.MEDIUM,
                    evidence_strength=EvidenceStrength.MODERATE,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="Rule:IDN_PUNYCODE_01",
                    observed_at=now,
                    checked_at=now,
                    method="idna_script_check",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="idn_homograph",
                )
            )

    @staticmethod
    def _collect_lookalike_findings(
        *,
        ascii_host: str,
        unicode_host: str,
        registrable: str,
        is_ip_literal: bool,
        claimed_company: str | None = None,
        claimed_domain: str | None = None,
        context_is_hiring: bool = False,
        now: datetime,
        findings: list[FindingDTO],
    ) -> None:
        if is_ip_literal:
            return

        dynamic_brands = extract_dynamic_brand_slugs(
            claimed_company=claimed_company,
            claimed_domain=claimed_domain,
        )
        assessment = DynamicBrandIntelligenceEngine().analyze_domain(
            ascii_host=ascii_host,
            unicode_host=unicode_host,
            registrable_domain=registrable,
            dynamic_brands=dynamic_brands or None,
            context_is_hiring=context_is_hiring,
            now=now,
        )
        findings.extend(assessment.findings)

    @staticmethod
    def _collect_structure_findings(
        *,
        scheme: str,
        path: str,
        ascii_host: str,
        registrable: str,
        port: int,
        default_port: int,
        is_ip_literal: bool,
        is_shortener: bool,
        now: datetime,
        findings: list[FindingDTO],
    ) -> None:
        if scheme == "http" and not is_ip_literal and _SENSITIVE_HTTP_PATH_RE.search(path):
            findings.append(
                FindingDTO(
                    signal_code="RULE_INSECURE_HTTP_TRANSPORT",
                    title="Unencrypted HTTP Used for Sensitive Login or Verification Path",
                    description=(
                        f"URL targets sensitive path '{path}' over unencrypted HTTP instead of HTTPS."
                    ),
                    severity=Severity.MEDIUM,
                    evidence_strength=EvidenceStrength.MODERATE,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="Rule:URL_HTTP_TLS_01",
                    observed_at=now,
                    checked_at=now,
                    method="url_structure_check",
                    verification_method="scheme_and_path_transport_check",
                    confidence="high",
                    limitations=["Plaintext HTTP cannot guarantee transport confidentiality or server certificate identity."],
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="transport_security",
                )
            )
        if is_ip_literal:
            findings.append(
                FindingDTO(
                    signal_code="RULE_IP_LITERAL_URL",
                    title="Direct IP Address URL",
                    description="URL uses a raw IP address instead of a verifiable domain name.",
                    severity=Severity.MEDIUM,
                    evidence_strength=EvidenceStrength.MODERATE,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="Rule:URL_IP_LITERAL",
                    observed_at=now,
                    checked_at=now,
                    method="url_structure_check",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="url_structure",
                )
            )
            return

        if is_shortener:
            findings.append(
                FindingDTO(
                    signal_code="RULE_URL_SHORTENER",
                    title="URL Shortener Masks Final Destination",
                    description=(
                        f"Domain '{registrable}' is a URL shortener; final destination must be inspected."
                    ),
                    severity=Severity.LOW,
                    evidence_strength=EvidenceStrength.WEAK,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="Rule:URL_SHORTENER_01",
                    observed_at=now,
                    checked_at=now,
                    method="url_structure_check",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="url_obfuscation",
                )
            )

        reg_parts_count = len(registrable.split("."))
        host_parts_count = len(ascii_host.split("."))
        subdomain_count = max(0, host_parts_count - reg_parts_count)
        if subdomain_count >= 4:
            findings.append(
                FindingDTO(
                    signal_code="RULE_EXCESSIVE_SUBDOMAINS",
                    title="Excessive Subdomain Nesting",
                    description=(
                        f"Hostname '{ascii_host}' uses {subdomain_count} nested subdomains, "
                        "which can obscure the true registrable domain."
                    ),
                    severity=Severity.LOW,
                    evidence_strength=EvidenceStrength.WEAK,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="Rule:URL_SUBDOMAIN_01",
                    observed_at=now,
                    checked_at=now,
                    method="url_structure_check",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="url_structure",
                )
            )

        if port != default_port:
            findings.append(
                FindingDTO(
                    signal_code="RULE_NON_STANDARD_PORT",
                    title="Non-Standard HTTP/HTTPS Port",
                    description=f"URL targets non-standard port {port}.",
                    severity=Severity.LOW,
                    evidence_strength=EvidenceStrength.WEAK,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference="Rule:URL_PORT_01",
                    observed_at=now,
                    checked_at=now,
                    method="url_structure_check",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="url_structure",
                )
            )
