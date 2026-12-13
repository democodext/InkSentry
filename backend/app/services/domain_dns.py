"""Domain and DNS intelligence service with bounded timeouts and safe RDAP lookup."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Protocol

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpcore
import httpx

from app.core.exceptions import InkSentryError, SSRFBlockedError
from app.core.pipeline_timing import timed_await
from app.schemas.common import CheckCoverageStatus, EvidenceStrength, Severity, SourceType
from app.schemas.responses import FindingDTO
from app.security.ssrf_guard import SafeHttpClient, validate_ip_address
from app.services.url_normalization import NormalizedUrlResult, extract_registrable_domain

_RDAP_ALLOWED_CONTENT_TYPES = frozenset({"application/json", "application/rdap+json"})


@dataclass(frozen=True, slots=True)
class DnsRecordsSnapshot:
    """Resolved DNS records for a hostname."""

    a_records: list[str] = field(default_factory=list)
    aaaa_records: list[str] = field(default_factory=list)
    cname_records: list[str] = field(default_factory=list)
    mx_records: list[str] = field(default_factory=list)
    txt_records: list[str] = field(default_factory=list)
    nxdomain: bool = False
    lookup_error: str | None = None


class DnsLookupPort(Protocol):
    """Port for querying A, AAAA, CNAME, and MX records safely."""

    async def lookup(self, hostname: str, *, timeout_seconds: float) -> DnsRecordsSnapshot:
        """Query DNS records for hostname with bounded timeout."""


class DnspythonLookupAdapter:
    """Default async DNS adapter backed by dnspython."""

    async def _query_type(
        self,
        resolver: dns.asyncresolver.Resolver,
        hostname: str,
        rdtype: str,
    ) -> tuple[list[str], bool, str | None]:
        try:
            answer = await resolver.resolve(hostname, rdtype)
            values = [rdata.to_text().rstrip(".") for rdata in answer]
            return values, False, None
        except dns.resolver.NXDOMAIN:
            return [], True, None
        except (dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            return [], False, None
        except dns.exception.Timeout:
            return [], False, f"DNS {rdtype} query timed out"
        except dns.exception.DNSException as exc:
            return [], False, f"DNS {rdtype} error: {type(exc).__name__}"

    async def lookup(self, hostname: str, *, timeout_seconds: float) -> DnsRecordsSnapshot:
        resolver = dns.asyncresolver.Resolver()
        resolver.timeout = timeout_seconds
        resolver.lifetime = timeout_seconds

        a_task = self._query_type(resolver, hostname, "A")
        aaaa_task = self._query_type(resolver, hostname, "AAAA")
        cname_task = self._query_type(resolver, hostname, "CNAME")
        mx_task = self._query_type(resolver, hostname, "MX")
        txt_task = self._query_type(resolver, hostname, "TXT")

        (
            (a_vals, a_nx, a_err),
            (aaaa_vals, aaaa_nx, aaaa_err),
            (cname_vals, _, _),
            (mx_vals, _, _),
            (txt_vals, _, _),
        ) = await asyncio.gather(a_task, aaaa_task, cname_task, mx_task, txt_task)

        nxdomain = a_nx and aaaa_nx
        errors = [err for err in (a_err, aaaa_err) if err is not None]
        return DnsRecordsSnapshot(
            a_records=a_vals,
            aaaa_records=aaaa_vals,
            cname_records=cname_vals,
            mx_records=mx_vals,
            txt_records=txt_vals,
            nxdomain=nxdomain,
            lookup_error="; ".join(errors) if errors else None,
        )


@dataclass(frozen=True, slots=True)
class DomainDnsResult:
    """Structured output of DomainDnsService."""

    dns_resolved: bool
    records: DnsRecordsSnapshot
    domain_age_days: int | None = None
    has_spf: bool = False
    rdap_status: CheckCoverageStatus = CheckCoverageStatus.SKIPPED
    dns_status: CheckCoverageStatus = CheckCoverageStatus.COMPLETED
    findings: list[FindingDTO] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)


class DomainDnsService:
    """Inspects DNS records, private-IP DNS answers, domain structure, and optional RDAP age."""

    def __init__(
        self,
        *,
        dns_adapter: DnsLookupPort | None = None,
        safe_http_client: SafeHttpClient | None = None,
        dns_timeout_seconds: float = 3.0,
        rdap_enabled: bool = True,
        rdap_timeout_seconds: float = 4.0,
    ) -> None:
        self._dns = dns_adapter or DnspythonLookupAdapter()
        self._safe_http = safe_http_client or SafeHttpClient(
            total_timeout_seconds=rdap_timeout_seconds,
            read_timeout_seconds=rdap_timeout_seconds,
            max_redirects=2,
            allowed_content_types=_RDAP_ALLOWED_CONTENT_TYPES,
        )
        self._dns_timeout = dns_timeout_seconds
        self._rdap_enabled = rdap_enabled

    async def analyze(self, normalized: NormalizedUrlResult) -> DomainDnsResult:
        """Analyze DNS records and optional RDAP domain age for a normalized URL."""
        now = datetime.now(timezone.utc)
        findings: list[FindingDTO] = []
        limitations: list[str] = []

        if not normalized.is_valid or not normalized.ascii_host:
            return DomainDnsResult(
                dns_resolved=False,
                records=DnsRecordsSnapshot(),
                dns_status=CheckCoverageStatus.SKIPPED,
                rdap_status=CheckCoverageStatus.SKIPPED,
                limitations=["DNS/domain analysis skipped because URL normalization did not produce a valid host."],
            )

        if normalized.is_ip_literal:
            return DomainDnsResult(
                dns_resolved=True,
                records=DnsRecordsSnapshot(a_records=[normalized.ascii_host]),
                dns_status=CheckCoverageStatus.COMPLETED,
                rdap_status=CheckCoverageStatus.SKIPPED,
                limitations=["RDAP domain-age check skipped for direct IP literal URL."],
            )

        host = normalized.ascii_host
        try:
            records = await timed_await(
                "dns",
                asyncio.wait_for(
                    self._dns.lookup(host, timeout_seconds=self._dns_timeout),
                    timeout=self._dns_timeout + 0.5,
                ),
            )
        except asyncio.TimeoutError:
            records = DnsRecordsSnapshot(lookup_error="DNS lookup exceeded timeout budget.")

        all_ips = records.a_records + records.aaaa_records
        dns_resolved = len(all_ips) > 0
        dns_status = CheckCoverageStatus.COMPLETED

        # Detect private/loopback/internal IPs returned by DNS!
        for ip_str in all_ips:
            try:
                validate_ip_address(ip_str)
            except SSRFBlockedError:
                findings.append(
                    FindingDTO(
                        signal_code="DNS_RESOLVES_TO_PRIVATE_IP",
                        title="Domain Resolves to Private or Internal IP",
                        description=(
                            f"Hostname '{host}' resolved to non-public IP '{ip_str}', "
                            "indicating potential SSRF or internal network targeting."
                        ),
                        severity=Severity.HIGH,
                        evidence_strength=EvidenceStrength.STRONG,
                        source_type=SourceType.DNS_RDAP,
                        source_reference=f"DNS:{host}",
                        observed_at=now,
                        checked_at=now,
                        method="dns_a_aaaa_lookup",
                        coverage=CheckCoverageStatus.COMPLETED,
                        correlation_group="ssrf_target",
                    )
                )
                break

        if not dns_resolved:
            if records.nxdomain:
                dns_status = CheckCoverageStatus.COMPLETED
                findings.append(
                    FindingDTO(
                        signal_code="DNS_NXDOMAIN",
                        title="Domain Did Not Resolve (NXDOMAIN)",
                        description=(
                            f"DNS returned NXDOMAIN for '{host}'. Unresolved domains cannot be fully verified, "
                            "though NXDOMAIN alone does not prove malicious intent."
                        ),
                        severity=Severity.LOW,
                        evidence_strength=EvidenceStrength.WEAK,
                        source_type=SourceType.DNS_RDAP,
                        source_reference=f"DNS:{host}",
                        observed_at=now,
                        checked_at=now,
                        method="dns_a_aaaa_lookup",
                        coverage=CheckCoverageStatus.COMPLETED,
                        correlation_group="dns_resolution",
                    )
                )
            else:
                dns_status = CheckCoverageStatus.FAILED
                limitations.append(
                    records.lookup_error
                    or f"DNS records could not be retrieved for '{host}'."
                )

        # Check RDAP registration age only when enabled and registrable domain exists.
        domain_age_days: int | None = None
        rdap_status = CheckCoverageStatus.SKIPPED
        registrable = normalized.registrable_domain or extract_registrable_domain(host)

        if self._rdap_enabled and registrable:
            domain_age_days, rdap_status, rdap_limitation = await timed_await(
                "rdap", self._lookup_rdap_age(registrable)
            )
            if rdap_limitation:
                limitations.append(rdap_limitation)
            if domain_age_days is not None and domain_age_days < 30:
                findings.append(
                    FindingDTO(
                        signal_code="RULE_NEWLY_REGISTERED_DOMAIN",
                        title="Newly Registered Domain",
                        description=(
                            f"RDAP records indicate '{registrable}' was registered {domain_age_days} day(s) ago. "
                            "New domains alone do not prove fraud, but warrant careful verification."
                        ),
                        severity=Severity.MEDIUM,
                        evidence_strength=EvidenceStrength.MODERATE,
                        source_type=SourceType.DNS_RDAP,
                        source_reference=f"RDAP:{registrable}",
                        observed_at=now,
                        checked_at=now,
                        method="rdap_domain_age",
                        verification_method="rdap_registration_history",
                        confidence="high",
                        limitations=["Newly registered domains warrant verification, though new domains alone do not prove fraud."],
                        coverage=CheckCoverageStatus.COMPLETED,
                        correlation_group="domain_age",
                    )
                )
            elif domain_age_days is not None and domain_age_days >= 365:
                limitations.append(
                    f"RDAP indicates domain age of {domain_age_days} days; aged domains can still be compromised or deceptive."
                )

        has_spf = any("v=spf1" in txt.lower() for txt in records.txt_records)
        return DomainDnsResult(
            dns_resolved=dns_resolved,
            records=records,
            domain_age_days=domain_age_days,
            has_spf=has_spf,
            rdap_status=rdap_status,
            dns_status=dns_status,
            findings=findings,
            limitations=limitations,
        )

    async def _lookup_rdap_age(
        self,
        registrable_domain: str,
    ) -> tuple[int | None, CheckCoverageStatus, str | None]:
        rdap_url = f"https://rdap.org/domain/{registrable_domain}"
        try:
            resp = await self._safe_http.fetch(rdap_url, method="GET")
        except (
            InkSentryError,
            httpx.HTTPError,
            httpcore.NetworkError,
            httpcore.TimeoutException,
            httpcore.ProtocolError,
            httpcore.ProxyError,
            httpcore.UnsupportedProtocol,
            OSError,
        ):
            return (
                None,
                CheckCoverageStatus.UNAVAILABLE,
                f"RDAP domain-age lookup unavailable for '{registrable_domain}'.",
            )

        if resp.status_code != 200:
            return (
                None,
                CheckCoverageStatus.UNAVAILABLE,
                f"RDAP registry returned HTTP {resp.status_code} for '{registrable_domain}'.",
            )

        try:
            payload = json.loads(resp.body_snippet.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return (
                None,
                CheckCoverageStatus.FAILED,
                f"RDAP response for '{registrable_domain}' could not be parsed.",
            )

        if not isinstance(payload, dict):
            return (
                None,
                CheckCoverageStatus.FAILED,
                f"RDAP response for '{registrable_domain}' was malformed (expected JSON object).",
            )

        events = payload.get("events", [])
        if not isinstance(events, list):
            return (
                None,
                CheckCoverageStatus.UNAVAILABLE,
                f"RDAP record for '{registrable_domain}' omitted registration events.",
            )

        for event in events:
            if not isinstance(event, dict):
                continue
            if event.get("eventAction") == "registration" and isinstance(event.get("eventDate"), str):
                raw_date = event["eventDate"].replace("Z", "+00:00")
                try:
                    reg_dt = datetime.fromisoformat(raw_date)
                    if reg_dt.tzinfo is None:
                        reg_dt = reg_dt.replace(tzinfo=timezone.utc)
                    age_days = max(0, (datetime.now(timezone.utc) - reg_dt.astimezone(timezone.utc)).days)
                    return age_days, CheckCoverageStatus.COMPLETED, None
                except ValueError:
                    continue

        return (
            None,
            CheckCoverageStatus.UNAVAILABLE,
            f"RDAP registration date not provided for '{registrable_domain}'.",
        )
