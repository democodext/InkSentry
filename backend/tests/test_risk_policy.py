"""Tests for deterministic RiskPolicyEngine and correlation-group deduplication."""

from app.risk.policy import CoverageTelemetry, RiskPolicyEngine
from app.schemas.common import CheckCoverageStatus, EvidenceStrength, RiskStatus, Severity, SourceType
from app.schemas.responses import FindingDTO


def _finding(
    signal_code: str,
    *,
    severity: Severity = Severity.MEDIUM,
    strength: EvidenceStrength = EvidenceStrength.MODERATE,
    source_type: SourceType = SourceType.DETERMINISTIC_RULE,
    correlation_group: str = "ungrouped",
    coverage: CheckCoverageStatus = CheckCoverageStatus.COMPLETED,
) -> FindingDTO:
    return FindingDTO(
        signal_code=signal_code,
        title=signal_code,
        description=f"Test finding {signal_code}",
        severity=severity,
        evidence_strength=strength,
        source_type=source_type,
        source_reference="TestSuite",
        correlation_group=correlation_group,
        coverage=coverage,
    )


def test_known_malicious_on_strong_threat_intel_match() -> None:
    engine = RiskPolicyEngine()
    res = engine.evaluate(
        findings=[
            _finding(
                "TI_PHISHING_MATCH",
                severity=Severity.CRITICAL,
                strength=EvidenceStrength.STRONG,
                source_type=SourceType.THREAT_INTEL,
            )
        ],
        coverage=CoverageTelemetry(checks_performed=["threat_intel", "url_normalization"]),
    )
    assert res.status == RiskStatus.KNOWN_MALICIOUS


def test_correlated_moderate_signals_are_not_double_counted() -> None:
    engine = RiskPolicyEngine()
    # Three findings in the SAME correlation_group must collapse to ONE moderate signal
    correlated = [
        _finding("RULE_DOMAIN_NEW_7D", correlation_group="domain_age_cluster"),
        _finding("RULE_RDAP_RECENT_REG", correlation_group="domain_age_cluster"),
        _finding("RULE_LOW_TTL_NEW_NS", correlation_group="domain_age_cluster"),
    ]
    res = engine.evaluate(
        findings=correlated,
        coverage=CoverageTelemetry(checks_performed=["dns_rdap", "deterministic_rules"]),
    )
    assert len(res.deduplicated_findings) == 1
    assert res.status == RiskStatus.NEEDS_VERIFICATION


def test_independent_moderate_signals_escalate_to_high_risk() -> None:
    engine = RiskPolicyEngine()
    independent = [
        _finding("RULE_REPLY_TO_MISMATCH", correlation_group="sender_identity"),
        _finding("RULE_FREE_FORM_APP", correlation_group="application_destination"),
    ]
    res = engine.evaluate(
        findings=independent,
        coverage=CoverageTelemetry(checks_performed=["email_headers", "url_pipeline"]),
    )
    assert res.status == RiskStatus.HIGH_RISK_SUSPICIOUS


def test_unable_to_verify_when_critical_checks_fail_or_none_performed() -> None:
    engine = RiskPolicyEngine()
    res_failed = engine.evaluate(
        findings=[],
        coverage=CoverageTelemetry(
            checks_performed=["url_normalization"],
            checks_not_performed=["threat_intel", "dns_rdap"],
            critical_checks_failed=True,
        ),
    )
    assert res_failed.status == RiskStatus.UNABLE_TO_VERIFY

    res_empty = engine.evaluate(findings=[], coverage=CoverageTelemetry())
    assert res_empty.status == RiskStatus.UNABLE_TO_VERIFY


def test_no_known_threat_detected_always_includes_non_guarantee_disclaimer() -> None:
    engine = RiskPolicyEngine()
    res = engine.evaluate(
        findings=[],
        coverage=CoverageTelemetry(checks_performed=["url_normalization", "dns_rdap", "threat_intel"]),
    )
    assert res.status == RiskStatus.NO_KNOWN_THREAT_DETECTED
    assert any("not a guarantee of safety" in msg.lower() for msg in res.confidence_limitations)
