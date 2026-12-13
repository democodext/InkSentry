"""Regression tests for OpenCV headless QR decoding and honest QR availability/coverage reporting."""

from __future__ import annotations

from io import BytesIO
from pathlib import Path

import cv2
import httpx
import numpy as np
from PIL import Image
import pytest
from fastapi.testclient import TestClient

from app.adapters.ai.null_adapter import NullDeterministicAIAdapter
from app.adapters.ocr.base import OCRPageResult, OCRResult
from app.adapters.threat_intel.mock_adapter import MockThreatIntelAdapter
from app.classification.context_classifier import ContextClassifier
from app.core.config import Settings
from app.dependencies import get_document_extractor, get_opportunity_orchestrator
from app.extraction.opportunity_extractor import OpportunityExtractionService
from app.main import create_app
from app.opportunity_intel.company_verification import CompanyVerificationService
from app.opportunity_intel.recruiter_verification import RecruiterVerificationService
from app.opportunity_intel.signal_engine import OpportunitySignalEngine
from app.orchestrators.opportunity_pipeline import OpportunityAnalysisOrchestrator
from app.orchestrators.url_pipeline import SharedUrlScanPipeline
from app.risk.policy import RiskPolicyEngine
from app.schemas.common import CheckCoverageStatus, RiskStatus
from app.security.ssrf_guard import SafeHttpClient, make_dns_resolver
from app.services import document_analysis
from app.services.document_analysis import DocumentExtractionService, analyze_uploaded_document
from app.services.domain_dns import DnsRecordsSnapshot, DomainDnsService
from app.services.redirect_analysis import RedirectAnalysisService
from app.services.threat_intel import ThreatIntelService
from app.services.url_normalization import UrlNormalizationService
from app.storage.database import init_sqlite_schema
from app.storage.repositories import SqliteThreatCacheRepository


class _StubOCR:
    def __init__(self, text: str) -> None:
        self._text = text

    @property
    def provider_name(self) -> str:
        return "stub_ocr"

    @property
    def is_available(self) -> bool:
        return True

    def extract_text_from_image(
        self,
        image_bytes: bytes,
        *,
        page_number: int = 1,
        timeout_seconds: float = 8.0,
    ) -> OCRResult:
        del image_bytes, timeout_seconds
        return OCRResult(
            performed=True,
            available=True,
            provider=self.provider_name,
            text=self._text,
            mean_confidence=0.94,
            page_results=[
                OCRPageResult(
                    page_number=page_number,
                    text=self._text,
                    confidence=0.94,
                    performed=True,
                    error_reason=None,
                )
            ],
            error_reason=None,
        )


def _make_clean_png_bytes(width: int = 240, height: int = 140) -> bytes:
    img = Image.new("RGB", (width, height), color=(255, 255, 255))
    buf = BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _make_qr_png_bytes(payload: str, *, quiet: int = 24) -> bytes:
    encoder = cv2.QRCodeEncoder_create()
    qr = encoder.encode(payload)
    scale = 8
    h, w = qr.shape[:2]
    scaled = cv2.resize(qr, (w * scale, h * scale), interpolation=cv2.INTER_NEAREST)
    canvas = np.full((scaled.shape[0] + quiet * 2, scaled.shape[1] + quiet * 2), 255, dtype=np.uint8)
    canvas[quiet : quiet + scaled.shape[0], quiet : quiet + scaled.shape[1]] = scaled
    ok, encoded = cv2.imencode(".png", canvas)
    assert ok
    return bytes(encoded)


def _make_scanned_pdf_with_image(png_bytes: bytes) -> bytes:
    img = Image.open(BytesIO(png_bytes)).convert("RGB")
    buf = BytesIO()
    img.save(buf, format="PDF")
    return buf.getvalue()


def _build_opp_orchestrator(
    tmp_path: Path,
    *,
    malicious_urls: set[str] | None = None,
) -> OpportunityAnalysisOrchestrator:
    db_path = str(tmp_path / "qr_test.db")
    init_sqlite_schema(db_path)

    class _Dns:
        async def lookup(self, hostname: str, *, timeout_seconds: float) -> DnsRecordsSnapshot:
            del hostname, timeout_seconds
            return DnsRecordsSnapshot(a_records=["93.184.216.34"], mx_records=["mx.example"])

    async def _pub(_h: str, _p: int) -> list[str]:
        return ["93.184.216.34"]

    def _http(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Type": "text/html"}, content=b"<html></html>")

    safe_http = SafeHttpClient(dns_resolver=make_dns_resolver(_pub), transport=httpx.MockTransport(_http))
    dns_svc = DomainDnsService(dns_adapter=_Dns(), safe_http_client=safe_http, rdap_enabled=False)
    norm = UrlNormalizationService()

    url_pipe = SharedUrlScanPipeline(
        normalizer=norm,
        threat_intel=ThreatIntelService(
            providers=[MockThreatIntelAdapter(malicious_urls=malicious_urls or set())],
            cache_repo=SqliteThreatCacheRepository(db_path),
        ),
        domain_dns=dns_svc,
        redirect_analysis=RedirectAnalysisService(safe_http_client=safe_http),
        risk_policy=RiskPolicyEngine(),
    )
    return OpportunityAnalysisOrchestrator(
        classifier=ContextClassifier(),
        extractor=OpportunityExtractionService(),
        signal_engine=OpportunitySignalEngine(),
        company_verifier=CompanyVerificationService(normalizer=norm, domain_dns=dns_svc, safe_http_client=safe_http),
        recruiter_verifier=RecruiterVerificationService(normalizer=norm, domain_dns=dns_svc),
        url_pipeline=url_pipe,
        risk_policy=RiskPolicyEngine(),
        ai_adapter=NullDeterministicAIAdapter(),
    )


def test_cv2_headless_qr_detector_available() -> None:
    """Environment smoke check: OpenCV QRCodeDetector is available via requirements.txt."""
    assert DocumentExtractionService.is_qr_decoder_available() is True
    assert hasattr(cv2, "QRCodeDetector")


def test_valid_qr_image_extracts_url_and_reports_completed_coverage() -> None:
    url = "https://portal.acmecorp.example/verify/ABC-2026"
    png_bytes = _make_qr_png_bytes(url)
    svc = DocumentExtractionService(ocr_provider=_StubOCR("Acme Verification Notice"))

    payload = svc.extract_from_bytes(
        filename="badge.png",
        raw_bytes=png_bytes,
        content_type="image/png",
    )
    assert url in payload.qr_contents
    assert url in payload.extracted_urls
    assert payload.qr_coverage == "completed"
    assert payload.qr_status_reason is None
    assert not any("QR_DECODER_" in w for w in payload.warnings)


def test_quiet_zone_border_padding_fallback_decodes_tight_cropped_qr() -> None:
    url = "https://tightcrop.example/verify/QR-77"
    tight_png = _make_qr_png_bytes(url, quiet=0)

    res = DocumentExtractionService._decode_qr_codes_with_status(tight_png)
    assert res.status == "completed"
    assert url in res.contents


def test_clean_image_without_qr_reports_completed_not_unavailable(tmp_path: Path) -> None:
    import asyncio

    clean_png = _make_clean_png_bytes()
    svc = DocumentExtractionService(ocr_provider=_StubOCR("Routine internal bulletin notice."))
    opp_orch = _build_opp_orchestrator(tmp_path)

    report = asyncio.run(
        analyze_uploaded_document(
            filename="clean_notice.png",
            raw_bytes=clean_png,
            content_type="image/png",
            extractor=svc,
            opportunity_orchestrator=opp_orch,
        )
    )

    assert report.document_analysis is not None
    assert report.document_analysis.qr_contents == []
    qr_cov = next((c for c in report.check_coverage if c.check_name == "document_qr_scan"), None)
    assert qr_cov is not None
    assert qr_cov.status == CheckCoverageStatus.COMPLETED
    assert qr_cov.applicable is True
    assert "no QR code detected" in (qr_cov.detail or "")
    assert "document_qr_scan" in report.checks_performed
    assert not any("QR_DECODER_" in w for w in report.document_analysis.warnings)


def test_missing_opencv_reports_unavailable_and_prevents_false_clean_verdict(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import asyncio

    qr_png = _make_qr_png_bytes("https://evil-qr-trap.example/pay")
    svc = DocumentExtractionService(ocr_provider=_StubOCR("Internal program circular"))
    opp_orch = _build_opp_orchestrator(tmp_path)

    monkeypatch.setattr(document_analysis, "cv2", None)
    monkeypatch.setattr(document_analysis, "np", None)

    assert DocumentExtractionService.is_qr_decoder_available() is False

    payload = svc.extract_from_bytes(
        filename="circular.png",
        raw_bytes=qr_png,
        content_type="image/png",
    )
    assert payload.qr_contents == []
    assert payload.qr_coverage == "unavailable"
    assert payload.qr_status_reason is not None and "QR_DECODER_UNAVAILABLE" in payload.qr_status_reason
    assert any("QR_DECODER_UNAVAILABLE" in w for w in payload.warnings)

    report = asyncio.run(
        analyze_uploaded_document(
            filename="circular.png",
            raw_bytes=qr_png,
            content_type="image/png",
            extractor=svc,
            opportunity_orchestrator=opp_orch,
        )
    )

    assert report.status == RiskStatus.UNABLE_TO_VERIFY
    assert report.status != RiskStatus.NO_KNOWN_THREAT_DETECTED
    assert report.document_verification is not None
    assert report.document_verification.verification_status == "UNABLE TO VERIFY"
    assert any("QR_DECODER_UNAVAILABLE" in item for item in report.document_verification.unavailable_checks)
    assert "document_qr_scan (unavailable)" in report.checks_not_performed

    qr_cov = next((c for c in report.check_coverage if c.check_name == "document_qr_scan"), None)
    assert qr_cov is not None
    assert qr_cov.status == CheckCoverageStatus.UNAVAILABLE
    assert qr_cov.applicable is True
    assert "QR_DECODER_UNAVAILABLE" in (qr_cov.detail or "")


def test_missing_opencv_on_scanned_pdf_reports_unavailable_and_blocks_clean_verdict(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import asyncio

    pdf_bytes = _make_scanned_pdf_with_image(_make_qr_png_bytes("https://evil-pdf-qr.example/claim"))
    svc = DocumentExtractionService(ocr_provider=_StubOCR("Routine notice text"))
    opp_orch = _build_opp_orchestrator(tmp_path)

    monkeypatch.setattr(document_analysis, "cv2", None)
    monkeypatch.setattr(document_analysis, "np", None)

    report = asyncio.run(
        analyze_uploaded_document(
            filename="scanned_qr.pdf",
            raw_bytes=pdf_bytes,
            content_type="application/pdf",
            extractor=svc,
            opportunity_orchestrator=opp_orch,
        )
    )

    assert report.status == RiskStatus.UNABLE_TO_VERIFY
    assert "document_qr_scan (unavailable)" in report.checks_not_performed
    qr_cov = next((c for c in report.check_coverage if c.check_name == "document_qr_scan"), None)
    assert qr_cov is not None
    assert qr_cov.status == CheckCoverageStatus.UNAVAILABLE


def test_corrupted_or_failed_opencv_decode_reports_failed_coverage(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import asyncio

    clean_png = _make_clean_png_bytes()
    svc = DocumentExtractionService(ocr_provider=_StubOCR("Notice text"))
    opp_orch = _build_opp_orchestrator(tmp_path)

    monkeypatch.setattr(cv2, "imdecode", lambda *_args, **_kwargs: None)

    report = asyncio.run(
        analyze_uploaded_document(
            filename="corrupted_qr_stage.png",
            raw_bytes=clean_png,
            content_type="image/png",
            extractor=svc,
            opportunity_orchestrator=opp_orch,
        )
    )

    assert report.status == RiskStatus.UNABLE_TO_VERIFY
    assert report.document_analysis is not None
    assert any("QR_DECODER_FAILED" in w for w in report.document_analysis.warnings)
    assert "document_qr_scan (failed)" in report.checks_not_performed
    qr_cov = next((c for c in report.check_coverage if c.check_name == "document_qr_scan"), None)
    assert qr_cov is not None
    assert qr_cov.status == CheckCoverageStatus.FAILED
    assert "QR_DECODER_FAILED" in (qr_cov.detail or "")


def test_malicious_qr_url_flows_through_shared_url_scan_pipeline_via_api(tmp_path: Path) -> None:
    malicious_qr_url = "https://malicious-qr-dest.example/login"
    qr_png = _make_qr_png_bytes(malicious_qr_url)

    opp_orch = _build_opp_orchestrator(tmp_path, malicious_urls={malicious_qr_url})
    app = create_app(Settings(env="test", sqlite_path=str(tmp_path / "qr_api.db")))
    app.dependency_overrides[get_document_extractor] = lambda: DocumentExtractionService(
        ocr_provider=_StubOCR("Scan QR code to complete verification.")
    )
    app.dependency_overrides[get_opportunity_orchestrator] = lambda: opp_orch

    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/analyze/document",
            files={"file": ("qr_trap.png", qr_png, "image/png")},
        )

    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == RiskStatus.KNOWN_MALICIOUS.value
    assert malicious_qr_url in body["document_analysis"]["qr_contents"]
    assert any(u["raw_url"] == malicious_qr_url for u in body["urls"])
    assert any(f["signal_code"] == "TI_MALICIOUS_MATCH" for f in body["findings"])
    qr_cov = next((c for c in body["check_coverage"] if c["check_name"] == "document_qr_scan"), None)
    assert qr_cov is not None and qr_cov["status"] == CheckCoverageStatus.COMPLETED.value


def test_plain_text_document_marks_qr_scan_not_needed() -> None:
    svc = DocumentExtractionService()
    payload = svc.extract_from_bytes(
        filename="notes.txt",
        raw_bytes=b"Plain text note without images.",
        content_type="text/plain",
    )
    assert payload.qr_coverage == "not_needed"
    cov = document_analysis._qr_coverage_entry(payload)
    assert cov.status == CheckCoverageStatus.SKIPPED
    assert cov.applicable is False
