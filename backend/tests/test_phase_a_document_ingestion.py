"""Phase A tests: universal document ingestion, MIME/magic-byte security, DOCX, scanned PDFs, QR & OCR."""

from __future__ import annotations

from io import BytesIO
from pathlib import Path
import subprocess
import zipfile

import cv2
from docx import Document as DocxDocument
from fastapi.testclient import TestClient
import httpx
import numpy as np
from PIL import Image
from pypdf import PdfWriter
import pytest

from app.adapters.ocr.base import OCRPageResult, OCRResult
from app.adapters.ocr.null_adapter import NullUnavailableOCRAdapter
from app.adapters.ocr.tesseract_adapter import TesseractOCRAdapter
from app.adapters.ocr.vision_adapter import CloudVisionOCRAdapter
from app.core.config import Settings
from app.core.exceptions import DocumentValidationError, PayloadTooLargeError
from app.dependencies import get_document_extractor
from app.main import create_app
from app.schemas.common import CheckCoverageStatus, RiskStatus
from app.services.document_analysis import DocumentExtractionService
from app.storage.database import init_sqlite_schema


class _FakeOCRAdapter:
    def __init__(
        self,
        *,
        available: bool = True,
        performed: bool = True,
        text: str = "Offer from Acme Labs\nVerify at https://careers.acmelabs.example/check",
        confidence: float | None = 0.91,
        error_reason: str | None = None,
        by_page: dict[int, str] | None = None,
    ) -> None:
        self._available = available
        self._performed = performed
        self._text = text
        self._confidence = confidence
        self._error_reason = error_reason
        self._by_page = by_page or {}
        self.calls: list[int] = []

    @property
    def provider_name(self) -> str:
        return "fake_ocr"

    @property
    def is_available(self) -> bool:
        return self._available

    def extract_text_from_image(
        self,
        image_bytes: bytes,
        *,
        page_number: int = 1,
        timeout_seconds: float = 8.0,
    ) -> OCRResult:
        del image_bytes, timeout_seconds
        self.calls.append(page_number)
        page_text = self._by_page.get(page_number, self._text)
        return OCRResult(
            performed=self._performed,
            available=self._available,
            provider=self.provider_name,
            text=page_text if self._performed else "",
            mean_confidence=self._confidence if self._performed else None,
            page_results=[
                OCRPageResult(
                    page_number=page_number,
                    text=page_text if self._performed else "",
                    confidence=self._confidence if self._performed else None,
                    performed=self._performed,
                    error_reason=self._error_reason,
                )
            ],
            error_reason=self._error_reason,
        )


def _make_png_bytes(width: int = 200, height: int = 120) -> bytes:
    img = Image.new("RGB", (width, height), color=(255, 255, 255))
    buf = BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _make_jpeg_bytes(width: int = 200, height: int = 120) -> bytes:
    img = Image.new("RGB", (width, height), color=(240, 240, 240))
    buf = BytesIO()
    img.save(buf, format="JPEG")
    return buf.getvalue()


def _make_qr_png_bytes(payload: str) -> bytes:
    encoder = cv2.QRCodeEncoder_create()
    qr = encoder.encode(payload)
    # Upscale QR matrix with quiet zone so OpenCV QRCodeDetector reads reliably
    scale = 8
    quiet = 24
    h, w = qr.shape[:2]
    scaled = cv2.resize(qr, (w * scale, h * scale), interpolation=cv2.INTER_NEAREST)
    canvas = np.full((scaled.shape[0] + quiet * 2, scaled.shape[1] + quiet * 2), 255, dtype=np.uint8)
    canvas[quiet : quiet + scaled.shape[0], quiet : quiet + scaled.shape[1]] = scaled
    ok, encoded = cv2.imencode(".png", canvas)
    assert ok
    return bytes(encoded)


def _make_image_only_pdf(num_pages: int = 1, *, qr_payload: str | None = None) -> bytes:
    images: list[Image.Image] = []
    for idx in range(num_pages):
        if idx == 0 and qr_payload:
            png = _make_qr_png_bytes(qr_payload)
            images.append(Image.open(BytesIO(png)).convert("RGB"))
        else:
            images.append(Image.new("RGB", (320, 240), color=(248, 248, 248)))
    buf = BytesIO()
    images[0].save(buf, format="PDF", save_all=True, append_images=images[1:])
    return buf.getvalue()


def _make_docx_bytes(*, text: str, hyperlink_url: str | None = None) -> bytes:
    doc = DocxDocument()
    doc.add_paragraph(text)
    table = doc.add_table(rows=1, cols=2)
    table.cell(0, 0).text = "Organization"
    table.cell(0, 1).text = "Acme Global Pvt Ltd"
    if hyperlink_url:
        doc.add_paragraph(f"Verification portal: {hyperlink_url}")
    buf = BytesIO()
    doc.save(buf)
    return buf.getvalue()


def test_supported_image_formats_jpg_jpeg_png_and_qr_extraction() -> None:
    fake_ocr = _FakeOCRAdapter(text="Internship Offer\nAcme Global\nID: CERT-9012", confidence=0.92)
    svc = DocumentExtractionService(ocr_provider=fake_ocr)

    jpg_res = svc.extract_from_bytes(
        filename="offer.jpg",
        raw_bytes=_make_jpeg_bytes(),
        content_type="image/jpeg",
    )
    assert jpg_res.document_type == "jpg"
    assert jpg_res.ocr_performed is True
    assert jpg_res.ocr_coverage == "full"
    assert jpg_res.ocr_confidence == 0.92
    assert "CERT-9012" in jpg_res.extracted_text

    jpeg_res = svc.extract_from_bytes(
        filename="certificate.jpeg",
        raw_bytes=_make_jpeg_bytes(),
        content_type="image/jpeg",
    )
    assert jpeg_res.document_type == "jpeg"
    assert jpeg_res.ocr_performed is True

    qr_png = _make_qr_png_bytes("https://verify.acmecorp.example/cert/CERT-9012")
    png_res = svc.extract_from_bytes(
        filename="cert_qr.png",
        raw_bytes=qr_png,
        content_type="image/png",
    )
    assert png_res.document_type == "png"
    assert "https://verify.acmecorp.example/cert/CERT-9012" in png_res.qr_contents
    assert "https://verify.acmecorp.example/cert/CERT-9012" in png_res.extracted_urls


def test_docx_extraction_and_zip_bomb_guards() -> None:
    svc = DocumentExtractionService()
    docx_bytes = _make_docx_bytes(
        text="Official Internship Certificate issued to Candidate",
        hyperlink_url="https://careers.acme-global.example/verify",
    )
    res = svc.extract_from_bytes(
        filename="letter.docx",
        raw_bytes=docx_bytes,
        content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )
    assert res.document_type == "docx"
    assert res.extraction_coverage == "full"
    assert "Official Internship Certificate" in res.extracted_text
    assert "Acme Global Pvt Ltd" in res.extracted_text
    assert "https://careers.acme-global.example/verify" in res.extracted_urls

    # Reject fake .docx archive missing word/document.xml
    bad_zip = BytesIO()
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("evil.txt", "hello")
    with pytest.raises(DocumentValidationError) as exc_info:
        svc.extract_from_bytes(filename="fake.docx", raw_bytes=bad_zip.getvalue())
    assert exc_info.value.error_code == "UNSUPPORTED_DOCUMENT_TYPE"

    # Reject path traversal entry inside ZIP/DOCX
    traversal_zip = BytesIO()
    with zipfile.ZipFile(traversal_zip, "w") as zf:
        zf.writestr("../escape.xml", "bad")
        zf.writestr("word/document.xml", "<w:document/>")
    with pytest.raises(DocumentValidationError) as trav_exc:
        svc.extract_from_bytes(filename="trav.docx", raw_bytes=traversal_zip.getvalue())
    assert trav_exc.value.error_code == "DOCUMENT_CORRUPTED"


def test_upload_validation_rejects_bad_extensions_spoofed_mime_signatures_corrupted_and_bombs() -> None:
    svc = DocumentExtractionService(
        max_document_bytes=512 * 1024,
        max_image_pixels=5000,
        max_image_dimension=200,
    )

    # Unsupported extension
    with pytest.raises(DocumentValidationError) as ext_exc:
        svc.extract_from_bytes(filename="script.html", raw_bytes=b"<html>hi</html>")
    assert ext_exc.value.error_code == "UNSUPPORTED_DOCUMENT_TYPE"

    # Spoofed MIME header (PDF bytes claiming image/png on .pdf, or PNG bytes claiming application/pdf)
    with pytest.raises(DocumentValidationError) as mime_exc:
        svc.extract_from_bytes(
            filename="cert.png",
            raw_bytes=_make_png_bytes(40, 40),
            content_type="application/pdf",
        )
    assert mime_exc.value.error_code == "MIME_TYPE_MISMATCH"

    # Spoofed file signature (EXE bytes renamed .png with matching MIME)
    with pytest.raises(DocumentValidationError) as sig_exc:
        svc.extract_from_bytes(
            filename="payload.png",
            raw_bytes=b"MZ\x90\x00not-a-png",
            content_type="image/png",
        )
    assert sig_exc.value.error_code == "UNSUPPORTED_DOCUMENT_TYPE"

    # Corrupted JPEG bytes
    with pytest.raises(DocumentValidationError) as corr_exc:
        svc.extract_from_bytes(
            filename="broken.jpg",
            raw_bytes=b"\xff\xd8\xff\xe0corrupted-jpeg-stream",
            content_type="image/jpeg",
        )
    assert corr_exc.value.error_code == "DOCUMENT_CORRUPTED"

    # Oversized image dimensions / decompression bomb cap
    with pytest.raises(DocumentValidationError) as bomb_exc:
        svc.extract_from_bytes(
            filename="huge.png",
            raw_bytes=_make_png_bytes(250, 250),
            content_type="image/png",
        )
    assert bomb_exc.value.error_code == "IMAGE_DECOMPRESSION_BOMB"

    # Oversized raw file bytes
    tiny_svc = DocumentExtractionService(max_document_bytes=32)
    with pytest.raises(PayloadTooLargeError):
        tiny_svc.extract_from_bytes(filename="offer.png", raw_bytes=_make_png_bytes(40, 40))


def test_scanned_pdf_detection_multipage_limits_low_confidence_and_qr() -> None:
    pdf_bytes = _make_image_only_pdf(num_pages=3, qr_payload="https://qr.fake-corp.example/pay")
    fake_ocr = _FakeOCRAdapter(
        by_page={
            1: "Page one scanned text\nAcme Systems",
            2: "Page two scanned text\nCert ID 4421",
        },
        confidence=0.58,
    )
    svc = DocumentExtractionService(
        ocr_provider=fake_ocr,
        ocr_page_limit=2,
        ocr_timeout_seconds=5.0,
    )

    res = svc.extract_from_bytes(
        filename="scanned_pack.pdf",
        raw_bytes=pdf_bytes,
        content_type="application/pdf",
    )
    assert res.document_type == "pdf"
    assert res.page_count == 3
    assert res.ocr_performed is True
    assert res.ocr_coverage == "partial"  # page 3 capped by ocr_page_limit=2
    assert res.extraction_coverage == "partial"
    assert res.ocr_confidence == 0.58
    assert fake_ocr.calls == [1, 2]
    assert "[Page 1]" in res.extracted_text
    assert "[Page 2]" in res.extracted_text
    assert "https://qr.fake-corp.example/pay" in res.extracted_urls
    assert any("Low PDF OCR confidence" in w for w in res.warnings)
    assert any("OCR page cap" in w for w in res.warnings)


def test_ocr_unavailable_and_timeout_fail_honestly_without_claiming_safe(tmp_path: Path) -> None:
    db_path = str(tmp_path / "phase_a_unavail.db")
    init_sqlite_schema(db_path)

    app = create_app(Settings(env="development", sqlite_path=db_path))
    app.dependency_overrides[get_document_extractor] = lambda: DocumentExtractionService(
        ocr_provider=NullUnavailableOCRAdapter()
    )
    client = TestClient(app)

    # Unavailable OCR on clean image without text -> UNABLE TO VERIFY & document_ocr=unavailable
    resp = client.post(
        "/api/v1/analyze/document",
        files={"file": ("scan.png", _make_png_bytes(100, 80), "image/png")},
        data={"consent_granted": "true"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == RiskStatus.UNABLE_TO_VERIFY.value
    assert body["document_analysis"]["ocr_performed"] is False
    assert body["document_analysis"]["ocr_coverage"] == "unavailable"
    ocr_cov = [c for c in body["check_coverage"] if c["check_name"] == "document_ocr"]
    assert len(ocr_cov) == 1
    assert ocr_cov[0]["status"] == CheckCoverageStatus.UNAVAILABLE.value

    # Empty/whitespace image with available OCR returning no text -> still UNABLE TO VERIFY
    empty_app = create_app(Settings(env="development", sqlite_path=db_path))
    empty_app.dependency_overrides[get_document_extractor] = lambda: DocumentExtractionService(
        ocr_provider=_FakeOCRAdapter(performed=True, available=True, text="", confidence=None)
    )
    empty_client = TestClient(empty_app)
    empty_resp = empty_client.post(
        "/api/v1/analyze/document",
        files={"file": ("blank.jpg", _make_jpeg_bytes(100, 80), "image/jpeg")},
        data={"consent_granted": "true"},
    )
    assert empty_resp.status_code == 200
    assert empty_resp.json()["status"] == RiskStatus.UNABLE_TO_VERIFY.value

    # OCR timeout -> ocr_coverage == "failed" + UNABLE TO VERIFY
    timeout_svc = DocumentExtractionService(
        ocr_provider=_FakeOCRAdapter(
            performed=False,
            available=True,
            error_reason="OCR timed out after 8.0s.",
        )
    )
    timeout_res = timeout_svc.extract_from_bytes(filename="timeout.png", raw_bytes=_make_png_bytes())
    assert timeout_res.ocr_coverage == "failed"
    assert timeout_res.ocr_performed is False
    assert any("timed out" in w.lower() for w in timeout_res.warnings)


def test_tesseract_and_cloud_vision_ocr_adapters(monkeypatch: pytest.MonkeyPatch) -> None:
    tsv_output = (
        "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n"
        "5\t1\t1\t1\t1\t1\t10\t20\t50\t12\t95\tAcme\n"
        "5\t1\t1\t1\t1\t2\t65\t20\t40\t12\t85\tOffer\n"
    ).encode("utf-8")

    def _fake_run(*args, **kwargs):
        del args, kwargs
        return subprocess.CompletedProcess(args=["tesseract"], returncode=0, stdout=tsv_output, stderr=b"")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    tess = TesseractOCRAdapter(binary_path="tesseract")
    tess_res = tess.extract_text_from_image(_make_png_bytes(), page_number=1, timeout_seconds=3.0)
    assert tess_res.performed is True
    assert tess_res.text == "Acme Offer"
    assert tess_res.mean_confidence == 0.9
    assert len(tess_res.boxes) == 2

    def _timeout_run(*args, **kwargs):
        del args, kwargs
        raise subprocess.TimeoutExpired(cmd="tesseract", timeout=1.0)

    monkeypatch.setattr(subprocess, "run", _timeout_run)
    timeout_tess = tess.extract_text_from_image(_make_png_bytes(), timeout_seconds=1.0)
    assert timeout_tess.performed is False
    assert "timed out" in (timeout_tess.error_reason or "").lower()

    # Cloud Vision adapter (200 OK & 429 rate limit via httpx.MockTransport)
    def _vision_ok(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("X-Goog-Api-Key") == "vision_test_key_123456"
        return httpx.Response(
            200,
            json={
                "responses": [
                    {
                        "fullTextAnnotation": {
                            "text": "Certificate of Internship\nCompany: Acme",
                            "pages": [{"confidence": 0.96}],
                        }
                    }
                ]
            },
        )

    vision = CloudVisionOCRAdapter("vision_test_key_123456", transport=httpx.MockTransport(_vision_ok))
    v_res = vision.extract_text_from_image(_make_png_bytes(), page_number=1)
    assert v_res.performed is True
    assert "Certificate of Internship" in v_res.text
    assert v_res.mean_confidence == 0.96

    vision_429 = CloudVisionOCRAdapter(
        "vision_test_key_123456",
        transport=httpx.MockTransport(lambda _r: httpx.Response(429, json={"error": {"message": "quota"}})),
    )
    v_429_res = vision_429.extract_text_from_image(_make_png_bytes())
    assert v_429_res.performed is False
    assert "429" in (v_429_res.error_reason or "")
