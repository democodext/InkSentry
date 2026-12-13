"""Provider-independent OCR adapter package."""

from app.adapters.ocr.base import OCRPageResult, OCRProviderPort, OCRResult, OCRWordBox
from app.adapters.ocr.null_adapter import NullUnavailableOCRAdapter
from app.adapters.ocr.tesseract_adapter import TesseractOCRAdapter
from app.adapters.ocr.vision_adapter import CloudVisionOCRAdapter

__all__ = [
    "CloudVisionOCRAdapter",
    "NullUnavailableOCRAdapter",
    "OCRPageResult",
    "OCRProviderPort",
    "OCRResult",
    "OCRWordBox",
    "TesseractOCRAdapter",
]
