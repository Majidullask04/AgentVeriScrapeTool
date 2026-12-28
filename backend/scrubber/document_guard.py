"""Document Guard (Stage 0 deterministic PDF inspection).

Re-exports the PyMuPDF white-on-white / micro-text / off-canvas span inspector
used by the VeriScrape firewall. Hidden spans become ``pre_quarantined`` entries
tagged ``document_guard`` + ``hidden_document_text`` before any LLM or router
sees the document.
"""
from document_inspector import (  # noqa: F401
    HIDDEN_DOCUMENT_RISK_TAG,
    MICRO_TEXT_MAX_SIZE_PT,
    OFF_CANVAS_TOLERANCE_PT,
    WHITE_TEXT_COLOR,
    HiddenDocumentSpan,
    PDFInspectionError,
    PDFInspectionResult,
    decode_pdf_base64,
    inspect_pdf_bytes,
    sanitize_pdf_filename,
)

# Tag added alongside ``hidden_document_text`` for document-guard quarantines.
DOCUMENT_GUARD_RISK_TAG = "document_guard"

__all__ = [
    "HIDDEN_DOCUMENT_RISK_TAG",
    "DOCUMENT_GUARD_RISK_TAG",
    "MICRO_TEXT_MAX_SIZE_PT",
    "OFF_CANVAS_TOLERANCE_PT",
    "WHITE_TEXT_COLOR",
    "HiddenDocumentSpan",
    "PDFInspectionError",
    "PDFInspectionResult",
    "decode_pdf_base64",
    "inspect_pdf_bytes",
    "sanitize_pdf_filename",
]
