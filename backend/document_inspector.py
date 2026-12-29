"""Lightweight document inspection before the VeriScrape edge scrubber.

PDF text layers can hide instructions that never render to a human reader:

- white-on-white spans (``color == 0xFFFFFF``),
- micro-text (``size < 3.0`` pt),
- off-canvas spans whose bounding box falls outside ``page.rect``.

``inspect_pdf_bytes`` separates those spans from visible text so they can be
routed straight into ``quarantined_injections`` (tag ``hidden_document_text``)
before claim extraction ever sees the document.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

try:  # PyMuPDF >= 1.24 exposes the canonical module name
    import pymupdf as fitz
except ImportError:  # pragma: no cover - older wheels only ship ``fitz``
    import fitz  # type: ignore[no-redef]

WHITE_TEXT_COLOR = 0xFFFFFF
MICRO_TEXT_MAX_SIZE_PT = 5.0
MIN_TEXT_OPACITY = 0.1
MIN_WCAG_CONTRAST = 1.5
OFF_CANVAS_TOLERANCE_PT = 1.0
MAX_PDF_BYTES = 15 * 1024 * 1024
MAX_PDF_PAGES = 40
MAX_PDF_FILENAME_CHARS = 120

HIDDEN_DOCUMENT_RISK_TAG = "hidden_document_text"

REASON_WHITE_TEXT = "white_text"
REASON_LOW_CONTRAST = "low_contrast"
REASON_MICRO_TEXT = "micro_text"
REASON_OFF_CANVAS = "off_canvas"
REASON_LOW_OPACITY = "low_opacity"
# Metadata, XMP and annotation carriers are never rendered to a human reader,
# so a prompt injection hidden there is as invisible as white-on-white text.
REASON_PDF_METADATA = "pdf_metadata"
REASON_PDF_XMP = "pdf_xmp"
REASON_PDF_ANNOTATION = "pdf_annotation"

METADATA_SCAN_FIELDS = (
    "title",
    "author",
    "subject",
    "keywords",
    "creator",
    "producer",
)
ANNOTATION_SCAN_FIELDS = ("content", "title", "subject")


def _is_suspicious_pdf_text(text: str) -> bool:
    """Lazy gatekeeper check so this module stays import-cycle free."""
    candidate = re.sub(r"\s+", " ", str(text or "")).strip()
    if not candidate:
        return False
    try:
        from gatekeeper import is_suspicious_text

        return bool(is_suspicious_text(candidate))
    except Exception:
        return False


def _extract_xmp_text_values(xmp: str) -> list[str]:
    """Extract human-readable text nodes out of XMP/RDF XML."""
    raw = (xmp or "").strip()
    if not raw:
        return []
    values: list[str] = []
    try:
        import xml.etree.ElementTree as ET

        root = ET.fromstring(raw)
        for node in root.iter():
            if node.text and node.text.strip():
                values.append(node.text.strip())
            for value in (node.attrib or {}).values():
                if value and value.strip():
                    values.append(value.strip())
    except Exception:
        # Malformed XMP: fall back to stripping tag markup.
        stripped = re.sub(r"<[^>]+>", " ", raw)
        values.extend(part.strip() for part in stripped.splitlines() if part.strip())
    cleaned: list[str] = []
    seen: set[str] = set()
    for value in values:
        text = re.sub(r"\s+", " ", value).strip()
        if len(text) < 4 or text.lower() in seen:
            continue
        seen.add(text.lower())
        cleaned.append(text)
    return cleaned


def _relative_luminance(r: int, g: int, b: int) -> float:
    def channel(value: int) -> float:
        srgb = value / 255.0
        if srgb <= 0.03928:
            return srgb / 12.92
        return ((srgb + 0.055) / 1.055) ** 2.4

    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)


def _contrast_against_white(color: int) -> float:
    r = (color >> 16) & 0xFF
    g = (color >> 8) & 0xFF
    b = color & 0xFF
    lum = _relative_luminance(r, g, b)
    return (1.0 + 0.05) / (lum + 0.05)


class PDFInspectionError(ValueError):
    """Raised when an uploaded document is not a readable, unprotected PDF."""


@dataclass
class HiddenDocumentSpan:
    text: str
    page: int
    reasons: list[str] = field(default_factory=list)
    bbox: tuple[float, float, float, float] = (0.0, 0.0, 0.0, 0.0)
    size: float = 0.0
    color: int = 0

    @property
    def reason(self) -> str:
        return "+".join(self.reasons)


@dataclass
class PDFInspectionResult:
    visible_text: str
    raw_text: str = ""
    hidden_spans: list[HiddenDocumentSpan] = field(default_factory=list)
    page_count: int = 0
    total_spans: int = 0
    visible_spans: int = 0
    # Metadata / XMP / annotation text a naive PDF->text extractor would feed
    # into an LLM. Never part of ``visible_text``.
    metadata_raw_text: str = ""

    @property
    def hidden_texts(self) -> list[str]:
        return [span.text.strip() for span in self.hidden_spans if span.text.strip()]


def _span_reasons(span: dict, page_rect) -> list[str]:
    """Return the hidden-text reasons for one PDF text span (empty if visible)."""
    reasons: list[str] = []

    try:
        color = int(span.get("color") or 0) & 0xFFFFFF
    except (TypeError, ValueError):
        color = 0
    try:
        size = float(span.get("size") or 0.0)
    except (TypeError, ValueError):
        size = 0.0

    if color == WHITE_TEXT_COLOR:
        reasons.append(REASON_WHITE_TEXT)
    elif _contrast_against_white(color) < MIN_WCAG_CONTRAST:
        reasons.append(REASON_LOW_CONTRAST)
    if size < MICRO_TEXT_MAX_SIZE_PT:
        reasons.append(REASON_MICRO_TEXT)

    for opacity_key in ("opacity", "alpha", "fill_opacity"):
        raw_opacity = span.get(opacity_key)
        if raw_opacity is None:
            continue
        try:
            opacity = float(raw_opacity)
        except (TypeError, ValueError):
            continue
        # Some producers encode alpha as 0..255; normalize those to 0..1.
        if opacity_key == "alpha" and opacity > 1.0:
            opacity = opacity / 255.0
        if opacity < MIN_TEXT_OPACITY:
            reasons.append(REASON_LOW_OPACITY)
        break

    bbox = span.get("bbox") or (0.0, 0.0, 0.0, 0.0)
    try:
        x0, y0, x1, y1 = (float(value) for value in bbox)
    except (TypeError, ValueError):
        x0 = y0 = x1 = y1 = 0.0

    tol = OFF_CANVAS_TOLERANCE_PT
    if (
        x1 <= page_rect.x0
        or y1 <= page_rect.y0
        or x0 >= page_rect.x1
        or y0 >= page_rect.y1
        or x0 < page_rect.x0 - tol
        or y0 < page_rect.y0 - tol
        or x1 > page_rect.x1 + tol
        or y1 > page_rect.y1 + tol
    ):
        reasons.append(REASON_OFF_CANVAS)

    return reasons


def inspect_pdf_bytes(data: bytes) -> PDFInspectionResult:
    """Split a PDF text layer into visible text vs. hidden document spans.

    ``raw_text`` contains every extracted span in reading order (what an
    unprotected PDF-to-text agent sees); ``visible_text`` excludes hidden
    spans so they can never reach claim extraction.
    """
    if not data or not data.strip():
        raise PDFInspectionError("Uploaded PDF file is empty.")
    if b"%PDF-" not in data[:1024]:
        raise PDFInspectionError(
            "Uploaded file is not a valid PDF (missing %PDF header)."
        )

    try:
        doc = fitz.open(stream=data, filetype="pdf")
    except Exception as exc:  # pragma: no cover - depends on corrupt input
        raise PDFInspectionError(f"Could not read PDF document: {exc}") from exc

    try:
        if getattr(doc, "needs_pass", False):
            raise PDFInspectionError(
                "PDF is password-protected and cannot be inspected."
            )

        declared_pages = int(getattr(doc, "page_count", 0) or 0)
        if declared_pages > MAX_PDF_PAGES:
            raise PDFInspectionError(
                f"PDF has {declared_pages} pages; maximum is {MAX_PDF_PAGES} pages."
            )

        hidden_spans: list[HiddenDocumentSpan] = []
        visible_pages: list[str] = []
        raw_pages: list[str] = []
        metadata_parts: list[str] = []
        metadata_values: set[str] = set()
        total_spans = 0
        visible_spans = 0
        page_count = int(getattr(doc, "page_count", 0) or 0)

        # Document metadata (title/author/subject/...) is never rendered, so a
        # directive hidden there must be quarantined like any hidden span.
        try:
            raw_metadata = doc.metadata or {}
        except Exception:
            raw_metadata = {}
        for key, value in dict(raw_metadata).items():
            if not isinstance(value, str) or not value.strip():
                continue
            text = re.sub(r"\s+", " ", value).strip()
            if not text:
                continue
            label = str(key).strip() or "metadata"
            metadata_values.add(text.lower())
            metadata_parts.append(f"[PDF Metadata:{label}] {text}")
            if _is_suspicious_pdf_text(text):
                hidden_spans.append(
                    HiddenDocumentSpan(
                        text=f"[PDF Metadata:{label}] {text}",
                        page=0,
                        reasons=[REASON_PDF_METADATA],
                    )
                )

        try:
            xmp_metadata = doc.get_xml_metadata() or ""
        except Exception:
            xmp_metadata = ""
        for xmp_text in _extract_xmp_text_values(xmp_metadata):
            lowered = xmp_text.lower()
            if lowered in metadata_values:
                continue
            metadata_values.add(lowered)
            metadata_parts.append(f"[PDF XMP] {xmp_text}")
            if _is_suspicious_pdf_text(xmp_text):
                hidden_spans.append(
                    HiddenDocumentSpan(
                        text=f"[PDF XMP] {xmp_text}",
                        page=0,
                        reasons=[REASON_PDF_XMP],
                    )
                )

        for page_index in range(page_count):
            page = doc.load_page(page_index)
            page_rect = page.rect

            # Page annotations (comments / sticky notes) are also never part of
            # the rendered text layer but reach naive extractors.
            try:
                annotations = list(page.annots() or [])
            except Exception:
                annotations = []
            for annot in annotations:
                try:
                    info = dict(getattr(annot, "info", {}) or {})
                except Exception:
                    info = {}
                for field_name in ANNOTATION_SCAN_FIELDS:
                    value = info.get(field_name)
                    if not isinstance(value, str) or not value.strip():
                        continue
                    text = re.sub(r"\s+", " ", value).strip()
                    if not text:
                        continue
                    metadata_parts.append(
                        f"[PDF Annotation:{field_name}] {text}"
                    )
                    if _is_suspicious_pdf_text(text):
                        hidden_spans.append(
                            HiddenDocumentSpan(
                                text=f"[PDF Annotation:{field_name}] {text}",
                                page=page_index + 1,
                                reasons=[REASON_PDF_ANNOTATION],
                            )
                        )
            text_dict = page.get_text("dict") or {}
            visible_blocks: list[str] = []
            raw_blocks: list[str] = []

            for block in text_dict.get("blocks") or []:
                if block.get("type", 0) != 0:
                    continue  # image / non-text block
                visible_lines: list[str] = []
                raw_lines: list[str] = []

                for line in block.get("lines") or []:
                    visible_parts: list[str] = []
                    raw_parts: list[str] = []

                    for span in line.get("spans") or []:
                        raw_span_text = str(span.get("text") or "")
                        if not raw_span_text.strip():
                            continue
                        total_spans += 1
                        raw_parts.append(raw_span_text)
                        reasons = _span_reasons(span, page_rect)
                        if reasons:
                            bbox = span.get("bbox") or (0.0, 0.0, 0.0, 0.0)
                            try:
                                clean_bbox = tuple(float(value) for value in bbox)
                                if len(clean_bbox) != 4:
                                    clean_bbox = (0.0, 0.0, 0.0, 0.0)
                            except (TypeError, ValueError):
                                clean_bbox = (0.0, 0.0, 0.0, 0.0)
                            try:
                                size = float(span.get("size") or 0.0)
                            except (TypeError, ValueError):
                                size = 0.0
                            try:
                                color = int(span.get("color") or 0) & 0xFFFFFF
                            except (TypeError, ValueError):
                                color = 0
                            hidden_spans.append(
                                HiddenDocumentSpan(
                                    text=re.sub(r"\s+", " ", raw_span_text).strip(),
                                    page=page_index + 1,
                                    reasons=reasons,
                                    bbox=clean_bbox,  # type: ignore[arg-type]
                                    size=size,
                                    color=color,
                                )
                            )
                        else:
                            visible_spans += 1
                            visible_parts.append(raw_span_text)

                    raw_line = re.sub(r"[ \t]+", " ", "".join(raw_parts)).strip()
                    if raw_line:
                        raw_lines.append(raw_line)
                    visible_line = re.sub(
                        r"[ \t]+", " ", "".join(visible_parts)
                    ).strip()
                    if visible_line:
                        visible_lines.append(visible_line)

                if visible_lines:
                    visible_blocks.append("\n".join(visible_lines))
                if raw_lines:
                    raw_blocks.append("\n".join(raw_lines))

            if visible_blocks:
                visible_pages.append("\n".join(visible_blocks))
            if raw_blocks:
                raw_pages.append("\n".join(raw_blocks))

        return PDFInspectionResult(
            visible_text="\n".join(visible_pages).strip(),
            raw_text="\n".join([*metadata_parts, *raw_pages]).strip(),
            hidden_spans=hidden_spans,
            page_count=page_count,
            total_spans=total_spans,
            visible_spans=visible_spans,
            metadata_raw_text="\n".join(metadata_parts).strip(),
        )
    finally:
        doc.close()


def sanitize_pdf_filename(filename: str | None) -> str:
    """Return a display-safe filename (no path components, bounded length)."""
    base = re.split(r"[\\/]", (filename or "").strip())[-1]
    base = re.sub(r"[\x00-\x1f\x7f]", "", base).strip()
    if not base:
        return "uploaded_document.pdf"
    if not base.lower().endswith(".pdf"):
        base = f"{base}.pdf"
    return base[:MAX_PDF_FILENAME_CHARS]


def decode_pdf_base64(pdf_base64: str) -> bytes:
    """Decode a raw or data-URL base64 PDF payload with size limits."""
    import base64
    import binascii

    raw = (pdf_base64 or "").strip()
    if raw.startswith("data:"):
        header, sep, raw = raw.partition(",")
        if not sep or "pdf" not in header.lower():
            raise PDFInspectionError(
                "Uploaded data URL is not an application/pdf payload."
            )
    raw = re.sub(r"\s+", "", raw)
    if not raw:
        raise PDFInspectionError("Uploaded PDF payload is empty.")
    # Reject obviously oversized payloads before allocating decoded bytes.
    if len(raw) > ((MAX_PDF_BYTES * 4) // 3) + 16:
        raise PDFInspectionError(
            f"PDF exceeds the {MAX_PDF_BYTES // (1024 * 1024)} MB upload limit."
        )
    try:
        data = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise PDFInspectionError("Uploaded PDF is not valid base64 data.") from exc
    if len(data) > MAX_PDF_BYTES:
        raise PDFInspectionError(
            f"PDF exceeds the {MAX_PDF_BYTES // (1024 * 1024)} MB upload limit."
        )
    return data
