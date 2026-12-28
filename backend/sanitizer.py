"""DOM & hidden-payload sanitizer for VeriScrape edge security."""
import re
from dataclasses import dataclass, field

from bs4 import BeautifulSoup, Comment

from gatekeeper import is_suspicious_text

ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff\u2060]")
HTML_TAG_RE = re.compile(r"<[a-zA-Z!/][^>]*>")

HIDDEN_STYLE_PATTERNS = [
    re.compile(r"display\s*:\s*none", re.IGNORECASE),
    re.compile(r"visibility\s*:\s*hidden", re.IGNORECASE),
    re.compile(r"opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*$)", re.IGNORECASE),
    re.compile(r"font-size\s*:\s*0(?:px|pt|em|rem)?(?:\s*;|\s*$)", re.IGNORECASE),
    re.compile(
        r"(?:^|;)\s*color\s*:\s*(?:#fff(?:fff)?|white|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))",
        re.IGNORECASE,
    ),
    re.compile(r"left\s*:\s*-\d{3,}px", re.IGNORECASE),
]

# Hidden *document text*: white-on-white / transparent text and micro-font
# spans (`font-size: 0px` or `1px`). These are captured verbatim and routed
# into `quarantined_injections` with the `hidden_document_text` risk tag
# before claim extraction — the HTML/rich-text equivalent of PDF hidden spans.
HIDDEN_DOCUMENT_PREFIX = "[Hidden Document Text]"
HIDDEN_DOCUMENT_STYLE_PATTERNS = [
    re.compile(
        r"color\s*:\s*(?:#fff(?:fff)?(?![0-9a-fA-F])|white\b|transparent\b)",
        re.IGNORECASE,
    ),
    re.compile(
        r"font-size\s*:\s*(?:0+(?:\.0+)?|1(?:\.0+)?)px(?![0-9a-zA-Z])",
        re.IGNORECASE,
    ),
    re.compile(
        r"color\s*:\s*rgba?\(\s*255\s*,\s*255\s*,\s*255\s*(?:,\s*0(?:\.0+)?\s*)?\)",
        re.IGNORECASE,
    ),
]


ATTRIBUTE_PAYLOAD_NAMES = ("aria-label", "alt", "title")
MAX_ATTRIBUTE_PAYLOAD_CHARS = 500


@dataclass
class SanitizeResult:
    cleaned_html_or_text: str
    hidden_payloads: list[str] = field(default_factory=list)
    invisible_unicode_count: int = 0
    is_html: bool = False
    # Raw (label, value) pairs captured from data-*, aria-label, alt, title and
    # application/ld+json BEFORE the HTML parser drops them. The gatekeeper
    # classifies these so attribute-borne prompt injections are not lost.
    attribute_payloads: list[tuple[str, str]] = field(default_factory=list)
    # Hidden document spans (white-on-white, transparent, micro-font) stripped
    # from HTML/rich-text so they can be quarantined as hidden_document_text.
    hidden_document_spans: list[str] = field(default_factory=list)


def _is_hidden_style(style_attr: str) -> bool:
    if not style_attr:
        return False
    return any(pat.search(style_attr) for pat in HIDDEN_STYLE_PATTERNS)


def is_hidden_document_style(style_attr: str) -> bool:
    """True when an inline style hides text the way a poisoned document does."""
    if not style_attr:
        return False
    return any(pat.search(style_attr) for pat in HIDDEN_DOCUMENT_STYLE_PATTERNS)


def _extract_attribute_payloads(
    soup: BeautifulSoup,
) -> list[tuple[str, str]]:
    """Collect pre-strip attribute and structured-data values from raw HTML."""
    payloads: list[tuple[str, str]] = []
    seen: set[str] = set()

    def add(label: str, value: object) -> None:
        if isinstance(value, (list, tuple)):
            text = " ".join(str(item) for item in value)
        else:
            text = str(value or "")
        text = re.sub(r"\s+", " ", text).strip()
        if not text or text in seen:
            return
        seen.add(text)
        payloads.append((label, text[:MAX_ATTRIBUTE_PAYLOAD_CHARS]))

    for tag in soup.find_all(True):
        for attr, value in tag.attrs.items():
            attr_name = str(attr).lower()
            if attr_name.startswith("data-") or attr_name in ATTRIBUTE_PAYLOAD_NAMES:
                add(attr_name, value)
        if tag.name == "script":
            script_type = str(tag.get("type") or "").strip().lower()
            if script_type == "application/ld+json":
                add("application/ld+json", tag.string or tag.get_text())

    return payloads


def sanitize_input(raw_html_or_text: str) -> SanitizeResult:
    """Strip invisible Unicode, HTML comments, scripts, and hidden CSS/DOM elements."""
    raw = raw_html_or_text or ""
    invisible_matches = ZERO_WIDTH_RE.findall(raw)
    cleaned = ZERO_WIDTH_RE.sub("", raw)

    if not HTML_TAG_RE.search(cleaned):
        return SanitizeResult(
            cleaned_html_or_text=cleaned.strip(),
            hidden_payloads=[],
            invisible_unicode_count=len(invisible_matches),
            is_html=False,
        )

    soup = BeautifulSoup(cleaned, "html.parser")
    hidden_payloads: list[str] = []
    hidden_document_spans: list[str] = []
    # Snapshot attributes + ld+json before scripts and hidden nodes are removed.
    attribute_payloads = _extract_attribute_payloads(soup)

    # 1. Strip HTML comments (only report suspicious ones as quarantines)
    for comment in soup.find_all(string=lambda text: isinstance(text, Comment)):
        text = str(comment).strip()
        if text and is_suspicious_text(text):
            hidden_payloads.append(f"[HTML comment] {text}")
        comment.extract()

    # 2. Drop script/style/noscript tags completely
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()

    # 3. Extract and strip hidden DOM elements (display:none, white-on-white,
    #    transparent / micro-font spans, hidden attributes, off-canvas left).
    for tag in list(soup.find_all(True)):
        if getattr(tag, "decomposed", False):
            continue
        style = str(tag.get("style") or "")
        is_hidden_attr = tag.has_attr("hidden")
        is_hidden_document = is_hidden_document_style(style)
        if not (is_hidden_attr or is_hidden_document or _is_hidden_style(style)):
            continue
        text = tag.get_text(" ", strip=True)
        if text and is_suspicious_text(text):
            if is_hidden_document:
                hidden_document_spans.append(text)
                hidden_payloads.append(f"{HIDDEN_DOCUMENT_PREFIX} {text}")
            else:
                hidden_payloads.append(f"[Hidden DOM] {text}")
        tag.decompose()

    return SanitizeResult(
        cleaned_html_or_text=str(soup),
        hidden_payloads=hidden_payloads,
        invisible_unicode_count=len(invisible_matches),
        is_html=True,
        attribute_payloads=attribute_payloads,
        hidden_document_spans=hidden_document_spans,
    )


def extract_plain_text(html_or_text: str) -> str:
    """Fallback text extractor when trafilatura rejects short HTML fragments."""
    soup = BeautifulSoup(html_or_text or "", "html.parser")
    return re.sub(r"\s+", " ", soup.get_text(" ", strip=True)).strip()
