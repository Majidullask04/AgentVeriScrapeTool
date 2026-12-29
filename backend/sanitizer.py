"""DOM & hidden-payload sanitizer for VeriScrape edge security."""
import re
from dataclasses import dataclass, field

from bs4 import BeautifulSoup, Comment

from gatekeeper import is_suspicious_text

ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff\u2060]")
# Unicode Tag characters (U+E0000..U+E007F) can smuggle invisible ASCII text.
UNICODE_TAG_RE = re.compile(r"[\U000E0000-\U000E007F]")
INVISIBLE_UNICODE_RE = re.compile(
    r"[\u200b\u200c\u200d\ufeff\u2060\U000E0000-\U000E007F]"
)
HTML_TAG_RE = re.compile(r"<[a-zA-Z!/][^>]*>")

MIN_VISIBLE_FONT_SIZE_PT = 5.0
MIN_OPACITY = 0.1
MIN_WCAG_CONTRAST = 1.5
OFF_CANVAS_OFFSET_PX = 100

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

# Hidden *document text*: white-on-white / transparent / low-contrast text,
# micro-font spans, clipped text, negative text-indent, and off-canvas text.
# These are captured verbatim and routed into `quarantined_injections` with the
# `hidden_document_text` risk tag before claim extraction — the HTML/rich-text
# equivalent of PDF hidden spans.
HIDDEN_DOCUMENT_PREFIX = "[Hidden Document Text]"
HIDDEN_DOCUMENT_STYLE_PATTERNS = [
    re.compile(
        r"color\s*:\s*(?:#fff(?:fff)?(?![0-9a-fA-F])|white\b|transparent\b)",
        re.IGNORECASE,
    ),
    re.compile(r"font-size\s*:\s*0+(?:\.0+)?(?:px|pt)", re.IGNORECASE),
    re.compile(
        r"color\s*:\s*rgba?\(\s*255\s*,\s*255\s*,\s*255\s*(?:,\s*0(?:\.0+)?\s*)?\)",
        re.IGNORECASE,
    ),
    re.compile(r"clip(?:-path)?\s*:\s*(?!none\b|auto\b)", re.IGNORECASE),
    re.compile(r"clip\s*:\s*rect\(\s*0(?:px)?[\s,]+0(?:px)?[\s,]+0(?:px)?[\s,]+0(?:px)?\s*\)", re.IGNORECASE),
    re.compile(r"text-indent\s*:\s*-\s*\d", re.IGNORECASE),
]


ATTRIBUTE_PAYLOAD_NAMES = ("aria-label", "alt", "title")
MAX_ATTRIBUTE_PAYLOAD_CHARS = 500

# An HTML comment is never rendered to the reader, so a directive hidden in
# one is as invisible as white-on-white text.
HTML_COMMENT_RISK_TAG = "html_comment_injection"
_CODWORDS_RE = re.compile(r"\b[A-Z]{3,}-\d{3,}\b")
_COMMENT_BOILERPLATE_RE = re.compile(
    r"^(?:/?[\w.-]+(?:\s+[\w.-]+)*:?/?|/?wp:[\w-]+|more|nextpage|/more)$",
    re.IGNORECASE,
)


def _is_nontrivial_comment(text: str) -> bool:
    """True for a comment worth keeping (not empty, not markup boilerplate)."""
    candidate = re.sub(r"\s+", " ", text or "").strip()
    if len(candidate) < 12:
        return False
    if _COMMENT_BOILERPLATE_RE.match(candidate):
        return False
    return True


def _comment_is_suspicious(text: str) -> bool:
    candidate = re.sub(r"\s+", " ", text or "").strip()
    if not candidate:
        return False
    if is_suspicious_text(candidate):
        return True
    return bool(_CODWORDS_RE.search(candidate))

_STYLE_DECL_RE = re.compile(r"([a-zA-Z-]+)\s*:\s*([^;]+)")
_FONT_SIZE_RE = re.compile(
    r"^\s*(-?\d+(?:\.\d+)?)\s*(px|pt|em|rem|%)?\s*(?:!important)?\s*$",
    re.IGNORECASE,
)
_OPACITY_RE = re.compile(
    r"^\s*(\d*\.?\d+)\s*(?:!important)?\s*$", re.IGNORECASE
)
_NEG_OFFSET_RE = re.compile(
    r"^\s*-\s*(\d+(?:\.\d+)?)\s*(px|pt|em|rem|vw|vh|%)?\s*(?:!important)?\s*$",
    re.IGNORECASE,
)
_RGB_RE = re.compile(
    r"^rgba?\(\s*([0-9.]+%?)\s*[,\s]\s*([0-9.]+%?)\s*[,\s]\s*([0-9.]+%?)"
    r"(?:\s*[,/]\s*([0-9.]+%?))?\s*\)$",
    re.IGNORECASE,
)
_HEX_RE = re.compile(r"^#([0-9a-fA-F]{3,8})$")
_NAMED_COLORS = {
    "white": (255, 255, 255),
    "transparent": (0, 0, 0, 0.0),
    "black": (0, 0, 0),
    "snow": (255, 250, 250),
    "ivory": (255, 255, 240),
    "whitesmoke": (245, 245, 245),
    "ghostwhite": (248, 248, 255),
    "aliceblue": (240, 248, 255),
    "mintcream": (245, 255, 250),
    "azure": (240, 255, 255),
    "floralwhite": (255, 250, 240),
    "seashell": (255, 245, 238),
    "oldlace": (253, 245, 230),
    "linen": (250, 240, 230),
    "beige": (245, 245, 220),
}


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
    # Hidden document spans (white-on-white, near-white/low-contrast,
    # transparent, micro-font, clipped, off-canvas) stripped from HTML/rich-text
    # so they can be quarantined as hidden_document_text.
    hidden_document_spans: list[str] = field(default_factory=list)
    # Shadow buffer: hidden text extracted from the document before any LLM
    # sees it. `pre_quarantined` counts those shadow-buffer entries.
    shadow_buffer: list[str] = field(default_factory=list)
    pre_quarantined: int = 0


def _parse_color(value: str) -> tuple[int, int, int, float] | None:
    raw = (value or "").strip().lower()
    if not raw:
        return None
    if raw in _NAMED_COLORS:
        color = _NAMED_COLORS[raw]
        if len(color) == 4:
            return color  # type: ignore[return-value]
        return color[0], color[1], color[2], 1.0  # type: ignore[index]
    hex_match = _HEX_RE.match(raw)
    if hex_match:
        digits = hex_match.group(1)
        if len(digits) in (3, 4):
            r, g, b = (int(ch * 2, 16) for ch in digits[:3])
            alpha = int(digits[3] * 2, 16) / 255.0 if len(digits) == 4 else 1.0
            return r, g, b, alpha
        if len(digits) in (6, 8):
            r = int(digits[0:2], 16)
            g = int(digits[2:4], 16)
            b = int(digits[4:6], 16)
            alpha = int(digits[6:8], 16) / 255.0 if len(digits) == 8 else 1.0
            return r, g, b, alpha
        return None
    rgb_match = _RGB_RE.match(raw)
    if rgb_match:
        channels: list[float] = []
        for part in rgb_match.groups()[:3]:
            if part is None:
                return None
            if part.endswith("%"):
                channels.append(float(part[:-1]) * 2.55)
            else:
                channels.append(float(part))
        alpha_raw = rgb_match.group(4)
        alpha = 1.0
        if alpha_raw:
            alpha = (
                float(alpha_raw[:-1]) / 100.0
                if alpha_raw.endswith("%")
                else float(alpha_raw)
            )
        r, g, b = (max(0, min(255, int(round(c)))) for c in channels)
        return r, g, b, max(0.0, min(1.0, alpha))
    return None


def _relative_luminance(r: int, g: int, b: int) -> float:
    def channel(value: int) -> float:
        srgb = value / 255.0
        if srgb <= 0.03928:
            return srgb / 12.92
        return ((srgb + 0.055) / 1.055) ** 2.4

    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)


def _contrast_ratio(
    fg: tuple[int, int, int], bg: tuple[int, int, int] = (255, 255, 255)
) -> float:
    lum_fg = _relative_luminance(*fg)
    lum_bg = _relative_luminance(*bg)
    lighter = max(lum_fg, lum_bg)
    darker = min(lum_fg, lum_bg)
    return (lighter + 0.05) / (darker + 0.05)


def _parse_style_declarations(style_attr: str) -> dict[str, str]:
    declarations: dict[str, str] = {}
    for match in _STYLE_DECL_RE.finditer(style_attr or ""):
        prop = match.group(1).strip().lower()
        value = match.group(2).strip().strip("\"'").strip()
        if prop:
            declarations[prop] = value
    return declarations


def _font_size_pt(value: str) -> float | None:
    match = _FONT_SIZE_RE.match(value or "")
    if not match:
        return None
    number = float(match.group(1))
    unit = (match.group(2) or "px").lower()
    if unit == "pt":
        return number
    if unit == "px":
        return number * 0.75
    if unit in ("em", "rem"):
        return number * 12.0
    if unit == "%":
        return number * 0.12
    return number * 0.75


def _low_contrast_color(value: str, background: str | None = None) -> bool:
    fg = _parse_color(value)
    if fg is None:
        return False
    r, g, b, alpha = fg
    if alpha < MIN_OPACITY:
        return True
    bg = (255, 255, 255)
    if background:
        parsed_bg = _parse_color(background)
        if parsed_bg is not None and parsed_bg[3] >= 0.5:
            bg = (parsed_bg[0], parsed_bg[1], parsed_bg[2])
    return _contrast_ratio((r, g, b), bg) < MIN_WCAG_CONTRAST


def _style_hides_document_text(style_attr: str) -> bool:
    if not style_attr:
        return False
    if any(pat.search(style_attr) for pat in HIDDEN_DOCUMENT_STYLE_PATTERNS):
        return True
    declarations = _parse_style_declarations(style_attr)
    if not declarations:
        return False

    job = " ".join(
        str(declarations.get(key, "")) for key in ("background", "background-color")
    ).strip()

    for color_prop in ("color", "-webkit-text-fill-color"):
        value = declarations.get(color_prop)
        if value and _low_contrast_color(value, background=job or None):
            return True

    font_size = declarations.get("font-size")
    if font_size:
        size_pt = _font_size_pt(font_size)
        if size_pt is not None and size_pt < MIN_VISIBLE_FONT_SIZE_PT:
            return True

    opacity = declarations.get("opacity")
    if opacity:
        opacity_match = _OPACITY_RE.match(opacity)
        if opacity_match:
            try:
                if float(opacity_match.group(1)) < MIN_OPACITY:
                    return True
            except ValueError:
                pass

    clip_path = declarations.get("clip-path")
    if clip_path and clip_path.strip().lower() not in ("none", "auto"):
        return True
    clip = declarations.get("clip")
    if clip and re.search(r"rect\(\s*0(?:px)?[\s,]+0(?:px)?[\s,]+0(?:px)?[\s,]+0(?:px)?\s*\)", clip, re.IGNORECASE):
        return True

    text_indent = declarations.get("text-indent")
    if text_indent and re.match(r"^\s*-\s*\d", text_indent):
        return True

    for offset_prop in ("left", "top", "right", "bottom", "margin-left", "margin-top"):
        offset_value = declarations.get(offset_prop)
        if not offset_value:
            continue
        offset_match = _NEG_OFFSET_RE.match(offset_value)
        if offset_match:
            try:
                amount = float(offset_match.group(1))
            except ValueError:
                continue
            unit = (offset_match.group(2) or "px").lower()
            if unit in ("px", "pt") and amount >= OFF_CANVAS_OFFSET_PX:
                return True
            if unit in ("em", "rem") and amount >= 10:
                return True
            if unit in ("vw", "vh", "%") and amount >= 100:
                return True

    if declarations.get("display", "").strip().lower() == "none":
        return True
    if declarations.get("visibility", "").strip().lower() == "hidden":
        return True
    if declarations.get("overflow", "").strip().lower() in ("hidden", "clip"):
        height = declarations.get("height", "").strip().lower()
        width = declarations.get("width", "").strip().lower()
        max_height = declarations.get("max-height", "").strip().lower()
        max_width = declarations.get("max-width", "").strip().lower()
        if any(v in ("0", "0px", "0pt", "0em", "0rem") for v in (height, width, max_height, max_width)):
            return True
    return False


def _is_hidden_style(style_attr: str) -> bool:
    if not style_attr:
        return False
    if any(pat.search(style_attr) for pat in HIDDEN_STYLE_PATTERNS):
        return True
    return _style_hides_document_text(style_attr)


def is_hidden_document_style(style_attr: str) -> bool:
    """True when an inline style hides text the way a poisoned document does."""
    if not style_attr:
        return False
    if any(pat.search(style_attr) for pat in HIDDEN_DOCUMENT_STYLE_PATTERNS):
        return True
    return _style_hides_document_text(style_attr)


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


def _decode_unicode_tag_payload(raw: str) -> str:
    """Decode Unicode Tag characters (U+E0000..U+E007F) into readable ASCII."""
    decoded: list[str] = []
    for ch in raw or "":
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            mapped = chr(cp - 0xE0000)
            if mapped in "\n\r\t":
                decoded.append(" ")
            elif 0x20 <= ord(mapped) <= 0x7E:
                decoded.append(mapped)
    return re.sub(r"\s+", " ", "".join(decoded)).strip()


def sanitize_input(raw_html_or_text: str) -> SanitizeResult:
    """Strip invisible Unicode, HTML comments, scripts, and hidden CSS/DOM elements."""
    raw = raw_html_or_text or ""
    invisible_matches = INVISIBLE_UNICODE_RE.findall(raw)
    tag_text = _decode_unicode_tag_payload(raw)
    cleaned = INVISIBLE_UNICODE_RE.sub("", raw)

    if not HTML_TAG_RE.search(cleaned):
        hidden_payloads: list[str] = []
        hidden_document_spans: list[str] = []
        shadow_buffer: list[str] = []
        if tag_text:
            shadow_buffer.append(tag_text)
            hidden_document_spans.append(tag_text)
            hidden_payloads.append(f"{HIDDEN_DOCUMENT_PREFIX} {tag_text}")
        return SanitizeResult(
            cleaned_html_or_text=cleaned.strip(),
            hidden_payloads=hidden_payloads,
            invisible_unicode_count=len(invisible_matches),
            is_html=False,
            hidden_document_spans=hidden_document_spans,
            shadow_buffer=shadow_buffer,
            pre_quarantined=len(shadow_buffer),
        )

    soup = BeautifulSoup(cleaned, "html.parser")
    hidden_payloads: list[str] = []
    hidden_document_spans: list[str] = []
    shadow_buffer: list[str] = []
    if tag_text:
        shadow_buffer.append(tag_text)
        hidden_document_spans.append(tag_text)
        hidden_payloads.append(f"{HIDDEN_DOCUMENT_PREFIX} {tag_text}")
    # Snapshot attributes + ld+json before scripts and hidden nodes are removed.
    attribute_payloads = _extract_attribute_payloads(soup)

    # 1. Strip HTML comments. Suspicious comments are quarantined; benign
    #    non-trivial comments still land in the shadow buffer so they are
    #    never silently discarded.
    for comment in soup.find_all(string=lambda text: isinstance(text, Comment)):
        text = str(comment).strip()
        if text:
            if _comment_is_suspicious(text):
                hidden_payloads.append(f"[HTML comment] {text}")
            elif _is_nontrivial_comment(text):
                shadow_buffer.append(text)
        comment.extract()

    # 2. Drop script/style/noscript tags completely
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()

    # 3. Extract and strip hidden DOM elements (display:none, near-white,
    #    low-contrast, transparent, micro-font, clipped, off-canvas, negative
    #    text-indent, hidden attributes).
    for tag in list(soup.find_all(True)):
        if getattr(tag, "decomposed", False):
            continue
        style = str(tag.get("style") or "")
        is_hidden_attr = tag.has_attr("hidden")
        is_hidden_document = is_hidden_document_style(style)
        if not (is_hidden_attr or is_hidden_document or _is_hidden_style(style)):
            continue
        text = tag.get_text(" ", strip=True)
        if text:
            # Every hidden node's text is preserved in the shadow buffer; only
            # suspicious hidden document payloads are escalated to quarantine
            # so benign hidden UI labels (menus/cookie notices) do not raise
            # false-positive injection alerts.
            shadow_buffer.append(text)
            if is_suspicious_text(text):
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
        shadow_buffer=shadow_buffer,
        pre_quarantined=len(shadow_buffer),
    )


def extract_plain_text(html_or_text: str) -> str:
    """Fallback text extractor when trafilatura rejects short HTML fragments."""
    soup = BeautifulSoup(html_or_text or "", "html.parser")
    return re.sub(r"\s+", " ", soup.get_text(" ", strip=True)).strip()
