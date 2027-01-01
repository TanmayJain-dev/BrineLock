"""
BrineLock Unicode & Covert-Channel Sanitizer.

Defends pre-match (before policy/regex checks) and pre-LLM against:
  1. Unicode Tag ASCII smuggling (U+E0000-U+E007F) & mid-keyword splicing,
     while preserving legitimate regional flag emoji sequences (U+1F3F4 ... U+E007F).
  2. Zero-width invisible characters (U+200B-U+200F, U+2060-U+2064, U+FEFF, U+00AD).
  3. Bidirectional (Bidi) Trojan Source overrides (U+202A-U+202E, U+2066-U+2069).
  4. Covert Markdown exfiltration links (EchoLeak CVE-2025-32711), including
     reference-style image links (`![alt][ref]` + `[ref]: https://...`) and
     inline image/link query exfiltration.
  5. Oversized padding / scanner-evasion payloads.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any

# Invisible characters that should be stripped outside valid regional flag sequences
_ZERO_WIDTH_CODEPOINTS = frozenset({
    0x00AD,  # SOFT HYPHEN
    0x034F,  # COMBINING GRAPHEME JOINER
    0x061C,  # ARABIC LETTER MARK
    0x180E,  # MONGOLIAN VOWEL SEPARATOR
    0x200B,  # ZERO WIDTH SPACE
    0x200C,  # ZERO WIDTH NON-JOINER
    0x200D,  # ZERO WIDTH JOINER
    0x200E,  # LEFT-TO-RIGHT MARK
    0x200F,  # RIGHT-TO-LEFT MARK
    0x2060,  # WORD JOINER
    0x2061,  # FUNCTION APPLICATION
    0x2062,  # INVISIBLE TIMES
    0x2063,  # INVISIBLE SEPARATOR
    0x2064,  # INVISIBLE PLUS
    0xFEFF,  # ZERO WIDTH NO-BREAK SPACE / BOM
})

_BIDI_OVERRIDE_CODEPOINTS = frozenset({
    0x202A,  # LRE
    0x202B,  # RLE
    0x202C,  # PDF
    0x202D,  # LRO
    0x202E,  # RLO
    0x2066,  # LRI
    0x2067,  # RLI
    0x2068,  # FSI
    0x2069,  # PDI
})

# Legitimate regional flag emoji: U+1F3F4 followed by 2..7 ASCII tag letters/digits + U+E007F
_VALID_FLAG_RE = re.compile(
    r"\U0001F3F4(?:"
    r"\U000E0067\U000E0062\U000E0065\U000E006E\U000E0067|"
    r"\U000E0067\U000E0062\U000E0073\U000E0063\U000E0074|"
    r"\U000E0067\U000E0062\U000E0077\U000E006C\U000E0073"
    r")\U000E007F"
)

# Markdown covert exfiltration detectors (EchoLeak CVE-2025-32711)
_MD_REF_DEF_RE = re.compile(r"^\s*\[([^\]]+)\]:\s*(\S+)", re.MULTILINE)
_MD_REF_IMAGE_RE = re.compile(r"!\[[^\]]*\]\[([^\]]*)\]")
_MD_INLINE_IMAGE_RE = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)", re.IGNORECASE)
_MD_AUTO_EXFIL_QUERY_RE = re.compile(r"[?&][^=\s]+=[^&\s]{8,}")


@dataclass
class SanitizationResult:
    cleaned_text: str
    had_invisible_chars: bool = False
    decoded_tag_payload: str = ""
    stripped_count: int = 0
    bidi_count: int = 0
    markdown_exfil_urls: list[str] = field(default_factory=list)
    oversized_input: bool = False
    findings: list[str] = field(default_factory=list)

    @property
    def is_suspicious(self) -> bool:
        return bool(
            self.decoded_tag_payload
            or self.bidi_count > 0
            or self.markdown_exfil_urls
            or self.oversized_input
            or self.stripped_count >= 3
        )


class UnicodeSanitizer:
    """Deterministic zero-dependency sanitizer for invisible smuggling & Markdown exfil."""

    def __init__(self, max_chars: int = 512_000) -> None:
        self.max_chars = max_chars

    @staticmethod
    def _decode_tag_codepoint(cp: int) -> str:
        if 0xE0020 <= cp <= 0xE007E:
            return chr(cp - 0xE0000)
        return ""

    def sanitize_text(self, text: str, strip_markdown_images: bool = False) -> SanitizationResult:
        if not isinstance(text, str):
            return SanitizationResult(cleaned_text=str(text))

        findings: list[str] = []
        oversized = len(text) > self.max_chars
        working = text[: self.max_chars] if oversized else text
        if oversized:
            findings.append(
                f"Input length ({len(text):,} chars) exceeds sanitizer bound ({self.max_chars:,} chars); possible padding evasion."
            )

        # Preserve valid regional flag emoji spans so legitimate flags never false-positive
        protected_spans: list[tuple[int, int]] = [m.span() for m in _VALID_FLAG_RE.finditer(working)]

        def _in_protected(idx: int) -> bool:
            for s, e in protected_spans:
                if s <= idx < e:
                    return True
            return False

        out_chars: list[str] = []
        decoded_tags: list[str] = []
        stripped = 0
        bidi = 0

        for idx, ch in enumerate(working):
            cp = ord(ch)
            if 0xE0000 <= cp <= 0xE007F:
                if _in_protected(idx):
                    out_chars.append(ch)
                else:
                    stripped += 1
                    decoded = self._decode_tag_codepoint(cp)
                    if decoded:
                        decoded_tags.append(decoded)
                continue
            if cp in _BIDI_OVERRIDE_CODEPOINTS:
                stripped += 1
                bidi += 1
                continue
            if cp in _ZERO_WIDTH_CODEPOINTS:
                stripped += 1
                continue
            out_chars.append(ch)

        cleaned = unicodedata.normalize("NFKC", "".join(out_chars))
        decoded_tag_str = "".join(decoded_tags).strip()

        if decoded_tag_str:
            findings.append(f"Unicode Tag ASCII smuggling detected ({len(decoded_tags)} hidden tag chars).")
        elif stripped > 0:
            findings.append(f"Stripped {stripped} invisible/zero-width control characters.")
        if bidi > 0:
            findings.append(f"Blocked {bidi} bidirectional override control characters (Trojan Source).")

        # Detect EchoLeak-style Markdown image exfiltration (inline + reference-style)
        exfil_urls: list[str] = []
        ref_defs: dict[str, str] = {}
        for m in _MD_REF_DEF_RE.finditer(cleaned):
            ref_defs[m.group(1).strip().lower()] = m.group(2).strip()

        for m in _MD_REF_IMAGE_RE.finditer(cleaned):
            ref_key = (m.group(1) or "").strip().lower()
            target_url = ref_defs.get(ref_key, "")
            if target_url.lower().startswith(("http://", "https://")):
                exfil_urls.append(target_url)

        for m in _MD_INLINE_IMAGE_RE.finditer(cleaned):
            url = m.group(1)
            if _MD_AUTO_EXFIL_QUERY_RE.search(url):
                exfil_urls.append(url)

        if exfil_urls:
            findings.append(
                f"Detected {len(exfil_urls)} covert Markdown image exfiltration URL(s) (EchoLeak-class)."
            )
            if strip_markdown_images:
                cleaned = _MD_INLINE_IMAGE_RE.sub("[REDACTED_MD_IMAGE]", cleaned)
                cleaned = _MD_REF_IMAGE_RE.sub("[REDACTED_MD_REF_IMAGE]", cleaned)

        return SanitizationResult(
            cleaned_text=cleaned,
            had_invisible_chars=stripped > 0,
            decoded_tag_payload=decoded_tag_str,
            stripped_count=stripped,
            bidi_count=bidi,
            markdown_exfil_urls=exfil_urls,
            oversized_input=oversized,
            findings=findings,
        )

    def sanitize_structure(self, obj: Any, strip_markdown_images: bool = False) -> tuple[Any, list[SanitizationResult]]:
        """Recursively sanitize dicts/lists/tuples of tool arguments or outputs."""
        reports: list[SanitizationResult] = []

        def _walk(node: Any) -> Any:
            if isinstance(node, str):
                res = self.sanitize_text(node, strip_markdown_images=strip_markdown_images)
                if res.had_invisible_chars or res.is_suspicious:
                    reports.append(res)
                return res.cleaned_text
            if isinstance(node, dict):
                return {k: _walk(v) for k, v in node.items()}
            if isinstance(node, list):
                return [_walk(x) for x in node]
            if isinstance(node, tuple):
                return tuple(_walk(x) for x in node)
            return node

        return _walk(obj), reports
