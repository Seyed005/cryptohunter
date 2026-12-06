"""HTML entity detection logic for CryptoHunter."""

import html
import re

_HTML_ENTITY_RE = re.compile(r"&(?:#\d+|#x[0-9A-Fa-f]+|[A-Za-z][A-Za-z0-9]+);")


def detect_html(value: str) -> bool:
    """Return True if value contains HTML entities that change when unescaped."""
    if not value or not _HTML_ENTITY_RE.search(value):
        return False
    return html.unescape(value) != value
