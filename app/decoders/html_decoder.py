"""HTML entity decoder for CryptoHunter."""

import html


def decode_html(value: str) -> str:
    """Decode HTML character references (e.g. &#67;&#84;&#70; or &quot;)."""
    if not value:
        raise ValueError("Input cannot be empty.")
    return html.unescape(value)
