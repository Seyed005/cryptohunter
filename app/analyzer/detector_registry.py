from app.detector.ascii_detector import detect_ascii
from app.detector.base32_detector import detect_base32
from app.detector.base64_detector import detect_base64
from app.detector.binary_detector import detect_binary
from app.detector.decimal_detector import detect_decimal
from app.detector.hex_detector import detect_hex
from app.detector.morse_detector import detect_morse
from app.detector.octal_detector import detect_octal
from app.detector.url_detector import detect_url


DETECTORS = {
    "ascii": detect_ascii,
    "base32": detect_base32,
    "base64": detect_base64,
    "binary": detect_binary,
    "decimal": detect_decimal,
    "hex": detect_hex,
    "morse": detect_morse,
    "octal": detect_octal,
    "url": detect_url,
}


def detect_encodings(value: str) -> list[str]:
    if not value:
        return []

    matches = []

    for name, detector in DETECTORS.items():
        try:
            if detector(value):
                matches.append(name)
        except (TypeError, ValueError):
            continue

    return matches
