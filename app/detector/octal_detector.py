from app.decoders.octal_decoder import is_octal


def detect_octal(value: str) -> bool:
    return is_octal(value)
