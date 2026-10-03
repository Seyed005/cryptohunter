from app.decoders.ascii_decoder import decode_ascii
from app.decoders.base32_decoder import decode_base32
from app.decoders.base64_decoder import decode_base64
from app.decoders.binary_decoder import decode_binary
from app.decoders.decimal_decoder import decode_decimal
from app.decoders.hex_decoder import decode_hex
from app.decoders.morse_decoder import decode_morse
from app.decoders.octal_decoder import decode_octal
from app.decoders.url_decoder import decode_url


DECODERS = {
    "ascii": decode_ascii,
    "base32": decode_base32,
    "base64": decode_base64,
    "binary": decode_binary,
    "decimal": decode_decimal,
    "hex": decode_hex,
    "morse": decode_morse,
    "octal": decode_octal,
    "url": decode_url,
}


def decode_with(name: str, value: str) -> str:
    if name not in DECODERS:
        raise ValueError(f"Unknown decoder: {name}")

    if not value:
        raise ValueError("Input cannot be empty.")

    return DECODERS[name](value)
