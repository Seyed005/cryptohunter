def caesar(text: str, shift: int) -> str:
    """
    Encrypt or decrypt text using a Caesar cipher.

    Positive shift  -> encryption
    Negative shift  -> decryption
    """

    if not text:
        raise ValueError("Input cannot be empty.")

    if not isinstance(shift, int):
        raise TypeError("Shift must be an integer.")

    result = []

    for char in text:
        if "A" <= char <= "Z":
            shifted = (ord(char) - ord("A") + shift) % 26
            result.append(chr(ord("A") + shifted))

        elif "a" <= char <= "z":
            shifted = (ord(char) - ord("a") + shift) % 26
            result.append(chr(ord("a") + shifted))

        else:
            result.append(char)

    return "".join(result)
