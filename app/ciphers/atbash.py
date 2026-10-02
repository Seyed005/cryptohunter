def atbash(text: str) -> str:
    """
    Encode or decode text using the Atbash cipher.

    Atbash maps each alphabetic character to its
    corresponding character in the reversed alphabet.
    """

    if not text:
        raise ValueError("Input cannot be empty.")

    result = []

    for char in text:
        if "A" <= char <= "Z":
            shifted = ord("Z") - (ord(char) - ord("A"))
            result.append(chr(shifted))

        elif "a" <= char <= "z":
            shifted = ord("z") - (ord(char) - ord("a"))
            result.append(chr(shifted))

        else:
            result.append(char)

    return "".join(result)
