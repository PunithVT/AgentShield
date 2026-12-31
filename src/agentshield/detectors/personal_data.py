"""Personal data with a recognisable format. Names and addresses are not detected."""

import re
from collections.abc import Callable


def _digits(text: str) -> list[int]:
    return [int(char) for char in text if char in "0123456789"]


def _is_card(text: str) -> bool:
    digits = _digits(text)
    start = int("".join(map(str, digits[:4])))
    lengths = (
        (13, 16, 19) if digits[0] == 4  # Visa
        else (16,) if 5100 <= start <= 5599 or 2221 <= start <= 2720  # Mastercard
        else (15,) if start // 100 in (34, 37)  # American Express
        else (16, 19) if start // 100 in (35, 60, 62, 64, 65, 81, 82)  # JCB, Discover, RuPay
        else ()
    )  # fmt: skip
    if len(digits) not in lengths:
        return False
    doubled = [sum(divmod(digit * 2, 10)) for digit in digits[-2::-2]]
    return (sum(digits[-1::-2]) + sum(doubled)) % 10 == 0


_IBAN_LENGTHS = {
    "AE": 23, "AT": 20, "BE": 16, "BG": 22, "CH": 21, "CY": 28, "CZ": 24, "DE": 22, "DK": 18,
    "EE": 20, "ES": 24, "FI": 18, "FR": 27, "GB": 22, "GR": 27, "HR": 21, "HU": 28, "IE": 22,
    "IL": 23, "IS": 26, "IT": 27, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "MC": 27, "MT": 31,
    "NL": 18, "NO": 15, "PL": 28, "PT": 25, "RO": 24, "SA": 24, "SE": 24, "SI": 19, "SK": 24,
    "TR": 26,
}  # fmt: skip


def _is_iban(text: str) -> bool:
    iban = text.replace(" ", "")
    if len(iban) != _IBAN_LENGTHS.get(iban[:2]):
        return False
    return int("".join(str(int(char, 36)) for char in iban[4:] + iban[:4])) % 97 == 1


_VERHOEFF_NEXT = (1, 5, 7, 6, 2, 8, 3, 0, 9, 4)


def _is_aadhaar(text: str) -> bool:
    """Check the Verhoeff digit."""
    check = 0
    for position, digit in enumerate(reversed(_digits(text))):
        for _ in range(position % 8):
            digit = _VERHOEFF_NEXT[digit]
        check = _dihedral(check, digit)
    return check == 0


def _dihedral(a: int, b: int) -> int:
    """Multiply in the symmetry group of a pentagon, which Verhoeff's method uses."""
    if a < 5:
        return (a + b) % 5 if b < 5 else 5 + (a + b) % 5
    return 5 + (a - b) % 5 if b < 5 else (a - b) % 5


def _always(_: str) -> bool:
    return True


# An IBAN can be followed by another capitalised word, so its length is tried per country.
_IBAN = "|".join(
    rf"{country}[0-9]{{2}}(?: ?[A-Z0-9]){{{length - 4}}}"
    for country, length in _IBAN_LENGTHS.items()
)
PERSONAL_DATA: dict[str, tuple[re.Pattern[str], Callable[[str], bool]]] = {
    "payment_card": (
        re.compile(r"(?<![0-9A-Za-z.-])[2-8][0-9]{3}(?:[ -]?[0-9]){9,15}(?![0-9A-Za-z])"),
        _is_card,
    ),
    "iban": (re.compile(rf"(?<![A-Za-z0-9])(?:{_IBAN})(?![A-Za-z0-9])"), _is_iban),
    "us_ssn": (
        re.compile(
            r"(?<![0-9A-Za-z-])(?!000|666|9)[0-9]{3}-(?!00)[0-9]{2}-(?!0000)[0-9]{4}(?![0-9A-Za-z-])"
        ),
        _always,
    ),
    # Only when grouped: any 12-digit number has a 1 in 10 chance of a valid check digit.
    "aadhaar": (
        re.compile(
            r"(?<![0-9A-Za-z-])(?<![0-9] )[2-9][0-9]{3}([ -])[0-9]{4}\1[0-9]{4}"
            r"(?![0-9A-Za-z])(?![ -][0-9])"
        ),
        _is_aadhaar,
    ),
    "india_pan": (
        re.compile(r"(?<![A-Za-z0-9])[A-Z]{3}[ABCFGHJLPT][A-Z][0-9]{4}[A-Z](?![A-Za-z0-9])"),
        _always,
    ),
    "email": (
        re.compile(
            r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}"
            r"(?:\.[A-Za-z0-9-]{1,63}){1,8}(?![A-Za-z0-9])"
        ),
        _always,
    ),
    "phone": (
        re.compile(r"(?<![0-9A-Za-z+])\+[1-9](?:[ ().-]{0,2}[0-9]){7,14}(?![0-9A-Za-z])"),
        _always,
    ),
}
