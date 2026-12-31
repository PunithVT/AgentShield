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
        else (14,) if 3000 <= start <= 3059 or start // 100 in (36, 38, 39)  # Diners Club
        else (16, 19) if start // 100 in (35, 60, 62, 64, 65, 81, 82)  # JCB, Discover, RuPay
        else (16, 19) if start in (5018, 5020, 5038, 6304, 6759, 6761, 6762, 6763)  # Maestro
        else ()
    )  # fmt: skip
    if len(digits) not in lengths:
        return False
    doubled = [sum(divmod(digit * 2, 10)) for digit in digits[-2::-2]]
    return (sum(digits[-1::-2]) + sum(doubled)) % 10 == 0


_IBAN_LENGTHS = {
    entry[:2]: int(entry[2:])
    for entry in (
        "AD24 AE23 AL28 AT20 AZ28 BA20 BE16 BG22 BH22 BR29 BY28 CH21 CR22 CY28 CZ24 DE22 "
        "DK18 DO28 EE20 EG29 ES24 FI18 FO18 FR27 GB22 GE22 GI23 GL18 GR27 GT28 HR21 HU28 "
        "IE22 IL23 IQ23 IS26 IT27 JO30 KW30 KZ20 LB28 LC32 LI21 LT20 LU20 LV21 LY25 MC27 "
        "MD24 ME22 MK19 MR27 MT31 MU30 NL18 NO15 PK24 PL28 PS29 PT25 QA29 RO24 RS22 SA24 "
        "SC31 SE24 SI19 SK24 SM27 ST25 SV28 TN24 TR26 UA29 VA22 VG24 XK20"
    ).split()
}


def _is_iban(text: str) -> bool:
    iban = re.sub("[ -]", "", text).upper()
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
    rf"{country}[0-9]{{2}}(?:[ -]?[A-Z0-9]){{{length - 4}}}"
    for country, length in _IBAN_LENGTHS.items()
)
# The group "value" is the finding. Cards are found inside a look-ahead, so that a number
# in front, such as a year, does not hide one.
PERSONAL_DATA: dict[str, tuple[re.Pattern[str], Callable[[str], bool]]] = {
    "payment_card": (
        re.compile(
            r"(?<![0-9A-Za-z.])(?<![0-9]-)(?=(?P<value>"
            r"[2-8][0-9]{3}([ -])[0-9]{4}\2[0-9]{4}\2[0-9]{4}"
            r"|3[0-9]{3}([ -])[0-9]{6}\3[0-9]{4,5}"
            r"|[2-8][0-9]{12,18})(?![0-9A-Za-z]))"
        ),
        _is_card,
    ),
    "iban": (
        re.compile(rf"(?<![A-Za-z0-9])(?P<value>{_IBAN})(?![A-Za-z0-9])", re.IGNORECASE),
        _is_iban,
    ),
    "us_ssn": (
        re.compile(
            r"(?<![0-9A-Za-z-])(?P<value>(?!000|666|9)[0-9]{3}-(?!00)[0-9]{2}-(?!0000)[0-9]{4})"
            r"(?![0-9A-Za-z-])"
        ),
        _always,
    ),
    # Only when grouped: any 12-digit number has a 1 in 10 chance of a valid check digit.
    # A fourth group of four digits would make it a card number.
    "aadhaar": (
        re.compile(
            r"(?<![0-9A-Za-z-])(?<![0-9]{4} )(?P<value>[2-9][0-9]{3}([ -])[0-9]{4}\2[0-9]{4})"
            r"(?![0-9A-Za-z])(?![ -][0-9]{4}(?![0-9]))"
        ),
        _is_aadhaar,
    ),
    "india_pan": (
        re.compile(
            r"(?<![A-Za-z0-9])(?P<value>[A-Z]{3}[ABCFGHJLPT][A-Z][0-9]{4}[A-Z])(?![A-Za-z0-9])"
        ),
        _always,
    ),
    "email": (
        re.compile(
            r"(?<![A-Za-z0-9._%+-])(?P<value>[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}"
            r"(?:\.[A-Za-z0-9-]{1,63}){1,8})(?![A-Za-z0-9])"
        ),
        _always,
    ),
    "phone": (
        re.compile(
            r"(?<![0-9A-Za-z+])(?P<value>\+[1-9](?:[ ().-]{0,2}[0-9]){7,14})(?![0-9A-Za-z])"
        ),
        _always,
    ),
}
