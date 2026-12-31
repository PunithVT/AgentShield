"""Patterns for credentials. Every quantifier is bounded or simple, so matching stays fast."""

import re

_START = r"(?<![A-Za-z0-9])"
SECRETS: dict[str, re.Pattern[str]] = {
    # The look-ahead asks for key material, so that code or prose which only mentions
    # the header is left alone. A key that is cut off is removed up to the end.
    "private_key": re.compile(
        r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----"
        r"(?=(?:\\[rn]|[\s\"'+,]){0,12}"
        r"(?:[A-Za-z-]{2,30}: [^\n]{0,200}(?:\\[rn]|\s){1,6}){0,5}[A-Za-z0-9+/=]{10})"
        r"(?:.*?-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----|.*)",
        re.DOTALL,
    ),
    "aws_access_key": re.compile(_START + r"(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])"),
    "github_token": re.compile(
        _START + r"(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})"
    ),
    "gitlab_token": re.compile(_START + r"glpat-[A-Za-z0-9_-]{20,255}"),
    "slack_token": re.compile(
        _START + r"xox[abeoprs]-[A-Za-z0-9-]{10,255}"
        r"|hooks\.slack\.com/services/[A-Za-z0-9]{8,20}/[A-Za-z0-9]{8,20}/[A-Za-z0-9]{20,40}"
    ),
    "google_api_key": re.compile(_START + r"AIza[A-Za-z0-9_-]{35}"),
    "stripe_key": re.compile(_START + r"[rs]k_(?:live|test)_[A-Za-z0-9]{16,255}"),
    # OpenAI, Anthropic and similar. Needs a digit and a capital, unlike a CSS class.
    "ai_api_key": re.compile(
        _START + r"sk-(?=[A-Za-z_-]{0,200}[0-9])(?=[a-z0-9_-]{0,200}[A-Z])[A-Za-z0-9_-]{20,255}"
    ),
    "npm_token": re.compile(_START + r"npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])"),
    "pypi_token": re.compile(_START + r"pypi-[A-Za-z0-9_-]{50,1000}"),
    "hugging_face_token": re.compile(_START + r"hf_[A-Za-z0-9]{30,100}"),
    "sendgrid_key": re.compile(_START + r"SG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{32,64}"),
    "jwt": re.compile(
        _START + r"eyJ[A-Za-z0-9_-]{10,5000}\.eyJ[A-Za-z0-9_-]{10,20000}\.[A-Za-z0-9_-]{10,2000}"
    ),
}

# Runs to the last "@", because hand-written passwords often contain one.
_URL_PASSWORD = re.compile(
    r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{1,20}://"
    r"[^\s:/@\"'<>`]{0,100}:([^\s/\"'`]{1,300})@"
)
_PORT = re.compile(r"[0-9]{1,5}(?:[^A-Za-z0-9].*)?")

_CREDENTIAL_FIELD = (
    r"(?:password|passwd|passphrase|secret|credentials?"
    r"|(?:api|access|private|secret|signing|encryption)[ _-]?key"
    r"|(?:access|auth|bearer|refresh|session|api)[ _-]?token)"
)
_ASSIGNED = re.compile(
    rf"{_CREDENTIAL_FIELD}\\?[\"'`*]{{0,3}}"
    r"(?:[ \t]?:[ \t]?(?:string|str)(?=[ \t]?=))?"  # A type, as in "password: str = ...".
    r"[ \t]{0,5}(?:=>|:=|[:=])\*{0,2}[ \t]{0,5}"
    r"(?:(?P<quote>\\?[\"'`])(?P<quoted>(?:(?!(?P=quote))(?:\\.|[^\n\\]))+)|(?P<bare>[^\s\"',;`]+))",
    re.IGNORECASE,
)
_NAME = re.compile(rf".{{0,60}}{_CREDENTIAL_FIELD}", re.IGNORECASE)

_PLACEHOLDER = re.compile(
    r"\$\{.*\}|\$\(.*\)|\$\w+|\{.*\}|<.*>|\[.*\]|%\w+%|%\(\w+\)s|%s|\*+|[xX]+"
    r"|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+"
)
_REFERENCE = re.compile(r"(?:~|\.{1,2})?/[^/]+/.*|~/.*|[A-Za-z]:\\.*|arn:.*|[a-z][a-z0-9+.-]*://.*")
_CODE = re.compile(r"[A-Za-z_][\w.]*[(\[].*|[A-Za-z_]\w*(?:\??\.[A-Za-z_]\w*)+[)\]}]*")
_SAMPLE_PASSWORDS = {"password", "pass", "passwd", "pwd", "secret"}


def url_passwords(text: str) -> list[tuple[int, int]]:
    """Find the password in "scheme://user:password@host"."""
    return [
        match.span(1)
        for match in _URL_PASSWORD.finditer(text)
        if not _PLACEHOLDER.fullmatch(match[1])
        and not _PORT.fullmatch(match[1])
        and match[1].lower() not in _SAMPLE_PASSWORDS
    ]


def assigned_secrets(text: str) -> list[tuple[int, int]]:
    """Find values written like "password: ..." that look like a real password."""
    spans = []
    for match in _ASSIGNED.finditer(text):
        group = "quoted" if match["quoted"] is not None else "bare"
        value = match[group]
        if looks_secret(value) and (group == "quoted" or not _CODE.fullmatch(value)):
            spans.append(match.span(group))
    return spans


def is_secret_name(name: str) -> bool:
    return _NAME.fullmatch(name) is not None


def looks_secret(value: str) -> bool:
    """Skip words, sentences, placeholders, file paths and links.

    Blocking ordinary calls would be worse than missing a password with spaces.
    """
    return (
        len(value) >= 8
        and re.search(r"[A-Za-z]", value) is not None
        and re.search(r"[0-9]", value) is not None
        and re.search(r"\s", value) is None
        and not _PLACEHOLDER.fullmatch(value)
        and not _REFERENCE.fullmatch(value)
    )
