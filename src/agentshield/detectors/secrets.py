"""Patterns for credentials. Every quantifier is bounded or simple, so matching stays fast."""

import re

# If a pattern has a group, only the group is the secret.
_START = r"(?<![A-Za-z0-9])"
SECRETS: dict[str, re.Pattern[str]] = {
    "private_key": re.compile(
        r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----"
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
    "url_password": re.compile(
        r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{1,20}://[^\s:/@]{0,100}:([^\s/@]{1,200})@"
    ),
}

_CREDENTIAL_FIELD = (
    r"(?:password|passwd|passphrase|secret|api[ _-]?key|access[ _-]?key|private[ _-]?key"
    r"|(?:access|auth|bearer|refresh|api)[ _-]?token|credentials?)"
)
_ASSIGNED = re.compile(
    rf"{_CREDENTIAL_FIELD}[\"']?\s{{0,5}}[:=]\s{{0,5}}[\"']?([^\s\"',;]{{8,300}})", re.IGNORECASE
)
_NAME = re.compile(rf"(?:.{{0,40}}[ _.-])?{_CREDENTIAL_FIELD}", re.IGNORECASE)


def assigned_secrets(text: str) -> list[tuple[int, int]]:
    """Find values written like "password: ..." that look like a real password."""
    return [match.span(1) for match in _ASSIGNED.finditer(text) if looks_secret(match[1])]


def is_secret_name(name: str) -> bool:
    return _NAME.fullmatch(name) is not None


def looks_secret(value: str) -> bool:
    """Skips words such as "required", and placeholders such as "${PASSWORD_1}"."""
    return (
        len(value) >= 8
        and not value.startswith(("$", "<", "{", "[", "%"))
        and re.search(r"[A-Za-z]", value) is not None
        and re.search(r"[0-9]", value) is not None
    )
