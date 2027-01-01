"""Guesses whether a shell command reaches the network.

This is a best effort. It looks at words, not at what programs do: a script that the agent
wrote earlier can use the network without being noticed.
"""

import re

# A word with one of these names reaches the network, wherever it stands. Looking only at the
# first word would miss `sudo curl` or `xargs curl`.
_NETWORK = frozenset(
    "aliyun aria2c aws az bunx curl dig doctl flyctl ftp gcloud gh glab gsutil hcloud heroku "
    "host httpie https ibmcloud lftp nc ncat netcat netlify ngrok nmap npx nslookup oci pipx "
    "rclone rsync scp sftp socat ssh telnet uvx vercel wget wrangler xh".split()
)
# These do so only with one of the words after them.
_INSTALL = frozenset("add ci create dlx download exec i init install publish up update".split())
_WITH: dict[str, frozenset[str]] = {
    "git": frozenset(
        "clone fetch ls-remote pull push request-pull send-email set-url submodule".split()
    ),
    "apt": _INSTALL,
    "apt-get": _INSTALL,
    "brew": _INSTALL,
    "bun": _INSTALL | {"x"},
    "cargo": _INSTALL | {"login", "fetch"},
    "docker": frozenset("build login pull push run".split()),
    "gem": _INSTALL | {"push"},
    "go": frozenset("get install mod".split()),
    "kubectl": frozenset("apply cp create exec port-forward run".split()),
    "openssl": frozenset({"s_client"}),
    "npm": _INSTALL | {"view", "x", "login"},
    "pip": _INSTALL,
    "pip3": _INSTALL,
    "pnpm": _INSTALL | {"view"},
    "podman": frozenset("build login pull push run".split()),
    "poetry": _INSTALL,
    "twine": frozenset({"upload"}),
    "uv": _INSTALL | {"tool"},
    "yarn": _INSTALL,
}
_SEPARATOR = re.compile(r"[;&|\n()`{}]+")
_WORD = re.compile(r"[^\s\"'<>=$,\[\]]+")
_HINT = re.compile(
    r"://|/dev/(?:tcp|udp)/|\b[\w.-]+@[\w.-]+:"
    # Code given on the command line, in the usual languages.
    r"|\b(?:urllib|requests|httpx|aiohttp|http\.client|smtplib|ftplib|socket|paramiko)\b"
    r"|\bfetch\s*\(|\brequire\(.(?:node:)?(?:https?|net|dgram|tls)\b|\bNet::HTTP\b|\bLWP\b"
    r"|\bInvoke-(?:WebRequest|RestMethod)\b|\b(?:iwr|irm)\b|\bNet\.WebClient\b"
    # The real command is hidden.
    r"|\beval\b|\bbase64\s+(?:-d|-D|--decode)|\bxxd\s+-\w*r",
    re.IGNORECASE,
)


def reaches_network(command: str) -> bool:
    # The shell drops these, so `cu\rl` and `cu''rl` run curl.
    plain = command.replace("\\\n", " ").replace("\\", "").replace("''", "").replace('""', "")
    if _HINT.search(command) or _HINT.search(plain):
        return True
    return any(_segment_does(part) for part in _SEPARATOR.split(plain))


def _segment_does(segment: str) -> bool:
    words = [word.rsplit("/", 1)[-1] for word in _WORD.findall(segment)]
    for index, word in enumerate(words):
        if word in _NETWORK:
            return True
        after = words[index + 1 :]
        if not _WITH.get(word, frozenset()).isdisjoint(after):
            return True
        if word == "git" and "remote" in after and "add" in after:
            return True
    return False
