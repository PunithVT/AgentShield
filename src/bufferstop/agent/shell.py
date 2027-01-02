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
    "choco": _INSTALL,
    "scoop": _INSTALL,
    "winget": _INSTALL,
    "yarn": _INSTALL,
}
_SEPARATOR = re.compile(r"[;&|\n()`{}]+")
_PROGRAM = re.compile(r"\.(?:bat|cmd|exe)$", re.IGNORECASE)
_WORD = re.compile(r"[^\s\"'<>=$,\[\]]+")
_HINT = re.compile(
    r"://|/dev/(?:tcp|udp)/|\b[\w.-]+@[\w.-]+:"
    # Code given on the command line, in the usual languages.
    r"|\b(?:urllib|requests|httpx|aiohttp|http\.client|smtplib|ftplib|socket|paramiko)\b"
    r"|\bfetch\s*\(|\brequire\(.(?:node:)?(?:https?|net|dgram|tls)\b|\bNet::HTTP\b|\bLWP\b"
    r"|\bInvoke-(?:WebRequest|RestMethod)\b|\b(?:iwr|irm)\b|\bNet\.(?:WebClient|Sockets|Http)\b"
    r"|\bStart-BitsTransfer\b|\bbitsadmin\b|\bcertutil\b.*urlcache|\bResolve-DnsName\b"
    # The real command is hidden.
    r"|(?<![\w.-])eval(?![\w.-])|\bbase64\s+(?:-d|-D|--decode)|\bxxd\s+-\w*r"
    r"|\b(?:powershell|pwsh)(?:\.exe)?\b.*\s[-/]e(?:c|nc\w*)?\s",
    re.IGNORECASE,
)

# Reading from a server on this computer, such as the one under development. Each part of the
# call must be known: an argument that is not could name another host.
_GAP = r"[ \t]+"
_TEXT = r"""(?:"(?:[^"$`\\]|\\[^"$`])*"|'[^']*'|[\w./:%=~+-]+)"""
_PAGE = r"https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:[/?\#][\w./?=\#~+,@-]*)?"
_LOCAL_URL = rf"""(?:{_PAGE}|'{_PAGE}'|"{_PAGE}")"""
_TO_FILE = r"\d?>>?[ \t]*(?:&\d|[\w./~-]+)"
_CURL = (
    rf"curl(?:{_GAP}(?:{_LOCAL_URL}|{_TO_FILE}|-[fiIkLsSv]+"
    r"|--(?:fail|head|include|location|show-error|silent|verbose)"
    rf"|(?:-[fiIkLsSv]*[Hmow]|--(?:header|max-time|output|write-out)){_GAP}{_TEXT}))+"
)
_POWERSHELL = (
    rf"(?i:(?:Invoke-(?:WebRequest|RestMethod)|iwr|irm)(?:{_GAP}(?:(?:-Uri{_GAP})?{_LOCAL_URL}"
    rf"|{_TO_FILE}|-UseBasicParsing|-SkipHttpErrorCheck|-(?:TimeoutSec|ErrorAction){_GAP}\w+))+)"
)
_LOCAL_READ = re.compile(
    # It must be a command of its own: `xargs curl` adds arguments that are not seen here.
    r"(?P<before>(?:^|(?<!\\)[;&|\n({])[ \t]*(?:\$\w+[ \t]*=[ \t]*\(?)?"
    r"(?:(?:do|if|then|until|while|!|timeout[ \t]+\d+)[ \t]+)*)"
    rf"(?:{_CURL}|{_POWERSHELL})(?=[ \t]*(?:$|[;|\n)}}]|&(?!>)))"
)
# These can send a call for this computer elsewhere.
_REDIRECTED = re.compile(r"_proxy\b|curl_home|curlrc", re.IGNORECASE)


def without_local_reads(command: str) -> str:
    """Leave out the calls that only read from a server on this computer."""
    if _REDIRECTED.search(command):
        return command
    return _LOCAL_READ.sub(r"\g<before>:", command.replace("\\\n", " "))


def reaches_network(command: str) -> bool:
    # The shell drops these, so `cu\rl` and `cu''rl` run curl.
    plain = command.replace("\\\n", " ").replace("\\", "").replace("''", "").replace('""', "")
    if _HINT.search(command) or _HINT.search(plain):
        return True
    # Windows: `C:\Windows\System32\curl.exe`, and a backtick that PowerShell drops.
    written = {plain, command.replace("\\", "/"), command.replace("`", "")}
    return any(_segment_does(part) for text in written for part in _SEPARATOR.split(text))


def _segment_does(segment: str) -> bool:
    words = [word.rsplit("/", 1)[-1] for word in _WORD.findall(segment)]
    words = [_PROGRAM.sub("", word).lower() if _PROGRAM.search(word) else word for word in words]
    if words:
        words[0] = words[0].lower()  # Windows and macOS also find CURL.
    for index, word in enumerate(words):
        if word in _NETWORK:
            return True
        after = words[index + 1 :]
        if not _WITH.get(word, frozenset()).isdisjoint(after):
            return True
        if word == "git" and "remote" in after and "add" in after:
            return True
    return False
