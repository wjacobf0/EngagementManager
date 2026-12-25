"""Parse gobuster `dir` output into the target URL and the paths it found.

Handles both forms the tool produces:

    stdout / tee capture — banner first, then one line per hit:
        [+] Url:                     http://192.168.189.149
        [+] Wordlist:                /usr/share/dirb/wordlists/big.txt
        ...
        /admin                (Status: 301) [Size: 315] [--> http://.../admin/]
        /index.php            (Status: 200) [Size: 1234]

    -o output file — just the result lines, no banner (the target URL must
    then come from the caller). With -e the path is printed as a full URL.

Progress lines, rules (`====`), ANSI colour codes, and the carriage-return
overwriting gobuster uses for its progress meter are all stripped.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_BANNER = re.compile(r"^\[\+\]\s*(?P<key>[A-Za-z ]+?)\s*:\s*(?P<value>.+?)\s*$")
_MODE = re.compile(r"^Starting gobuster in (?P<mode>.+?) mode", re.IGNORECASE)
# "/admin (Status: 301) [Size: 315] [--> http://.../admin/]" — size and
# redirect are optional, and with -e the path is a full URL instead.
# The leading slash is optional: older gobuster prints "/admin", newer
# versions (3.6+) print the bare word "admin"; both are normalised below.
# The required "(Status: NNN)" anchor keeps the loose path token from
# matching stray lines.
_RESULT = re.compile(
    r"^(?P<path>\S+)\s+"
    r"\(Status:\s*(?P<status>\d{3})\)"
    r"(?:\s*\[Size:\s*(?P<size>\d+)\])?"
    r"(?:\s*\[-->\s*(?P<redirect>[^\]]+?)\s*\])?"
)


@dataclass
class GobusterEntry:
    path: str                     # always with a leading slash
    status: int
    size: int | None = None
    redirect: str | None = None


@dataclass
class GobusterResult:
    url: str | None = None        # from the [+] Url: banner, or the -e URLs
    wordlist: str | None = None
    mode: str | None = None       # e.g. "directory enumeration"
    entries: list[GobusterEntry] = field(default_factory=list)
    lines_read: int = 0


def _split_url(full: str) -> tuple[str, str]:
    """Split an expanded (-e) result URL into (base, /path)."""
    m = re.match(r"^(https?://[^/]+)(/.*)?$", full)
    if not m:
        return full, "/"
    return m.group(1), m.group(2) or "/"


def parse_gobuster(raw: str) -> GobusterResult:
    result = GobusterResult()
    seen: dict[str, GobusterEntry] = {}
    # The progress meter rewrites its line with \r; keep only the final text.
    for line in _ANSI.sub("", raw).replace("\r\n", "\n").split("\n"):
        line = line.rsplit("\r", 1)[-1].strip()
        if not line or line.startswith("="):
            continue
        b = _BANNER.match(line)
        if b:
            key = b.group("key").strip().lower()
            if key == "url":
                result.url = b.group("value").rstrip("/")
            elif key == "wordlist":
                result.wordlist = b.group("value")
            continue
        mode = _MODE.match(line)
        if mode:
            result.mode = mode.group("mode").strip()
            continue
        m = _RESULT.match(line)
        if not m:
            continue
        result.lines_read += 1
        path = m.group("path")
        if path.startswith("http"):
            base, path = _split_url(path)
            if result.url is None:
                result.url = base
        elif not path.startswith("/"):
            path = "/" + path  # newer gobuster drops the leading slash
        entry = GobusterEntry(
            path=path,
            status=int(m.group("status")),
            size=int(m.group("size")) if m.group("size") else None,
            redirect=m.group("redirect"),
        )
        seen[path] = entry  # a re-tested path keeps its last result
    result.entries = list(seen.values())
    return result
