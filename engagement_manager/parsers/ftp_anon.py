"""Decide whether an FTP anonymous-login check succeeded, from its output.

Takes the console output of any command the FTP check suggests — an interactive
``ftp`` session, ``curl -v ftp://...``, or nmap's ``ftp-anon`` script — and
reports whether anonymous login worked. A clear refusal lets the host page
retire the FTP "to check" flag instead of nagging about it on every visit.

The rule is deliberately simple: a success banner (``230``, "login successful",
"anonymous FTP login allowed") means confirmed; a refusal (``530``, "access
denied", "login incorrect") or an unreachable host means negative; anything
else is left unknown so the flag stays and the operator can try again.
"""
from __future__ import annotations

import re

# A success wins over a refusal if somehow both appear (you got in).
_POSITIVE = (
    r"anonymous ftp login allowed",
    r"230[\s-]+.*(?:login successful|logged in|access granted|guest login ok|anonymous)",
    r"\blogin successful\b",
)
_NEGATIVE = (
    r"\b530\b",
    r"login (?:incorrect|failed|denied)",
    r"anonymous (?:access |login )?denied",
    r"access denied",
    r"permission denied",
    r"not logged in",
    r"connection (?:refused|timed out)",
    r"(?:could not|failed to|cannot) connect",
    r"no route to host",
)


def parse_ftp_anon(text: str) -> dict:
    """Classify FTP anonymous-login output.

    Returns ``{"outcome": "confirmed" | "negative" | "unknown", "detail": str}``
    where ``detail`` is the single output line the verdict was read from, for
    showing back to the operator.
    """
    if not text or not text.strip():
        return {"outcome": "unknown", "detail": "empty output"}
    low = text.lower()
    for pat in _POSITIVE:
        m = re.search(pat, low)
        if m:
            return {"outcome": "confirmed", "detail": _line_at(text, m.start())}
    for pat in _NEGATIVE:
        m = re.search(pat, low)
        if m:
            return {"outcome": "negative", "detail": _line_at(text, m.start())}
    return {"outcome": "unknown",
            "detail": "no success (230) or refusal (530) line found"}


def _line_at(text: str, pos: int) -> str:
    """The source line containing character offset ``pos``, trimmed for display."""
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    line = text[start:(end if end != -1 else len(text))].strip()
    return (line[:159] + "…") if len(line) > 160 else line
