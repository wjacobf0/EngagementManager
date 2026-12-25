"""Parse an NTDS hash dump into per-account NT/LM hash records.

This is the output of a full domain hash dump — impacket's
``secretsdump.py``/``-just-dc-ntlm`` and NetExec's ``--ntds`` both write the
same "pwdump" line per account::

    [DOMAIN\\]username:rid:lmhash:nthash:::[ (status=Enabled|Disabled)]

for example::

    Administrator:500:aad3b435b51404eeaad3b435b51404ee:c33b5cf9fa1b1bb4894d4a6cd7c54034:::
    MEDTECH\\joe:1106:aad3b435b51404eeaad3b435b51404ee:08d7a47...:::  (status=Enabled)
    DC01$:1001:aad3b435b51404eeaad3b435b51404ee:5d4a49a...:::  (status=Enabled)

The parser is line-oriented and tolerant: it keeps the lines that are a real
NTLM hash entry (both LM and NT fields are 32 hex characters) and ignores
everything else, so the extra line types a dump can carry — Kerberos keys
(``user:aes256-cts-hmac-sha1-96:...``), cleartext passwords, and banner/status
lines — don't produce junk accounts. The trailing ``(status=...)`` that
NetExec appends (and impacket's ``-user-status``) is read when present.

Accounts de-duplicate on (domain, username), case-insensitively; a repeated
line enriches gaps (e.g. a status seen on only one of two copies).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# The all-zero LM/NT hashes: the empty-LM placeholder modern dumps always carry,
# and the NT hash of a blank password.
EMPTY_LM = "aad3b435b51404eeaad3b435b51404ee"
EMPTY_NT = "31d6cfe0d16ae931b73c59d7e0c089c0"

_ANSI = re.compile(r"\x1b\[[0-9;]*m")

# [DOMAIN\]user:rid:lm:nt::: with an optional "(status=Enabled|Disabled)".
# The username may hold almost anything but a colon; the LM and NT fields pin
# the line down as a real pwdump entry.
_NTDS_LINE = re.compile(
    r"^(?P<principal>[^:]+)"
    r":(?P<rid>\d+)"
    r":(?P<lm>[0-9a-fA-F]{32})"
    r":(?P<nt>[0-9a-fA-F]{32})"
    r":::"
    r"(?:\s*\(status\s*=\s*(?P<status>[A-Za-z]+)\))?"
    r"\s*$"
)


@dataclass
class NtdsEntry:
    username: str
    domain: str | None = None
    rid: int | None = None
    lm_hash: str | None = None       # lowercased; None when it is the empty placeholder
    nt_hash: str = ""                # lowercased; always present for a kept line
    enabled: bool | None = None      # from "(status=...)"; None when the dump omits it
    machine_account: bool = False

    @property
    def key(self) -> tuple[str, str]:
        return ((self.domain or "").lower(), self.username.lower())


def _split_principal(token: str) -> tuple[str | None, str]:
    """Split ``DOMAIN\\user`` into (domain, user); a bare name has no domain."""
    token = token.strip()
    if "\\" in token:
        dom, _, user = token.rpartition("\\")
        return (dom.strip() or None), user.strip()
    return None, token


def parse_ntds(raw: str) -> list[NtdsEntry]:
    entries: dict[tuple[str, str], NtdsEntry] = {}
    for raw_line in raw.splitlines():
        line = _ANSI.sub("", raw_line).strip()
        if not line:
            continue
        m = _NTDS_LINE.match(line)
        if not m:
            continue
        domain, username = _split_principal(m.group("principal"))
        if not username:
            continue
        lm = m.group("lm").lower()
        status = (m.group("status") or "").lower()
        enabled = {"enabled": True, "disabled": False}.get(status)
        entry = NtdsEntry(
            username=username,
            domain=domain,
            rid=int(m.group("rid")),
            lm_hash=None if lm == EMPTY_LM else lm,
            nt_hash=m.group("nt").lower(),
            enabled=enabled,
            machine_account=username.endswith("$"),
        )
        cur = entries.get(entry.key)
        if cur is None:
            entries[entry.key] = entry
            continue
        # A repeat of the same account: fill gaps so no copy's detail is dropped.
        if cur.domain is None and entry.domain:
            cur.domain = entry.domain
        if cur.rid is None and entry.rid is not None:
            cur.rid = entry.rid
        if cur.lm_hash is None and entry.lm_hash:
            cur.lm_hash = entry.lm_hash
        if cur.enabled is None and entry.enabled is not None:
            cur.enabled = entry.enabled

    return list(entries.values())
