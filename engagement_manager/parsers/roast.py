"""Parse NetExec Kerberoasting / AS-REP-roasting output into roast records.

Both attacks (``nxc ldap ... --kerberoasting out.txt`` and ``--asreproast
out.txt``) write crackable Kerberos hashes. The username and realm are embedded
in the hash itself, so this parser reads them straight out of the hash — it
works whether the file is the raw hashcat list or the NetExec console output
that quotes the hashes.

Hash shapes (hashcat 13100 / 18200):
    $krb5tgs$23$*user$REALM$spn*$checksum$edata      (Kerberoast, RC4)
    $krb5tgs$18$user$REALM$spn$...                   (Kerberoast, AES)
    $krb5asrep$23$user@REALM:checksum$edata          (AS-REP roast)
"""
import re
from dataclasses import dataclass

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
# Whole-hash tokens (hashes contain no whitespace), found anywhere on a line.
_TGS = re.compile(r"\$krb5tgs\$\S+")
_ASREP = re.compile(r"\$krb5asrep\$\S+")
# Pull principal/realm/SPN out of a TGS hash. A leading '*' (RC4) is optional;
# the SPN runs up to the next '*' (RC4) or '$' (AES).
_TGS_FIELDS = re.compile(r"\$krb5tgs\$\d+\$\*?([^$*\s]+)\$([^$*\s]+)\$([^*$\s]*)")
# Pull principal/realm out of an AS-REP hash (user@REALM, optional etype field).
_ASREP_FIELDS = re.compile(r"\$krb5asrep\$(?:\d+\$)?([^@$:\s]+)@([^:$\s]+)")


@dataclass
class ParsedRoast:
    roast_type: str          # "kerberoast" | "asrep"
    username: str
    realm: str | None
    spn: str | None
    hash: str                # the full $krb5...$ string, for cracking


def _strip_ansi(s: str) -> str:
    return _ANSI.sub("", s)


def parse_roast(text: str) -> list[ParsedRoast]:
    out: list[ParsedRoast] = []
    seen: set[tuple[str, str]] = set()  # (roast_type, hash) de-dup

    for raw_line in text.splitlines():
        line = _strip_ansi(raw_line).strip()
        if not line:
            continue

        for m in _TGS.finditer(line):
            h = m.group(0)
            if ("kerberoast", h) in seen:
                continue
            seen.add(("kerberoast", h))
            fm = _TGS_FIELDS.search(h)
            if not fm:
                continue
            spn = fm.group(3).rstrip("*") or None
            out.append(ParsedRoast("kerberoast", fm.group(1), fm.group(2) or None, spn, h))

        for m in _ASREP.finditer(line):
            h = m.group(0)
            if ("asrep", h) in seen:
                continue
            seen.add(("asrep", h))
            fm = _ASREP_FIELDS.search(h)
            if not fm:
                continue
            out.append(ParsedRoast("asrep", fm.group(1), fm.group(2) or None, None, h))

    return out
