"""Read the descriptive fields out of a `.kirbi` ticket (a Kerberos KRB-CRED).

mimikatz and Rubeus export tickets as KRB-CRED (RFC 4120 §5.8.1). Its enc-part
is normally "encrypted" with etype 0, i.e. plain, so the KrbCredInfo inside
names the client, realm, service, flags and validity times. That is what this
reads; the filename only carries those when mimikatz could put user@service in
it, and SYSTEM-session exports like `[0;3e7]-0-1-40a10000.kirbi` don't.

Read-only and deliberately narrow: a tiny DER/BER walker, no ASN.1 dependency.
The session key is never extracted or returned. Returns None for anything that
isn't a readable KRB-CRED.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

_APP_KRB_CRED = 0x76  # [APPLICATION 22], constructed
_APP_TICKET = 0x61  # [APPLICATION 1]
_APP_ENC_KRB_CRED_PART = 0x7D  # [APPLICATION 29]
_SEQUENCE = 0x30


@dataclass
class KirbiInfo:
    client: str | None  # pname, e.g. "MS01$" or "eric.wallows"
    client_realm: str | None  # prealm, e.g. "OSCP.EXAM"
    service: str | None  # sname joined with '/', e.g. "krbtgt/OSCP.EXAM"
    service_realm: str | None
    flags: int | None  # TicketFlags as the 32-bit value mimikatz prints
    start: datetime | None
    end: datetime | None
    renew_till: datetime | None
    ticket_etype: int | None  # cipher of the ticket itself (18 = AES256, 23 = RC4)

    @property
    def is_tgt(self) -> bool:
        return bool(self.service) and self.service.lower().startswith("krbtgt/")


class _BadDer(ValueError):
    pass


def _tlv(buf: bytes, i: int, end: int) -> tuple[int, int, int]:
    """Read one TLV at buf[i] -> (tag, value_start, value_end)."""
    if i + 2 > end:
        raise _BadDer("truncated")
    tag = buf[i]
    if tag & 0x1F == 0x1F:
        raise _BadDer("multi-byte tag")
    length = buf[i + 1]
    i += 2
    if length & 0x80:  # long form; mimikatz always writes 0x84 + 4 bytes
        n = length & 0x7F
        if not 1 <= n <= 4 or i + n > end:
            raise _BadDer("bad length")
        length = int.from_bytes(buf[i:i + n], "big")
        i += n
    if i + length > end:
        raise _BadDer("overrun")
    return tag, i, i + length


def _children(buf: bytes, start: int, end: int) -> dict[int, tuple[int, int]]:
    """Context-tagged fields of a SEQUENCE body -> {n: (start, end) of the wrapped element}."""
    out: dict[int, tuple[int, int]] = {}
    i = start
    while i < end:
        tag, s, e = _tlv(buf, i, end)
        if 0xA0 <= tag <= 0xBF:  # [n] EXPLICIT: the value is one inner TLV
            out[tag - 0xA0] = (s, e)
        i = e
    return out


def _inner(buf: bytes, span: tuple[int, int], expect: int | None = None) -> tuple[int, int]:
    tag, s, e = _tlv(buf, span[0], span[1])
    if expect is not None and tag != expect:
        raise _BadDer(f"expected tag {expect:#x}, got {tag:#x}")
    return s, e


def _int(buf: bytes, span) -> int:
    s, e = _inner(buf, span, 0x02)
    return int.from_bytes(buf[s:e], "big", signed=True)


def _string(buf: bytes, span) -> str:
    s, e = _inner(buf, span)  # GeneralString (0x1b) in practice
    return buf[s:e].decode("utf-8", errors="replace")


def _principal(buf: bytes, span) -> str:
    s, e = _inner(buf, span, _SEQUENCE)
    names_span = _children(buf, s, e)[1]
    ns, ne = _inner(buf, names_span, _SEQUENCE)
    parts, i = [], ns
    while i < ne:
        _, ps, pe = _tlv(buf, i, ne)
        parts.append(buf[ps:pe].decode("utf-8", errors="replace"))
        i = pe
    return "/".join(parts)


def _time(buf: bytes, span) -> datetime | None:
    s, e = _inner(buf, span, 0x18)  # GeneralizedTime "YYYYMMDDHHMMSSZ"
    try:
        return datetime.strptime(buf[s:e].decode("ascii"), "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _flags(buf: bytes, span) -> int:
    s, e = _inner(buf, span, 0x03)  # BIT STRING: unused-bits byte, then the bits
    return int.from_bytes(buf[s + 1:e][:4].ljust(4, b"\0"), "big")


def read_kirbi(data: bytes) -> KirbiInfo | None:
    try:
        tag, s, e = _tlv(data, 0, len(data))
        if tag != _APP_KRB_CRED:
            return None
        cred = _children(data, *_inner(data, (s, e), _SEQUENCE))

        # The ticket itself: realm + sname are in the clear even when its own
        # enc-part is encrypted, so this works for any KRB-CRED.
        ts, te = _inner(data, cred[2], _SEQUENCE)
        _, first_ticket_s, first_ticket_e = _tlv(data, ts, te)
        ticket = _children(data, *_inner(data, (first_ticket_s, first_ticket_e), _SEQUENCE))
        service_realm = _string(data, ticket[1]) if 1 in ticket else None
        service = _principal(data, ticket[2]) if 2 in ticket else None
        ticket_etype = None
        if 3 in ticket:
            ticket_etype = _int(data, _children(data, *_inner(data, ticket[3], _SEQUENCE)).get(0))

        info = KirbiInfo(None, None, service, service_realm, None, None, None, None, ticket_etype)

        # KRB-CRED enc-part: readable only when etype is 0 (the export default).
        enc = _children(data, *_inner(data, cred[3], _SEQUENCE))
        if _int(data, enc[0]) != 0:
            return info
        cs, ce = _inner(data, enc[2], 0x04)
        tag, ps, pe = _tlv(data, cs, ce)
        if tag != _APP_ENC_KRB_CRED_PART:
            return info
        part = _children(data, *_inner(data, (ps, pe), _SEQUENCE))
        ls, le = _inner(data, part[0], _SEQUENCE)  # ticket-info: SEQUENCE OF KrbCredInfo
        _, ks, ke = _tlv(data, ls, le)
        ci = _children(data, ks, ke)  # KrbCredInfo; field [0] is the session key, left alone
        info.client_realm = _string(data, ci[1]) if 1 in ci else None
        info.client = _principal(data, ci[2]) if 2 in ci else None
        info.flags = _flags(data, ci[3]) if 3 in ci else None
        info.start = _time(data, ci[5]) if 5 in ci else None
        info.end = _time(data, ci[6]) if 6 in ci else None
        info.renew_till = _time(data, ci[7]) if 7 in ci else None
        info.service_realm = _string(data, ci[8]) if 8 in ci else info.service_realm
        info.service = _principal(data, ci[9]) if 9 in ci else info.service
        return info
    except (_BadDer, KeyError, IndexError, TypeError):
        return None
