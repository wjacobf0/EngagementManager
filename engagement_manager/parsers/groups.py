"""Parse NetExec LDAP group-membership output into (group, member) edges.

Two NetExec shapes give membership:

1. The ``groupmembership`` module (``nxc ldap ... -M groupmembership -o
   USER=j.doe``), which names the user and lists each of their groups::

       LDAP  10.0.0.5  389  DC01  User: j.doe is member of following groups:
       LDAP  10.0.0.5  389  DC01  Domain Admins
       LDAP  10.0.0.5  389  DC01  Domain Users

2. ``--groups "Domain Admins"``, which lists a group's members as bare
   sAMAccountNames — the group name is only in the command, not the output::

       LDAP  10.0.0.5  389  DC01  Administrator
       LDAP  10.0.0.5  389  DC01  svc-admin

   For this shape pass ``group_hint="Domain Admins"`` (the operator types it on
   upload), since the output doesn't carry the group name.

The domain comes from the host ``(domain:...)`` banner when present.
"""
import re
from dataclasses import dataclass

_HEADER = re.compile(
    r"^(?P<proto>\w+)\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+(?P<port>\d+)\s+(?P<host>\S+)\s+(?P<rest>.*)$"
)
_DOMAIN_INFO = re.compile(r"\(domain:(?P<domain>[^)]+)\)")
_MEMBER_OF = re.compile(r"User:\s*(?P<user>\S+)\s+is member of following groups", re.I)
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


@dataclass
class ParsedMembership:
    group: str
    member: str
    domain: str | None = None


def _strip_ansi(s: str) -> str:
    return _ANSI.sub("", s)


def _rest_of(line: str) -> tuple[str, bool]:
    """Strip the NetExec proto/ip/port/host prefix if present; report if it was."""
    m = _HEADER.match(line)
    return (m.group("rest").strip(), True) if m else (line, False)


def parse_groups(text: str, group_hint: str | None = None) -> list[ParsedMembership]:
    out: list[ParsedMembership] = []
    seen: set[tuple[str, str, str]] = set()
    current_domain: str | None = None
    current_member: str | None = None
    saw_module = False

    def emit(group: str, member: str) -> None:
        group, member = group.strip(), member.strip()
        if not group or not member:
            return
        key = (member.lower(), group.lower(), (current_domain or "").lower())
        if key in seen:
            return
        seen.add(key)
        out.append(ParsedMembership(group=group, member=member, domain=current_domain))

    for raw_line in text.splitlines():
        line = _strip_ansi(raw_line).strip()
        if not line:
            continue
        rest, _ = _rest_of(line)
        dom = _DOMAIN_INFO.search(rest)
        if dom:
            current_domain = dom.group("domain").strip() or current_domain

        mo = _MEMBER_OF.search(rest)
        if mo:
            saw_module = True
            current_member = mo.group("user").strip()
            continue
        if rest and rest[0] == "[":
            current_member = None  # a status/banner line ends the group block
            continue
        if current_member and not rest.lower().startswith("-group-"):
            emit(rest, current_member)  # a group-name line within the block

    # Shape 2: a bare member list from --groups "<group>" needs the group name.
    if not saw_module and group_hint:
        current_domain = None
        for raw_line in text.splitlines():
            line = _strip_ansi(raw_line).strip()
            if not line or line.startswith("#"):
                continue
            rest, _ = _rest_of(line)
            dom = _DOMAIN_INFO.search(rest)
            if dom:
                current_domain = dom.group("domain").strip() or current_domain
            if not rest or rest[0] == "[" or rest.lower().startswith("-group-"):
                continue
            emit(group_hint, rest.split()[0])

    return out
