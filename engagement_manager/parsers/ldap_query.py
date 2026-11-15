"""Parse NetExec ``--query`` output into per-object attribute maps.

``nxc ldap <dc> -u u -p p --query "(filter)" "attr1 attr2 ..."`` prints, per
matching object::

    LDAP  10.0.0.5  389  DC01  Response for object: CN=John Doe,CN=Users,DC=oscp,DC=exam
    LDAP  10.0.0.5  389  DC01  sAMAccountName       jdoe
    LDAP  10.0.0.5  389  DC01  memberOf             CN=Domain Admins,CN=Users,DC=oscp,DC=exam
    LDAP  10.0.0.5  389  DC01                       CN=Remote Desktop Users,CN=Builtin,DC=oscp,DC=exam
    LDAP  10.0.0.5  389  DC01  allowedAttributesEffective member

Each attribute prints its name left-justified in a 20-char field, its first
value on the same line, and any further values on lines indented to the value
column. The attribute name and the ``Response for object:`` marker both begin
at the same column (right after the host prefix), while continuation lines are
blank there — that column is how we tell a new attribute from another value,
which is robust whatever the attribute-name length or host-prefix width.
"""
import re
from dataclasses import dataclass, field

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_MARKER = "Response for object:"
_DC = re.compile(r"DC=([^,]+)", re.I)


@dataclass
class ParsedObject:
    dn: str
    domain: str | None = None
    cn: str | None = None
    attrs: dict[str, list[str]] = field(default_factory=dict)


def _strip_ansi(s: str) -> str:
    return _ANSI.sub("", s)


def _domain_from_dn(dn: str) -> str | None:
    dcs = _DC.findall(dn)
    return ".".join(d.strip() for d in dcs) if dcs else None


def _cn_from_dn(dn: str) -> str | None:
    first = dn.split(",", 1)[0].strip()
    if "=" in first:
        return first.split("=", 1)[1].strip() or None
    return None


def parse_ldap_query(text: str) -> list[ParsedObject]:
    objects: list[ParsedObject] = []
    cur: ParsedObject | None = None
    cur_attr: str | None = None
    msg_col = 0

    for raw_line in text.splitlines():
        line = _strip_ansi(raw_line).rstrip()
        if not line.strip():
            continue

        idx = line.find(_MARKER)
        if idx != -1:
            msg_col = idx  # the column where messages start, for this run
            dn = line[idx + len(_MARKER):].strip()
            cur = ParsedObject(dn=dn, domain=_domain_from_dn(dn), cn=_cn_from_dn(dn))
            objects.append(cur)
            cur_attr = None
            continue

        if cur is None:
            continue
        msg = line[msg_col:] if len(line) > msg_col else ""
        if not msg.strip():
            continue
        if msg.lstrip().startswith("["):
            cur_attr = None  # a NetExec status/banner line, not attribute data
            continue

        if msg[0].isspace():
            # Continuation: another value of the attribute above.
            val = msg.strip()
            if cur_attr and val and val != "[]":
                cur.attrs.setdefault(cur_attr, []).append(val)
            continue

        # New attribute line: "name<pad> first-value" (value optional / may be []).
        parts = msg.strip().split(None, 1)
        attr = parts[0]
        cur_attr = attr
        cur.attrs.setdefault(attr, [])
        if len(parts) > 1:
            val = parts[1].strip()
            if val and val != "[]":
                cur.attrs[attr].append(val)

    return objects
