"""Parse a NetExec / CrackMapExec domain-user listing into user records.

NetExec enumerates accounts several ways and each prints differently. This
parser is line-oriented and tolerant, like the scan parser: it pulls what it
can out of the shapes below and ignores anything it doesn't recognise.

Supported shapes
-----------------
1. ``--users`` table (modern NetExec SMB/LDAP), columns separated by 2+ spaces::

       SMB  10.0.0.5  445  DC01  [*] Windows 10.0 (name:DC01) (domain:corp.local)
       SMB  10.0.0.5  445  DC01  -Username-     -Last PW Set-        -BadPW- -Description-
       SMB  10.0.0.5  445  DC01  Administrator  2022-09-02 19:19:25  0       Built-in account...
       SMB  10.0.0.5  445  DC01  Guest          <never>              0       Built-in guest account

2. Older CrackMapExec / some LDAP output::

       SMB  10.0.0.5  445  DC01  corp.local\\Administrator  badpwdcount: 0  desc: Built-in...

3. ``--rid-brute`` (only SidTypeUser rows are kept as users)::

       SMB  10.0.0.5  445  DC01  500: CORP\\Administrator (SidTypeUser)
       SMB  10.0.0.5  445  DC01  512: CORP\\Domain Admins (SidTypeGroup)   <- skipped

4. A plain list with no NetExec columns at all — one account per line, with or
   without a ``DOMAIN\\`` prefix (what you get from a grepped/awked export)::

       corp.local\\Administrator
       svc-sql

5. The ``get-desc-users`` module (``nxc ldap ... -M get-desc-users``), which
   pairs each account with its description — handy for passwords left in the
   description field::

       LDAP  10.0.0.5  389  DC01  User: svc-sql              description: set to Summer2023!
       LDAP  10.0.0.5  389  DC01  'pass' found in user: 'svc-old' description: 'old pass hunter2'

The domain is taken from the host banner ``(domain:...)`` when the username
column carries none, and from an explicit ``DOMAIN\\user`` prefix otherwise.
"""
import re
from dataclasses import dataclass

# Leading protocol, IP, port, hostname columns (same shape as the scan parser).
_HEADER = re.compile(
    r"^(?P<proto>\w+)\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+(?P<port>\d+)\s+(?P<host>\S+)\s+(?P<rest>.*)$"
)
_DOMAIN_INFO = re.compile(r"\(domain:(?P<domain>[^)]+)\)")
# rid-brute: "500: CORP\Administrator (SidTypeUser)". The name may contain
# spaces, so match lazily up to the trailing "(SidType...)".
_RID = re.compile(
    r"^(?P<rid>\d+):\s*(?:(?P<domain>[^\\\s]+)\\)?(?P<user>.+?)\s*\((?P<sidtype>SidType\w+)\)\s*$"
)
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
# get-desc-users default line: "User: <name padded> description: <text>".
# Case-sensitive so it doesn't collide with the lowercase "user:" in the FILTER
# form below (and stray "user:" inside free text).
_GETDESC = re.compile(r"User:\s*(?P<user>\S+)\s+description:\s*(?P<desc>.*)$")
# get-desc-users with a FILTER match: "'x' found in user: 'name' description: 'text'".
_GETDESC_FILTER = re.compile(
    r"found in user:\s*'(?P<user>[^']*)'\s*description:\s*'(?P<desc>.*)'\s*$", re.I
)


@dataclass
class ParsedDomainUser:
    username: str
    domain: str | None = None
    rid: int | None = None
    description: str | None = None
    bad_pwd_count: int | None = None
    last_pw_set: str | None = None


def _strip_ansi(s: str) -> str:
    return _ANSI.sub("", s)


def _split_principal(token: str, current_domain: str | None) -> tuple[str | None, str]:
    """Split ``DOMAIN\\user`` into (domain, user); fall back to the banner domain."""
    token = token.strip()
    if "\\" in token:
        dom, _, user = token.rpartition("\\")
        return (dom or current_domain or None), user
    return (current_domain or None), token


def _valid_username(name: str) -> bool:
    if not name:
        return False
    if name[0] in "[(-":  # status/marker/column-header remnants
        return False
    if ":" in name:  # a cred "user:secret" line slipped through
        return False
    return True


def _parse_user_row(rest: str, current_domain: str | None) -> ParsedDomainUser | None:
    text = rest.strip()
    low = text.lower()

    # Shape 2: "DOMAIN\user  badpwdcount: N  desc: ...".
    if "badpwdcount:" in low or "desc:" in low or "description:" in low:
        first = text.split()[0]
        domain, username = _split_principal(first, current_domain)
        if not _valid_username(username):
            return None
        bad = None
        m = re.search(r"badpwdcount:\s*(\d+)", text, re.I)
        if m:
            bad = int(m.group(1))
        desc = None
        m = re.search(r"desc(?:ription)?:\s*(.*)$", text, re.I)
        if m:
            desc = m.group(1).strip() or None
        return ParsedDomainUser(
            username=username, domain=domain, bad_pwd_count=bad, description=desc
        )

    # Shape 1: the "Username  Last-PW-Set  BadPW  Description" table. The username
    # is the first whitespace-delimited token; parse the remainder positionally.
    # Anchoring on the date keeps the "Last PW Set" value intact even though it
    # has an internal space, whether or not NetExec padded the columns.
    tokens = text.split(None, 1)
    domain, username = _split_principal(tokens[0], current_domain)
    if not _valid_username(username):
        return None
    remainder = tokens[1].strip() if len(tokens) > 1 else ""

    last_pw_set = bad_pwd_count = description = None
    if remainder:
        m = re.match(
            r"^(?P<pw>\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}:\d{2})?|<never>|never)(?=\s|$)\s*(?P<rest>.*)$",
            remainder,
            re.I,
        )
        if m:
            last_pw_set = m.group("pw")
            rest = m.group("rest").strip()
            bad_m = re.match(r"^(?P<bad>\d+)(?=\s|$)\s*(?P<desc>.*)$", rest)
            if bad_m:
                bad_pwd_count = int(bad_m.group("bad"))
                description = bad_m.group("desc").strip() or None
            else:
                description = rest or None
        else:
            # No "last PW set" column (e.g. an LDAP name + description listing).
            description = remainder or None

    return ParsedDomainUser(
        username=username,
        domain=domain,
        description=description,
        bad_pwd_count=bad_pwd_count,
        last_pw_set=last_pw_set,
    )


def _merge(dest: dict, pu: ParsedDomainUser) -> None:
    """Add a parsed user, filling gaps on a repeat so later lines enrich earlier ones."""
    key = ((pu.domain or "").lower(), pu.username.lower())
    cur = dest.get(key)
    if cur is None:
        dest[key] = pu
        return
    if cur.domain is None and pu.domain:
        cur.domain = pu.domain
    if cur.rid is None and pu.rid is not None:
        cur.rid = pu.rid
    if not cur.description and pu.description:
        cur.description = pu.description
    if cur.bad_pwd_count is None and pu.bad_pwd_count is not None:
        cur.bad_pwd_count = pu.bad_pwd_count
    if not cur.last_pw_set and pu.last_pw_set:
        cur.last_pw_set = pu.last_pw_set


def parse_nxc_users(text: str) -> list[ParsedDomainUser]:
    users: dict[tuple[str, str], ParsedDomainUser] = {}
    saw_header = False
    current_domain: str | None = None

    for raw_line in text.splitlines():
        line = _strip_ansi(raw_line).strip()
        if not line:
            continue
        m = _HEADER.match(line)
        rest = m.group("rest").strip() if m else line
        if m:
            saw_header = True
            dom = _DOMAIN_INFO.search(rest)
            if dom:
                current_domain = dom.group("domain").strip() or current_domain

        # Shape 5: get-desc-users. Checked before the header gate so it also
        # works on a grepped file; marks the parse "structured" so the plain
        # username fallback never mistakes "User:" for an account name.
        gd = _GETDESC_FILTER.search(rest) or _GETDESC.search(rest)
        if gd:
            saw_header = True
            domain, username = _split_principal(gd.group("user").strip(), current_domain)
            if _valid_username(username):
                desc = (gd.group("desc") or "").strip() or None
                _merge(users, ParsedDomainUser(username=username, domain=domain, description=desc))
            continue

        if not m:
            continue  # non-console line; plain-list fallback handles it below

        if not rest or rest[0] == "[":
            continue  # status/banner/auth line ([*]/[+]/[-]/[!])
        if rest.lstrip("-").lower().startswith("username"):
            continue  # the "-Username- -Last PW Set- ..." column header

        rid_m = _RID.match(rest)
        if rid_m:
            if (rid_m.group("sidtype") or "").lower() != "sidtypeuser":
                continue  # groups, aliases, domains — not user accounts
            prefix = f"{rid_m.group('domain')}\\" if rid_m.group("domain") else ""
            domain, username = _split_principal(prefix + rid_m.group("user"), current_domain)
            if _valid_username(username):
                _merge(users, ParsedDomainUser(username=username, domain=domain, rid=int(rid_m.group("rid"))))
            continue

        pu = _parse_user_row(rest, current_domain)
        if pu:
            _merge(users, pu)

    if not saw_header:
        # Shape 4: a plain username list (no NetExec console columns at all).
        for raw_line in text.splitlines():
            line = _strip_ansi(raw_line).strip()
            if not line or line.startswith("#"):
                continue
            token = line.split()[0]
            domain, username = _split_principal(token, None)
            if _valid_username(username):
                _merge(users, ParsedDomainUser(username=username, domain=domain))

    return list(users.values())
