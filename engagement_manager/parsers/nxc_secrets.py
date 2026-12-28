"""Parse NetExec SAM / LSA secret dumps (``nxc ... --sam`` / ``--lsa``).

NetExec prints these over its usual console columns, so each line is::

    SMB  172.16.156.13  445  PROD01  [*] Dumping SAM hashes
    SMB  172.16.156.13  445  PROD01  Administrator:500:<lm>:<nt>:::

and, for ``--lsa``, a mix of secret types::

    SMB  ...  [*] Dumping LSA secrets
    SMB  ...  MEDTECH.COM/Administrator:$DCC2$10240#Administrator#<hash>: (ts)
    SMB  ...  MEDTECH\\PROD01$:aes256-cts-hmac-sha1-96:<key>
    SMB  ...  MEDTECH\\PROD01$:plain_password_hex:<hex>
    SMB  ...  MEDTECH\\PROD01$:<lm>:<nt>:::
    SMB  ...  cloudbase-init:<cleartext>
    SMB  ...  dpapi_machinekey:<hex>

The parser strips the leading NetExec columns, reads the host identity from the
``(name:..)`` / ``(domain:..)`` banner (falling back to the hostname column), and
recognises the secret line types that carry a reusable credential:

  * SAM pwdump lines                  -> a local-account NT hash (pass-the-hash)
  * the LSA ``$MACHINE.ACC`` pwdump    -> the computer account's NT hash
  * LSA ``$DCC2$`` cached logons        -> a crack-only MS-Cache v2 hash
  * LSA cleartext service secrets       -> a reusable plaintext password

Kerberos keys (``aes*`` / ``des*`` / ``rc4``), the machine account's binary
``plain_password_hex``, and raw key material (``dpapi_*``, ``NL$KM``) are dropped:
they are not reusable account credentials, and the machine account's usable
secret arrives separately as its NT hash. Status / banner lines (``[*]``,
``[+]``, ``[-]``) — including the login line NetExec used to connect — are left
to the ordinary NetExec importer.

The parser is line-oriented and tolerant: it keeps the lines it recognises and
ignores the rest. Secrets de-duplicate on (domain, username, value) so a repeated
line is harmless.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# The all-zero LM placeholder modern dumps always carry (no LM hash stored).
EMPTY_LM = "aad3b435b51404eeaad3b435b51404ee"

_ANSI = re.compile(r"\x1b\[[0-9;]*m")

# Leading NetExec columns: protocol, IP, port, hostname, then the rest.
_HEADER = re.compile(
    r"^(?P<proto>\w+)\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+(?P<port>\d+)\s+(?P<host>\S+)\s+(?P<rest>.*)$"
)
_NAME = re.compile(r"\(name:(?P<name>[^)]+)\)")
_DOMAIN = re.compile(r"\(domain:(?P<domain>[^)]+)\)")
_OS = re.compile(r"\[\*\]\s+(?P<os>.+?)\s+\(name:")

# user[:rid]:lm:nt:::  — pwdump. SAM accounts carry a RID; the LSA machine
# account ($MACHINE.ACC) is printed as DOMAIN\HOST$:lm:nt::: with no RID.
_PWDUMP = re.compile(
    r"^(?P<principal>[^:]+):"
    r"(?:(?P<rid>\d+):)?"
    r"(?P<lm>[0-9a-fA-F]{32}):(?P<nt>[0-9a-fA-F]{32}):::\s*$"
)
# A hashcat-ready MS-Cache v2 (DCC2) cached domain logon.
_DCC2 = re.compile(r"\$DCC2\$\d+#[^#]+#[0-9a-fA-F]{32}", re.I)
# The first field of a "principal:<type>:<value>" line we skip: Kerberos keys and
# the machine account's random binary password are not reusable credentials.
_SKIP_SECRET_TYPE = re.compile(
    r"^(?:aes128-cts-hmac-sha1-96|aes256-cts-hmac-sha1-96|des-cbc-md5|des-cbc-crc|"
    r"rc4_hmac|plain_password_hex)$",
    re.I,
)
# Raw key material LSA stores that isn't an account secret.
_KEY_MATERIAL = re.compile(r"^(?:dpapi_machinekey|dpapi_userkey|NL\$KM|_SC_GMSA)", re.I)

# The unambiguous banner NetExec prints for a --sam / --lsa run. Used to tell a
# secrets dump apart from a plain scan so each lands in the right importer.
_DUMP_MARKER = re.compile(r"\[\*\]\s+Dumping\s+(?:SAM hashes|LSA secrets)", re.I)


def looks_like_secrets_dump(raw: str) -> bool:
    """True when the text carries a NetExec ``--sam`` / ``--lsa`` dump banner."""
    return bool(_DUMP_MARKER.search(raw))


@dataclass
class NxcSecret:
    username: str
    domain: str | None = None
    nt_hash: str | None = None       # lowercased pass-the-hash NT hash
    lm_hash: str | None = None       # lowercased; None when it is the empty placeholder
    password: str | None = None      # reusable cleartext
    dcc2: str | None = None          # hashcat-ready $DCC2$<iter>#<user>#<hash>
    rid: int | None = None
    machine_account: bool = False
    kind: str = ""                   # "SAM", "LSA machine account", "LSA cached logon", "LSA service secret"


@dataclass
class NxcSecretsDump:
    secrets: list[NxcSecret] = field(default_factory=list)
    ip: str | None = None
    hostname: str | None = None
    ad_domain: str | None = None     # from the "(domain:...)" banner
    os: str | None = None
    saw_sam: bool = False
    saw_lsa: bool = False

    @property
    def kind(self) -> str:
        if self.saw_sam and self.saw_lsa:
            return "SAM/LSA"
        if self.saw_lsa:
            return "LSA"
        if self.saw_sam:
            return "SAM"
        return "secrets"


def _split_principal(token: str) -> tuple[str | None, str]:
    """Split ``DOMAIN\\user`` into (domain, user); a bare name has no domain."""
    token = token.strip()
    if "\\" in token:
        dom, _, user = token.rpartition("\\")
        return (dom.strip() or None), user.strip()
    return None, token


def _split_principal_slash(token: str) -> tuple[str | None, str]:
    """Split a DCC2 principal ``DOMAIN/user`` (secretsdump's form) into parts."""
    token = token.strip()
    if "/" in token:
        dom, _, user = token.partition("/")
        return (dom.strip() or None), user.strip()
    return _split_principal(token)


def _parse_secret_line(rest: str, dump: NxcSecretsDump) -> NxcSecret | None:
    # 1) pwdump: a SAM local account, or the LSA machine account.
    m = _PWDUMP.match(rest)
    if m:
        domain, user = _split_principal(m.group("principal"))
        if not user:
            return None
        lm = m.group("lm").lower()
        machine = user.endswith("$")
        return NxcSecret(
            username=user,
            domain=domain,
            nt_hash=m.group("nt").lower(),
            lm_hash=None if lm == EMPTY_LM else lm,
            rid=int(m.group("rid")) if m.group("rid") else None,
            machine_account=machine,
            kind="LSA machine account" if machine else "SAM",
        )

    # 2) a DCC2 cached domain logon (crack-only).
    dm = _DCC2.search(rest)
    if dm:
        domain, user = _split_principal_slash(rest.split(":", 1)[0])
        if not user:
            return None
        return NxcSecret(username=user, domain=domain, dcc2=dm.group(0), kind="LSA cached logon")

    # 3) a "principal:value" line: a cleartext service / default-password secret,
    #    unless the value is a Kerberos key or other non-credential material.
    if ":" in rest:
        principal, _, value = rest.partition(":")
        principal, value = principal.strip(), value.strip()
        if not principal or not value or _KEY_MATERIAL.match(principal):
            return None
        first = value.split(":", 1)[0].strip()
        if _SKIP_SECRET_TYPE.match(first):
            return None
        domain, user = _split_principal(principal)
        if not user:
            return None
        return NxcSecret(username=user, domain=domain, password=value, kind="LSA service secret")

    return None


def parse_nxc_secrets(raw: str) -> NxcSecretsDump:
    dump = NxcSecretsDump()
    seen: set[tuple[str, str, str]] = set()
    for raw_line in raw.splitlines():
        line = _ANSI.sub("", raw_line).strip()
        if not line:
            continue
        m = _HEADER.match(line)
        if not m:
            continue
        if dump.ip is None:
            dump.ip = m.group("ip")
        rest = m.group("rest").strip()

        # Host identity from the banner (or the hostname column as a fallback).
        nm = _NAME.search(rest)
        if nm and not dump.hostname:
            dump.hostname = nm.group("name").strip()
        dm = _DOMAIN.search(rest)
        if dm and not dump.ad_domain:
            dump.ad_domain = dm.group("domain").strip()
        osm = _OS.search(rest)
        if osm and not dump.os:
            dump.os = osm.group("os").strip()
        host_col = m.group("host")
        if not dump.hostname and host_col and host_col != dump.ip:
            dump.hostname = host_col

        low = rest.lower()
        if "dumping sam hashes" in low:
            dump.saw_sam = True
            continue
        if "dumping lsa secrets" in low:
            dump.saw_lsa = True
            continue
        # Status / auth lines ("[*]", "[+]", "[-]") aren't secrets.
        if rest.startswith("["):
            continue

        secret = _parse_secret_line(rest, dump)
        if secret is None:
            continue
        key = (
            (secret.domain or "").lower(),
            secret.username.lower(),
            secret.nt_hash or secret.password or secret.dcc2 or "",
        )
        if key in seen:
            continue
        seen.add(key)
        dump.secrets.append(secret)

    return dump
