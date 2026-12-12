"""Parse mimikatz console output into credentials.

Handles the commands that dump reusable secrets:

    sekurlsa::logonpasswords   NT hashes (msv) and any plaintext passwords
                               (wdigest / kerberos / tspkg / credman) per logon
    lsadump::sam               local account NT hashes, plus password history
    lsadump::lsa /patch        same shape as the SAM dump (User / NTLM)

Works on a `log` file or pasted console text, with several commands in one
file. Noise is dropped: Window Manager / Font Driver sessions (they only repeat
the machine account), "(null)" values, the machine account's random binary
Kerberos password, and accounts with no hash.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

EMPTY_NT = "31d6cfe0d16ae931b73c59d7e0c089c0"  # NT hash of the empty password

_COMMAND = re.compile(r"^mimikatz(?:\([^)]*\))?\s*#\s*(\S+)", re.M)
_HASH = re.compile(r"^[0-9a-fA-F]{32}$")
# Machine accounts' Kerberos "password" is random bytes printed as hex pairs.
_HEX_BLOB = re.compile(r"^(?:[0-9a-fA-F]{2}\s+){16,}[0-9a-fA-F]{2}\s*$")
_PACKAGES = ("msv", "tspkg", "wdigest", "kerberos", "ssp", "livessp", "credman", "cloudap")
_SKIP_USERS = {"wdagutilityaccount"}  # random hash, account disabled by default


@dataclass
class MimikatzCred:
    username: str
    domain: str | None
    nt_hash: str | None = None
    password: str | None = None
    previous_nt: list[str] = field(default_factory=list)
    source: str = ""  # e.g. "sekurlsa::logonpasswords (RemoteInteractive)"
    machine_account: bool = False

    @property
    def key(self) -> tuple[str, str]:
        return ((self.domain or "").lower(), self.username.lower())


@dataclass
class MimikatzDump:
    creds: list[MimikatzCred] = field(default_factory=list)
    computer: str | None = None  # NetBIOS name of the box the dump came from
    domain_fqdn: str | None = None  # AD domain the box is joined to
    commands: list[str] = field(default_factory=list)


def _value(v: str | None) -> str | None:
    v = (v or "").strip()
    return None if not v or v.lower() == "(null)" else v


def _sections(raw: str) -> list[tuple[str, str]]:
    """Split the text at each `mimikatz # command` prompt -> [(command, body)]."""
    marks = list(_COMMAND.finditer(raw))
    if not marks:
        return [("", raw)]  # bare output pasted without the prompt
    return [
        (m.group(1).lower(), raw[m.end(): marks[i + 1].start() if i + 1 < len(marks) else len(raw)])
        for i, m in enumerate(marks)
    ]


def _parse_logonpasswords(body: str, dump: MimikatzDump) -> list[MimikatzCred]:
    found: list[MimikatzCred] = []
    netbios_to_fqdn: dict[str, str] = {}

    for block in re.split(r"^Authentication Id\s*:", body, flags=re.M)[1:]:
        head = dict(
            (k.strip().lower(), v.strip())
            for k, v in re.findall(r"^([A-Za-z ]+?)\s*:\s*(.*)$", block.split("\n\t", 1)[0], re.M)
        )
        session = head.get("session", "")
        logon_type = re.sub(r"\s+from\s+\d+$", "", session).strip()

        # Walk the package sub-sections ("\tmsv :", "\tkerberos :", ...).
        package = None
        entry: dict[str, str] = {}
        entries: list[tuple[str, dict[str, str]]] = []
        for line in block.splitlines():
            pm = re.match(r"^\s*(\w+)\s*:\s*$", line)
            if pm and pm.group(1).lower() in _PACKAGES:
                if entry:
                    entries.append((package, entry))
                package, entry = pm.group(1).lower(), {}
                continue
            fm = re.match(r"^\s*\*\s*(\w+)\s*:\s*(.*)$", line)
            if fm and package:
                name, val = fm.group(1).lower(), fm.group(2)
                if name == "username" and entry:
                    entries.append((package, entry))  # credman etc. list several
                    entry = {}
                entry[name] = val
        if entry:
            entries.append((package, entry))

        nt = user = dom = None
        passwords: list[tuple[str, str, str | None]] = []  # (password, user, domain)
        for pkg, e in entries:
            u, d = _value(e.get("username")), _value(e.get("domain"))
            if pkg == "kerberos" and u and d and "." in d:
                # The kerberos package names the FQDN; msv names the NetBIOS domain.
                netbios_to_fqdn.setdefault(d.split(".")[0].upper(), d.lower())
            if pkg == "msv" and u:
                h = _value(e.get("ntlm"))
                if h and _HASH.match(h):
                    nt, user, dom = h.lower(), u, d
            pw = _value(e.get("password"))
            if not pw or not u or _HEX_BLOB.match(pw):
                continue
            if pkg == "credman":
                # A saved Windows credential for some other target: its own account.
                found.append(MimikatzCred(u, d, password=pw, source="sekurlsa::logonpasswords (credman)"))
            else:
                passwords.append((pw, u, d))

        if user:
            machine = user.endswith("$")
            cred = MimikatzCred(
                username=user, domain=dom, nt_hash=nt, machine_account=machine,
                source="sekurlsa::logonpasswords" + (f" ({logon_type})" if logon_type and not machine else ""),
            )
            # A plaintext from the same logon belongs to the same account.
            cred.password = next((pw for pw, u, _ in passwords if u.lower() == user.lower()), None)
            found.append(cred)
        else:
            for pw, u, d in passwords:
                found.append(MimikatzCred(u, d, password=pw, source="sekurlsa::logonpasswords"))

    # Rename NetBIOS domains (OSCP) to the FQDN (oscp.exam) when the dump shows it,
    # so these merge with accounts nxc / LDAP imports recorded under the FQDN.
    for c in found:
        if c.domain and c.domain.upper() in netbios_to_fqdn:
            c.domain = netbios_to_fqdn[c.domain.upper()]
        if c.machine_account and not dump.computer:
            dump.computer = c.username[:-1].upper()
            dump.domain_fqdn = c.domain if c.domain and "." in c.domain else None
    return found


def _parse_sam(body: str, dump: MimikatzDump, command: str) -> list[MimikatzCred]:
    found: list[MimikatzCred] = []
    dm = re.search(r"^Domain\s*:\s*(\S+)", body, re.M)
    local_domain = dm.group(1) if dm else None
    if local_domain and command == "lsadump::sam":
        dump.computer = dump.computer or local_domain.upper()

    for block in re.split(r"^RID\s*:", body, flags=re.M)[1:]:
        um = re.search(r"^User\s*:\s*(.+?)\s*$", block, re.M)
        if not um:
            continue
        user = um.group(1)
        hm = re.search(r"^\s*(?:Hash NTLM|NTLM)\s*:\s*([0-9a-fA-F]{32})\s*$", block, re.M)
        if not hm or user.lower() in _SKIP_USERS:
            continue
        current = hm.group(1).lower()
        history = [h.lower() for h in re.findall(r"^\s*ntlm-\s*\d+\s*:\s*([0-9a-fA-F]{32})", block, re.M)]
        found.append(MimikatzCred(
            username=user,
            domain=local_domain,
            nt_hash=current,
            previous_nt=[h for h in dict.fromkeys(history) if h != current],
            source=command,
        ))
    return found


def parse_mimikatz(raw: str) -> MimikatzDump:
    dump = MimikatzDump()
    creds: list[MimikatzCred] = []
    for command, body in _sections(raw.replace("\r\n", "\n")):
        if command:
            dump.commands.append(command)
        if command.startswith("sekurlsa::logonpasswords") or (not command and "Authentication Id" in body):
            creds += _parse_logonpasswords(body, dump)
        elif command in ("lsadump::sam", "lsadump::lsa") or (not command and re.search(r"^RID\s*:", body, re.M)):
            creds += _parse_sam(body, dump, command or "lsadump::sam")

    # One row per account: sekurlsa repeats the same logon many times.
    merged: dict[tuple[str, str], MimikatzCred] = {}
    for c in creds:
        have = merged.get(c.key)
        if have is None:
            merged[c.key] = c
            continue
        have.nt_hash = have.nt_hash or c.nt_hash
        have.password = have.password or c.password
        for h in c.previous_nt:
            if h not in have.previous_nt and h != have.nt_hash:
                have.previous_nt.append(h)
        if c.source not in have.source:
            have.source += f", {c.source}"
    dump.creds = list(merged.values())
    return dump
