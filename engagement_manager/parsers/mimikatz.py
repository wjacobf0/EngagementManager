"""Parse mimikatz console output into credentials.

Handles the commands that dump reusable secrets:

    sekurlsa::logonpasswords   NT hashes (msv) and any plaintext passwords
                               (wdigest / kerberos / tspkg / credman) per logon
    lsadump::sam               local account NT hashes, plus password history
    lsadump::lsa /patch        same shape as the SAM dump (User / NTLM)
    lsadump::secrets           the LSA secrets: the computer account hash
                               ($MACHINE.ACC) and service logon passwords (_SC_*)
    lsadump::cache             cached domain logons as MS-Cache v2 (DCC2) hashes

Works on a `log` file or pasted console text, with several commands in one
file. A Kerberos password printed as raw hex pairs (machine and gMSA accounts
have a random binary password Windows can't render as text) is kept as the
account's cleartext secret, compacted to hex, rather than dropped. Noise is
dropped: Window Manager / Font Driver sessions (they only repeat the machine
account), "(null)" values, accounts with no hash, and the LSA secrets that are
key material rather than a reusable credential (DPAPI_SYSTEM, NL$KM, a blank
DefaultPassword, and virtual service accounts like LocalSystem).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

EMPTY_NT = "31d6cfe0d16ae931b73c59d7e0c089c0"  # NT hash of the empty password

_COMMAND = re.compile(r"^mimikatz(?:\([^)]*\))?\s*#\s*(\S+)", re.M)
_HASH = re.compile(r"^[0-9a-fA-F]{32}$")
# A Kerberos "password" printed as hex pairs: machine / gMSA accounts have a
# random binary password that is the account's real cleartext secret in bytes.
_HEX_BLOB = re.compile(r"^(?:[0-9a-fA-F]{2}\s+){16,}[0-9a-fA-F]{2}\s*$")
_PACKAGES = ("msv", "tspkg", "wdigest", "kerberos", "ssp", "livessp", "credman", "cloudap")
_SKIP_USERS = {"wdagutilityaccount"}  # random hash, account disabled by default
# Virtual service logon accounts: no reusable password, so skip their _SC_ secrets.
_VIRTUAL_ACCOUNTS = {
    "localsystem", "system", "localservice", "networkservice",
    "nt authority\\system", "nt authority\\local service",
    "nt authority\\network service", "nt authority\\localservice",
    "nt authority\\networkservice",
}


@dataclass
class MimikatzCred:
    username: str
    domain: str | None
    nt_hash: str | None = None
    password: str | None = None
    dcc2: str | None = None  # MS-Cache v2 hash, hashcat-ready ($DCC2$iter#user#hash)
    previous_nt: list[str] = field(default_factory=list)
    source: str = ""  # e.g. "sekurlsa::logonpasswords (RemoteInteractive)"
    machine_account: bool = False
    password_is_hex: bool = False  # password is raw bytes shown as hex (machine/gMSA)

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
        passwords: list[tuple[str, str, str | None, bool]] = []  # (password, user, domain, is_hex)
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
            if not pw or not u:
                continue
            is_hex = bool(_HEX_BLOB.match(pw))
            if is_hex:
                # The account's real cleartext password in raw bytes; keep it
                # compacted to hex instead of dropping it (usable for silver
                # tickets / overpass-the-hash).
                pw = re.sub(r"\s+", "", pw).lower()
            if pkg == "credman":
                # A saved Windows credential for some other target: its own account.
                found.append(MimikatzCred(u, d, password=pw, password_is_hex=is_hex,
                                          source="sekurlsa::logonpasswords (credman)"))
            else:
                passwords.append((pw, u, d, is_hex))

        if user:
            machine = user.endswith("$")
            cred = MimikatzCred(
                username=user, domain=dom, nt_hash=nt, machine_account=machine,
                source="sekurlsa::logonpasswords" + (f" ({logon_type})" if logon_type and not machine else ""),
            )
            # A plaintext from the same logon belongs to the same account.
            same = next(((pw, is_hex) for pw, u, _, is_hex in passwords if u.lower() == user.lower()), None)
            if same:
                cred.password, cred.password_is_hex = same
            found.append(cred)
        else:
            for pw, u, d, is_hex in passwords:
                found.append(MimikatzCred(u, d, password=pw, password_is_hex=is_hex,
                                          source="sekurlsa::logonpasswords"))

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


def _parse_secrets(body: str, dump: MimikatzDump) -> list[MimikatzCred]:
    """Pull reusable credentials out of an `lsadump::secrets` dump.

    Two secrets carry something we can authenticate with: `$MACHINE.ACC` is the
    computer account's password (printed as an NTLM hash, with the previous one
    under old/hex), and each `_SC_<service>` secret is a service's logon
    password in cleartext. Everything else LSA stores here — DPAPI_SYSTEM,
    NL$KM, a blank DefaultPassword — is key material, not an account credential,
    so it is skipped, as are services that log on as a virtual account.
    """
    found: list[MimikatzCred] = []
    lm = re.search(r"^Local name\s*:\s*(\S+)", body, re.M)
    fm = re.search(r"^Domain FQDN\s*:\s*(\S+)", body, re.M)
    computer = lm.group(1).upper() if lm else None
    domain_fqdn = fm.group(1).lower() if fm else None
    if computer:
        dump.computer = dump.computer or computer
    if domain_fqdn:
        dump.domain_fqdn = dump.domain_fqdn or domain_fqdn

    for block in re.split(r"^Secret\s*:", body, flags=re.M)[1:]:
        name = block.splitlines()[0].strip() if block.strip() else ""
        if name.upper().startswith("$MACHINE.ACC") and computer:
            # cur/hex then old/hex each print an "NTLM:<hash>" line.
            hashes = [h.lower() for h in re.findall(r"^\s*NTLM:\s*([0-9a-fA-F]{32})", block, re.M)]
            if not hashes:
                continue
            current = hashes[0]
            found.append(MimikatzCred(
                username=computer + "$",
                domain=domain_fqdn or computer,
                nt_hash=current,
                previous_nt=[h for h in dict.fromkeys(hashes[1:]) if h != current],
                machine_account=True,
                source="lsadump::secrets ($MACHINE.ACC)",
            ))
        elif name.startswith("_SC_"):
            # "_SC_<svc> / service '<svc>' with username : <DOMAIN\\user | .\\user>"
            um = re.search(r"with username\s*:\s*(.+?)\s*$", name)
            pm = re.search(r"^\s*cur/text\s*:\s*(.*)$", block, re.M)
            password = _value(pm.group(1)) if pm else None
            account = um.group(1).strip() if um else ""
            if not password or not account or account.lower() in _VIRTUAL_ACCOUNTS:
                continue
            if "\\" in account:
                dpart, _, user = account.partition("\\")
                dpart = dpart.strip()
                # ".\" (or a bare "\") means the account is local to this box.
                domain = computer if dpart in (".", "") else dpart
                user = user.strip()
            else:
                domain, user = None, account
            if not user:
                continue
            svc = name.split("/", 1)[0].strip()[4:] or "service"
            found.append(MimikatzCred(
                username=user, domain=domain, password=password,
                source=f"lsadump::secrets (service {svc})",
            ))
    return found


def _parse_cache(body: str, dump: MimikatzDump) -> list[MimikatzCred]:
    """Pull MS-Cache v2 (DCC2) hashes out of an `lsadump::cache` dump.

    These are the domain logons Windows cached so the box can sign a user in
    while the DC is unreachable. Each is a salted, iterated hash — crackable
    offline (hashcat -m 2100) but useless for pass-the-hash — so it is stored in
    hashcat's `$DCC2$<iterations>#<user>#<hash>` form against the domain account
    it belongs to. The account is named `NETBIOS\\user`; we swap in the FQDN the
    dump's header gives so these merge with the same account from other sources.
    """
    found: list[MimikatzCred] = []
    lm = re.search(r"^Local name\s*:\s*(\S+)", body, re.M)
    fm = re.search(r"^Domain FQDN\s*:\s*(\S+)", body, re.M)
    nm = re.search(r"^Domain name\s*:\s*(\S+)", body, re.M)
    im = re.search(r"^\*\s*Iteration is set to\s+(?:default\s*\()?(\d+)", body, re.M)
    computer = lm.group(1).upper() if lm else None
    domain_fqdn = fm.group(1).lower() if fm else None
    netbios = nm.group(1).upper() if nm else None
    iterations = int(im.group(1)) if im else 10240
    if computer:
        dump.computer = dump.computer or computer
    if domain_fqdn:
        dump.domain_fqdn = dump.domain_fqdn or domain_fqdn

    for block in re.split(r"^\[NL\$\d+", body, flags=re.M)[1:]:
        um = re.search(r"^\s*User\s*:\s*(.+?)\s*$", block, re.M)
        hm = re.search(r"^\s*MsCacheV2\s*:\s*([0-9a-fA-F]{32})\s*$", block, re.M)
        if not um or not hm:
            continue
        account = um.group(1).strip()
        if "\\" in account:
            dpart, _, user = account.partition("\\")
            dpart, user = dpart.strip(), user.strip()
            domain = domain_fqdn if domain_fqdn and netbios and dpart.upper() == netbios else dpart
        else:
            domain, user = domain_fqdn or netbios, account
        if not user:
            continue
        # The DCC2 salt is the account name lowercased; hashcat wants it inline.
        dcc2 = f"$DCC2${iterations}#{user.lower()}#{hm.group(1).lower()}"
        found.append(MimikatzCred(
            username=user, domain=domain, dcc2=dcc2, source="lsadump::cache (MsCacheV2)",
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
        elif command == "lsadump::secrets" or (not command and re.search(r"^Secret\s*:", body, re.M)):
            creds += _parse_secrets(body, dump)
        elif command == "lsadump::cache" or (not command and re.search(r"^\s*MsCacheV2\s*:", body, re.M)):
            creds += _parse_cache(body, dump)

    # One row per account: sekurlsa repeats the same logon many times.
    merged: dict[tuple[str, str], MimikatzCred] = {}
    for c in creds:
        have = merged.get(c.key)
        if have is None:
            merged[c.key] = c
            continue
        have.nt_hash = have.nt_hash or c.nt_hash
        if not have.password and c.password:
            have.password, have.password_is_hex = c.password, c.password_is_hex
        have.dcc2 = have.dcc2 or c.dcc2
        for h in c.previous_nt:
            if h not in have.previous_nt and h != have.nt_hash:
                have.previous_nt.append(h)
        if c.source not in have.source:
            have.source += f", {c.source}"
    dump.creds = list(merged.values())
    return dump
