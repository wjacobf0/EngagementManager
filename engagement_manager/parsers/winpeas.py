"""Parse a winPEAS (winPEASx64.exe) scan taken on a compromised Windows host.

winPEAS prints ~150 KB of colour-coded enumeration; raw, it buries the few lines
that decide a local privilege escalation under driver tables, registry ACL dumps
and audio-codec autoruns. This pulls out the privesc- and credential-relevant
signal, the Windows counterpart to the LinPEAS parser:

    * the box itself      -- OS name/build, hostname, AD domain, current user
    * its addresses       -- the per-interface IPv4s, to match or create the host
    * token privileges     -- the dangerous ones a shell can turn into SYSTEM
                             (SeImpersonate/PrintSpoofer, SeBackup, SeDebug, ...)
    * AlwaysInstallElevated -- the HKLM+HKCU MSI-as-SYSTEM misconfig, when set
    * modifiable services   -- services whose *config* (binPath) you can rewrite,
                             not the harmless per-user Start/Stop entries
    * AutoLogon creds       -- the DefaultUserName/DefaultPassword registry logon
    * WDigest in LSASS      -- UseLogonCredential=1, so plaintext sits in memory
    * captured NTLM hashes  -- the NetNTLMv1/v2 the SSP challenge check prints
    * writable executables  -- exes in non-default folders the user can overwrite

Everything is anchored on winPEAS' own section text (after the ANSI colour codes
are stripped), so the banner art and the mass of informational lines are
ignored. Anything not recognised is simply left out rather than guessed at.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..known_exploits import win_build

# SGR colour codes winPEAS wraps almost every token in (incl. 24-bit `38;2;r;g;b`).
_ANSI = re.compile(r"\x1b\[[0-9;]*m")

# Token privileges that take a plain user shell to SYSTEM. winPEAS lists every
# privilege the token *holds*; a disabled one is still exploitable, because the
# holding process enables it itself with AdjustTokenPrivileges, so presence --
# not the enabled/disabled state -- is the finding. Each maps to how it is abused.
DANGEROUS_PRIVILEGES: dict[str, str] = {
    "SeImpersonatePrivilege":
        "Impersonate a SYSTEM token via a Potato (PrintSpoofer / GodPotato / "
        "JuicyPotatoNG) and spawn a SYSTEM process.",
    "SeAssignPrimaryTokenPrivilege":
        "Same Potato family as SeImpersonate: assign a stolen SYSTEM token to a "
        "new process.",
    "SeDebugPrivilege":
        "Open any process: inject into or dump LSASS (mimikatz), or migrate into "
        "a SYSTEM process.",
    "SeBackupPrivilege":
        "Read any file regardless of its DACL: copy the SAM/SYSTEM hives (or "
        "ntds.dit on a DC) and extract hashes offline.",
    "SeRestorePrivilege":
        "Write any file or registry key: overwrite a service binary / an Image "
        "File Execution Options debugger and run code as SYSTEM.",
    "SeTakeOwnershipPrivilege":
        "Take ownership of any object, then grant yourself write and replace a "
        "privileged binary.",
    "SeLoadDriverPrivilege":
        "Load a driver: register a known-vulnerable signed driver (BYOVD) for "
        "kernel code execution.",
    "SeTcbPrivilege":
        "Act as part of the OS: craft a token with SYSTEM group membership.",
    "SeCreateTokenPrivilege":
        "Forge an arbitrary token (incl. SYSTEM) and impersonate it.",
    "SeManageVolumePrivilege":
        "Gain full access to a volume: an arbitrary-file-read/write primitive "
        "(e.g. overwrite a DLL a service loads).",
    "SeRelabelPrivilege":
        "Change object integrity labels to tamper with higher-integrity objects.",
}

# Service-ACL rights that let you rewrite the service configuration (its binPath),
# as opposed to the GenericExecute/Start/Stop winPEAS also lists for the per-user
# service instances on every box -- those cannot change what the service runs.
_SERVICE_MODIFY = re.compile(
    r"all\s*access|generic\s*all|generic\s*write|change\s*config|write_?dac|"
    r"write\s*owner|writedata|full\s*control|set\s*value",
    re.I,
)


@dataclass
class TokenPrivilege:
    name: str
    state: str  # winPEAS' raw state text, e.g. "SE_PRIVILEGE_ENABLED" / "DISABLED"

    @property
    def enabled(self) -> bool:
        s = self.state.upper()
        return "ENABLED" in s and "DISABLED" not in s

    @property
    def is_dangerous(self) -> bool:
        return self.name in DANGEROUS_PRIVILEGES

    @property
    def abuse(self) -> str | None:
        return DANGEROUS_PRIVILEGES.get(self.name)


@dataclass
class ModifiableService:
    name: str
    perms: str     # the permission token(s), e.g. "GenericExecute"
    actions: str   # winPEAS' parenthesised note, e.g. "Start/Stop"

    @property
    def can_modify_config(self) -> bool:
        """Can the service's binPath be rewritten (a real SYSTEM privesc), or is
        this only the Start/Stop GenericExecute winPEAS lists for every box?"""
        return bool(_SERVICE_MODIFY.search(self.perms) or _SERVICE_MODIFY.search(self.actions))


@dataclass
class AutoLogon:
    domain: str | None = None
    username: str | None = None
    password: str | None = None

    @property
    def usable(self) -> bool:
        """A stored AutoLogon password is a directly usable plaintext credential."""
        return bool(self.password)


@dataclass
class NtlmHash:
    hash: str
    version: str  # "NetNTLMv2" / "NetNTLMv1"

    @property
    def username(self) -> str | None:
        """The account the challenge/response was computed for (`user::DOMAIN:...`)."""
        return self.hash.split("::", 1)[0] or None if "::" in self.hash else None

    @property
    def hashcat_mode(self) -> str:
        return "5600" if "v2" in self.version.lower() else "5500"


@dataclass
class WritableExe:
    path: str
    rights: str  # winPEAS' ACL note, e.g. "yoshi [Allow: AllAccess]"


@dataclass
class WinpeasResult:
    os_name: str | None = None          # "Microsoft Windows Server 2022 Standard"
    os_version: str | None = None       # "10.0.20348 N/A Build 20348"
    hostname: str | None = None
    domain: str | None = None           # AD domain, e.g. "medtech.com"
    part_of_domain: bool = False
    current_user: str | None = None
    local_ips: list[str] = field(default_factory=list)
    privileges: list[TokenPrivilege] = field(default_factory=list)
    always_install_elevated: bool = False
    modifiable_services: list[ModifiableService] = field(default_factory=list)
    autologon: AutoLogon | None = None
    wdigest_enabled: bool = False
    lsa_protection_enabled: bool = False
    credential_guard_enabled: bool = False
    cached_logons_count: int | None = None
    ntlm_hashes: list[NtlmHash] = field(default_factory=list)
    writable_exes: list[WritableExe] = field(default_factory=list)
    _banner: bool = False

    @property
    def build(self) -> int | None:
        """Windows build number, read from the OS version line (e.g. 20348)."""
        return win_build(self.os_version) or win_build(self.os_name)

    @property
    def os_summary(self) -> str | None:
        """A one-line OS string for the Host.os field."""
        if not self.os_name:
            return None
        build = self.build
        return f"{self.os_name} (build {build})" if build else self.os_name

    @property
    def dangerous_privileges(self) -> list[TokenPrivilege]:
        return [p for p in self.privileges if p.is_dangerous]

    @property
    def config_modifiable_services(self) -> list[ModifiableService]:
        return [s for s in self.modifiable_services if s.can_modify_config]

    @property
    def is_winpeas(self) -> bool:
        """Did this look like winPEAS output at all?"""
        return bool(
            self._banner or self.os_name or self.privileges
            or self.modifiable_services or self.ntlm_hashes
        )


def strip_ansi(text: str) -> str:
    return _ANSI.sub("", text)


def _slice(text: str, start: str, *ends: str) -> str:
    """Substring from the first `start` anchor to the first following `end` anchor."""
    i = text.find(start)
    if i < 0:
        return ""
    rest = text[i + len(start):]
    cut = min((p for p in (rest.find(e) for e in ends) if p >= 0), default=len(rest))
    return rest[:cut]


def _first(pattern: str, text: str, flags: int = 0) -> str | None:
    m = re.search(pattern, text, flags)
    return m.group(1).strip() if m else None


# winPEAS writes reserved addresses (loopback, link-local, broadcast, "any") on
# its interface lines too; none of them identify the host.
def _routable(ip: str) -> bool:
    return not (
        ip.startswith(("127.", "169.254.", "0.", "255."))
        or ip == "0.0.0.0"
        or ip.endswith(".255")
    )


def _parse_system(text: str, res: WinpeasResult) -> None:
    res.os_name = _first(r"OS Name:\s*(.+)", text)
    res.os_version = _first(r"OS Version:\s*(.+)", text)
    res.hostname = _first(r"Hostname:\s*(\S.*)", text)
    res.domain = _first(r"Domain Name:\s*(\S.*)", text)
    part = _first(r"PartOfDomain:\s*(\w+)", text)
    res.part_of_domain = (part or "").lower() == "true"
    res.current_user = _first(r"Current user:\s*(\S+)", text)


def _parse_ips(text: str) -> list[str]:
    """The host's own IPv4 addresses, read from the network-interface block.

    Each interface prints `name[MAC]: <ipv4>, <ipv6> / <mask>`, so the address
    right after `]:` is the interface's own IPv4 -- distinct from the ARP "known
    hosts" rows below it. Reserved addresses (loopback, link-local, broadcast)
    are dropped so only addresses that can match or create a host survive.
    """
    section = _slice(
        text, "Network Ifaces and known hosts",
        "Current TCP Listening Ports", "Current UDP Listening Ports", "Firewall Rules",
    ) or text
    ips: list[str] = []
    for m in re.finditer(r"\]:\s*(\d{1,3}(?:\.\d{1,3}){3})\b", section):
        ip = m.group(1)
        if _routable(ip) and ip not in ips:
            ips.append(ip)
    return ips


def _parse_privileges(text: str) -> list[TokenPrivilege]:
    section = _slice(
        text, "Current Token privileges",
        "Clipboard text", "Logged users", "Display information about local users",
    )
    out: list[TokenPrivilege] = []
    for m in re.finditer(r"^\s*(Se[A-Za-z]+Privilege):\s*(.+?)\s*$", section, re.M):
        out.append(TokenPrivilege(name=m.group(1), state=m.group(2)))
    return out


def _parse_always_install_elevated(text: str) -> bool:
    section = _slice(
        text, "Checking AlwaysInstallElevated",
        "Checking", "PowerShell Settings", "══════",
    )
    low = section.lower()
    if not section or "isn't available" in low or "not available" in low:
        return False
    # winPEAS only flags it when both HKLM and HKCU are set; it then prints the
    # value or an explicit "available".
    return bool(re.search(r"set to 1|is available|alwaysinstallelevated!|enabled", low))


def _parse_modifiable_services(text: str) -> list[ModifiableService]:
    section = _slice(
        text, "LOOKS LIKE YOU CAN MODIFY OR START/STOP SOME SERVICE",
        "Looking if you can modify any service registry",
        "Looking for AutoRuns", "Checking write permissions in PATH",
    )
    out: list[ModifiableService] = []
    for line in section.splitlines():
        m = re.match(r"\s*([A-Za-z0-9._-]+):\s*([A-Za-z/ ]+?)\s*\(([^)]*)\)\s*$", line)
        if m:
            out.append(ModifiableService(name=m.group(1), perms=m.group(2).strip(),
                                         actions=m.group(3).strip()))
    return out


def _parse_autologon(text: str) -> AutoLogon | None:
    section = _slice(
        text, "Looking for AutoLogon credentials",
        "Password Policies", "Print Logon Sessions", "══════",
    )
    if not section or "some autologon credentials were found" not in section.lower():
        # winPEAS prints the "found" banner only when a DefaultUserName is set.
        if not re.search(r"DefaultUserName\s*:\s*\S", section):
            return None
    al = AutoLogon(
        domain=_first(r"DefaultDomainName\s*:\s*(\S.*)", section),
        username=_first(r"DefaultUserName\s*:\s*(\S.*)", section),
        password=_first(r"DefaultPassword\s*:\s*(\S.*)", section),
    )
    return al if (al.username or al.password) else None


def _parse_credential_posture(text: str, res: WinpeasResult) -> None:
    wd = _slice(text, "Wdigest", "LSA Protection", "══════")
    res.wdigest_enabled = bool(re.search(r"Wdigest is enabled", wd, re.I))
    lsa = _slice(text, "LSA Protection", "Credentials Guard", "══════")
    res.lsa_protection_enabled = "lsa protection is enabled" in lsa.lower()
    cg = _slice(text, "Credentials Guard", "Cached Creds", "══════")
    res.credential_guard_enabled = bool(re.search(r"CredentialGuard is enabled", cg, re.I))
    count = _first(r"cachedlogonscount is (\d+)", text)
    res.cached_logons_count = int(count) if count else None


def _parse_ntlm_hashes(text: str) -> list[NtlmHash]:
    section = _slice(
        text, "Enumerating Security Packages Credentials",
        "Registry permissions", "Browsers Information", "════════════",
    ) or text
    out: list[NtlmHash] = []
    seen: set[str] = set()
    for m in re.finditer(
        r"Version:\s*(NetNTLM\w*)\s*\r?\n\s*Hash:\s*(\S+)", section, re.I
    ):
        version, value = m.group(1), m.group(2)
        if value not in seen:
            seen.add(value)
            out.append(NtlmHash(hash=value, version=version))
    return out


def _parse_writable_exes(text: str) -> list[WritableExe]:
    """Executables in non-default folders the current user can overwrite.

    A writable exe that a privileged service or scheduled task runs is a direct
    privesc. The Recycle Bin copies and winPEAS' own binary are noise -- the
    former aren't executed by anything, the latter is what the operator just
    dropped -- so they are dropped.
    """
    section = _slice(
        text, "Searching executable files in non-default folders",
        "Looking for Linux shells", "══════", "/---------",
    )
    out: list[WritableExe] = []
    seen: set[str] = set()
    for m in re.finditer(r'File Permissions "([^"]+\.exe)":\s*(.+)', section):
        path, rights = m.group(1), m.group(2).strip()
        low = path.lower()
        if "$recycle.bin" in low or "winpeas" in low or path in seen:
            continue
        seen.add(path)
        out.append(WritableExe(path=path, rights=rights))
    return out


def parse_winpeas(raw: str) -> WinpeasResult:
    text = strip_ansi(raw)
    res = WinpeasResult()
    res._banner = bool(re.search(r"winPEAS", text, re.I))

    _parse_system(text, res)
    res.local_ips = _parse_ips(text)
    res.privileges = _parse_privileges(text)
    res.always_install_elevated = _parse_always_install_elevated(text)
    res.modifiable_services = _parse_modifiable_services(text)
    res.autologon = _parse_autologon(text)
    _parse_credential_posture(text, res)
    res.ntlm_hashes = _parse_ntlm_hashes(text)
    res.writable_exes = _parse_writable_exes(text)
    return res
