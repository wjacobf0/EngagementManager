"""Parse a LinPEAS (linpeas.sh) scan taken on a compromised Linux host.

LinPEAS prints ~150 KB of colour-coded enumeration; raw, it is unreadable and
burying the few lines that matter. This pulls out the privesc-relevant signal:

    * the box itself      -- kernel, distro, hostname, current user, sudo version
    * its addresses       -- from the `inet` lines, to match or create the host
    * kernel LPE leads     -- the linux-exploit-suggester `[+] [CVE-...]` blocks
    * SUID exploit hints   -- the `/path  --->  ...(CVE-...)` lines LinPEAS flags
    * dangerous caps       -- file capabilities beyond the harmless cap_net_raw
    * sudo rights          -- any `sudo -l` entitlement (ALL / NOPASSWD)
    * debug ports          -- a JDWP (Java) debug agent on a socket; root-owned
                             ones are a direct local root via `jdb`

Everything is anchored on LinPEAS' own section text (after the ANSI colour codes
are stripped), so the banner art and the mass of informational lines are
ignored. Anything not recognised is simply left out rather than guessed at.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# SGR colour codes LinPEAS wraps almost every token in (incl. 24-bit `38;2;r;g;b`).
_ANSI = re.compile(r"\x1b\[[0-9;]*m")

# File capabilities that actually help an attacker; cap_net_raw / cap_net_bind
# (ping, mtr, gst-ptp-helper) are on every stock box and are not a finding.
DANGEROUS_CAPS = {
    "cap_setuid", "cap_setgid", "cap_dac_override", "cap_dac_read_search",
    "cap_sys_admin", "cap_sys_ptrace", "cap_sys_module", "cap_sys_rawio",
    "cap_chown", "cap_fowner", "cap_mknod", "cap_sys_boot", "cap_sys_time",
    "cap_fsetid", "cap_linux_immutable",
}

# Distro tokens LinPEAS embeds in its exploit hints / linux-exploit-suggester
# tags, used to drop a lead that is explicitly for a different distribution.
_DISTROS = {
    "ubuntu", "debian", "rhel", "redhat", "centos", "suse", "fedora",
    "mint", "manjaro", "rocky", "alma",
}

# A Java process running with the JDWP debug agent on a socket
# (`-Xrunjdwp:transport=dt_socket` or `-agentlib:jdwp=transport=dt_socket`).
# Anyone who can reach the port runs code inside that process via `jdb`, so a
# root-owned one is a direct local root. LinPEAS only prints it in the ps dump,
# where it is easy to miss; `transport=dt_socket` appears nowhere else, so the
# signature is safe to grep for across the whole output.
_JDWP = re.compile(r"jdwp.{0,40}?transport=dt_socket|transport=dt_socket.{0,40}?jdwp", re.I)


def _ver(text: str) -> tuple[int, ...]:
    """The leading dotted-number version in `text` as a comparable int tuple.

    '5.15.0-52-generic' -> (5, 15, 0); '4.10' -> (4, 10); '5.1.17' -> (5, 1, 17).
    Returns () when there is no number, so callers can treat it as "unknown".
    """
    m = re.search(r"(\d+(?:\.\d+)+)", text)
    if m:
        return tuple(int(x) for x in m.group(1).split("."))
    m = re.search(r"(\d+)", text)
    return (int(m.group(1)),) if m else ()


def _kernel_build(text: str) -> tuple[tuple[int, ...], int | None]:
    """Split a kernel string into its upstream version and its distro ABI.

    '5.15.0-52-generic' -> ((5, 15, 0), 52); '4.10' -> ((4, 10), None).

    On Ubuntu/Debian LTS the upstream number is frozen for the whole release and
    every security backport bumps only the ABI (the `-NN`). So that suffix, not
    the upstream number, is the real "has this been patched" signal — a host on
    `-52` has 25 rounds of fixes a `-27` exploit was written against. Parse it so
    callers can compare it instead of dropping it.
    """
    base = _ver(text)
    m = re.search(r"\d+(?:\.\d+)+-(\d+)", text)
    return base, (int(m.group(1)) if m else None)


@dataclass
class KernelExploit:
    cve: str
    title: str
    exposure: str | None = None   # LinPEAS' guess: "probable" / "less probable" / ...
    tags: str | None = None       # affected distro/kernel, e.g. "ubuntu=(22.04){...}"
    url: str | None = None        # download URL for the PoC
    comments: str | None = None   # caveats (e.g. "unprivileged_userns_clone=1 required")

    @property
    def likely(self) -> bool:
        """linux-exploit-suggester's strongest routine verdict for this entry."""
        exp = (self.exposure or "").lower()
        return "probable" in exp and "less" not in exp

    def matches_os(self, distro_name: str | None, distro_version: str | None) -> bool | None:
        """Do this entry's tags name the detected distro+version?

        True  -> the tags list the detected distro and a matching version.
        False -> the tags constrain the distro but to other versions only.
        None  -> can't tell (no tags, or they don't mention this distro). These
                 are kept, because many kernel LPEs (PwnKit, DirtyPipe) are
                 distro-independent and the tags are only illustrative.
        """
        if not self.tags or not distro_name:
            return None
        tags = self.tags.lower()
        m = re.search(rf"{re.escape(distro_name)}\s*=\s*\(?([0-9.|]+)\)?", tags)
        if not m:
            return None  # distro not named in the tags: unknown, don't exclude
        if not distro_version:
            return True
        major = distro_version.split(".")[0]
        return any(v == distro_version or v == major for v in m.group(1).split("|"))

    def _tag_build(self) -> tuple[tuple[int, ...], int | None]:
        """The specific kernel build named in the tags (LES tests one build).

        'ubuntu=(22.04){kernel:5.15.0-27-generic}' -> ((5, 15, 0), 27).
        """
        if not self.tags:
            return (), None
        m = re.search(r"kernel:(\S+)", self.tags)
        return _kernel_build(m.group(1)) if m else ((), None)

    def verdict(
        self,
        distro_name: str | None,
        distro_version: str | None,
        host_build: tuple[tuple[int, ...], int | None] = ((), None),
    ) -> str:
        """How this lead stands against the detected host:

        'mismatch' -> the tags name this distro but other versions only.
        'patched'  -> the host runs a newer build of the same kernel line than
                      the one linux-exploit-suggester tagged as vulnerable, so on
                      Ubuntu/Debian the fix has almost certainly been backported.
        'fits'     -> nothing in the tags rules it out.

        'mismatch' and 'patched' are both demoted, never dropped: the tags are
        illustrative and distro-independent LPEs (PwnKit, DirtyPipe) are only
        loosely tagged, so the operator still gets to see and dismiss them.
        """
        if self.matches_os(distro_name, distro_version) is False:
            return "mismatch"
        base, abi = self._tag_build()
        hbase, habi = host_build
        if base and base == hbase and abi is not None and habi is not None and habi > abi:
            return "patched"
        return "fits"


@dataclass
class SuidHint:
    path: str
    hint: str  # text LinPEAS printed after the `--->` (names the exploit / CVE)

    @property
    def cves(self) -> list[str]:
        return re.findall(r"CVE-\d{4}-\d{4,7}", self.hint)

    @property
    def segments(self) -> list[tuple[str, str]]:
        """The CVE-bearing parts of the hint as (segment text, CVE) pairs.

        LinPEAS packs several leads into one hint, e.g.
        'Linux4.10_to_5.1.17(CVE-2019-13272)/rhel_6(CVE-2011-1485)/Generic_CVE-2021-4034'.
        """
        out = []
        for seg in self.hint.split("/"):
            m = re.search(r"CVE-\d{4}-\d{4,7}", seg)
            if m:
                out.append((seg.strip(), m.group(0)))
        return out

    def _relevant(self, kernel: tuple[int, ...], distro_name: str | None):
        """Segments left after the kernel-range and distro filters, each tagged
        'confirmed' or 'version-gated'.

        A segment naming a kernel range (`4.10_to_5.1.17`) is dropped when the
        detected kernel falls outside it; one naming a different distro
        (`rhel_6`) is dropped too. Of what survives, a segment carrying an
        explicit package-version bound (`snapd<2.37`) is 'version-gated' — it
        fires only below that version, which LinPEAS can't tell us, so it is not
        a confirmed lead. Everything else is 'confirmed'.
        """
        for name, cve in self.segments:
            rng = re.search(r"(\d+(?:\.\d+)+)[ _]to[ _](\d+(?:\.\d+)+)", name, re.I)
            if rng and kernel and not (_ver(rng.group(1)) <= kernel <= _ver(rng.group(2))):
                continue
            named = {d for d in _DISTROS if d in name.lower()}
            if named and distro_name and distro_name not in named:
                continue
            gated = bool(re.search(r"[<>]=?\s*\d", name))
            yield name, cve, ("version-gated" if gated else "confirmed")

    def applicable(self, kernel: tuple[int, ...], distro_name: str | None) -> list[tuple[str, str]]:
        """Segments that fit the detected kernel/distro with no unverifiable
        package-version bound — the leads worth chasing as-is."""
        return [(n, c) for n, c, kind in self._relevant(kernel, distro_name) if kind == "confirmed"]

    def version_gated(self, kernel: tuple[int, ...], distro_name: str | None) -> list[tuple[str, str]]:
        """Segments that fit the kernel/distro but fire only below a package
        version LinPEAS doesn't report (e.g. `snapd<2.37`): verify, don't trust."""
        return [(n, c) for n, c, kind in self._relevant(kernel, distro_name) if kind == "version-gated"]

    @staticmethod
    def version_bound(segment: str) -> str | None:
        """The `pkg<ver` bound in a segment, e.g. 'snapd<2.37', or None.

        LinPEAS wraps these in a longer token ('Ubuntu_snapd<2.37_dirty_sock'),
        so the package is the word right before the operator and the version
        stops at the first non-version character (underscores aren't part of it).
        """
        m = re.search(r"([A-Za-z][A-Za-z0-9.+-]*)\s*([<>]=?)\s*([0-9][0-9A-Za-z.]*)", segment)
        return f"{m.group(1)}{m.group(2)}{m.group(3)}" if m else None


@dataclass
class Capability:
    path: str
    caps: str  # e.g. "cap_setuid+ep" or "cap_net_raw=ep"

    @property
    def names(self) -> list[str]:
        return re.findall(r"cap_[a-z_]+", self.caps)

    @property
    def is_dangerous(self) -> bool:
        return any(n in DANGEROUS_CAPS for n in self.names)


@dataclass
class DebugProcess:
    """A running process exposing a JDWP (Java) debug agent on a socket."""
    user: str
    pid: str
    port: str | None = None   # from `address=[host:]PORT`
    bind: str | None = None   # the host part of `address=`, if the agent names one
    command: str = ""         # the process command line (debugger entry point)

    @property
    def as_root(self) -> bool:
        return self.user.lower() == "root"


@dataclass
class LinpeasResult:
    kernel: str | None = None          # "5.15.0-52-generic"
    os_line: str | None = None         # full "Linux version ..." line
    distro: str | None = None          # "Ubuntu 22.04.1 LTS"
    hostname: str | None = None
    current_user: str | None = None    # "uid=1001(dev) gid=1001(dev) groups=1001(dev)"
    sudo_version: str | None = None
    local_ips: list[str] = field(default_factory=list)
    kernel_exploits: list[KernelExploit] = field(default_factory=list)
    suid_hints: list[SuidHint] = field(default_factory=list)
    capabilities: list[Capability] = field(default_factory=list)
    sudo_rights: list[str] = field(default_factory=list)
    debug_processes: list[DebugProcess] = field(default_factory=list)

    @property
    def os_summary(self) -> str | None:
        """A one-line OS string for the Host.os field."""
        if self.distro and self.kernel:
            return f"{self.distro} (kernel {self.kernel})"
        return self.distro or (f"Linux {self.kernel}" if self.kernel else None)

    @property
    def distro_name(self) -> str | None:
        """Lowercased distro name, e.g. 'ubuntu' from 'Ubuntu 22.04.1 LTS'."""
        if not self.distro:
            return None
        m = re.match(r"([A-Za-z][A-Za-z ]*?)\s*\d", self.distro)
        return (m.group(1).strip() if m else self.distro.split()[0]).lower()

    @property
    def distro_version(self) -> str | None:
        """Major.minor distro version, e.g. '22.04' from 'Ubuntu 22.04.1 LTS'."""
        m = re.search(r"(\d+(?:\.\d+)?)", self.distro or "")
        return m.group(1) if m else None

    @property
    def kernel_version(self) -> tuple[int, ...]:
        """Comparable kernel tuple, e.g. (5, 15, 0) from '5.15.0-52-generic'."""
        return _ver(self.kernel or "")

    @property
    def kernel_build(self) -> tuple[tuple[int, ...], int | None]:
        """Upstream kernel tuple and distro ABI, e.g. ((5, 15, 0), 52)."""
        return _kernel_build(self.kernel or "")

    @property
    def dangerous_capabilities(self) -> list[Capability]:
        return [c for c in self.capabilities if c.is_dangerous]

    @property
    def root_debug_processes(self) -> list[DebugProcess]:
        return [p for p in self.debug_processes if p.as_root]

    @property
    def exploit_suids(self) -> list[SuidHint]:
        """SUID hints that name a CVE (the ones worth chasing, not the GTFO noise)."""
        return [s for s in self.suid_hints if s.cves]

    @property
    def is_linpeas(self) -> bool:
        """Did this look like LinPEAS output at all?"""
        return bool(self.kernel or self.os_line or self.kernel_exploits or self.suid_hints)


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


def _parse_kernel_exploits(text: str) -> list[KernelExploit]:
    # linux-exploit-suggester block; bounded so the earlier "[+] /usr/bin/ping"
    # lines and later sections can't leak in.
    section = _slice(
        text,
        "Executing Linux Exploit Suggester",
        "\nProtections", "Kernel Modules Information", "CVE-2025-38352",
    )
    if not section:
        return []
    out: list[KernelExploit] = []
    # Each entry starts "[+] [CVE-....] <title>" and runs to the next "[+] [".
    starts = list(re.finditer(r"\[\+\]\s*\[(CVE-\d{4}-\d{4,7})\]\s*(.+)", section))
    for idx, m in enumerate(starts):
        end = starts[idx + 1].start() if idx + 1 < len(starts) else len(section)
        body = section[m.end():end]
        out.append(KernelExploit(
            cve=m.group(1),
            title=m.group(2).strip(),
            exposure=_first(r"Exposure:\s*(.+)", body),
            tags=_first(r"Tags:\s*(.+)", body),
            url=_first(r"Download URL:\s*(\S+)", body),
            comments=_first(r"Comments:\s*(.+)", body),
        ))
    return out


def _parse_suid_hints(text: str) -> list[SuidHint]:
    section = _slice(text, "SUID - Check easy privesc", "\nSGID", "Capabilities")
    source = section or text  # fall back to the whole file; `--->` is SUID-only anyway
    seen: set[str] = set()
    out: list[SuidHint] = []
    for m in re.finditer(r"(/\S+)\s+--->\s+(.+)", source):
        path, hint = m.group(1), m.group(2).strip()
        if path in seen:
            continue
        seen.add(path)
        out.append(SuidHint(path=path, hint=hint))
    return out


def _parse_capabilities(text: str) -> list[Capability]:
    section = _slice(text, "Files with capabilities", "Users with capabilities",
                     "Checking misconfigurations of ld.so")
    out: list[Capability] = []
    for line in section.splitlines():
        m = re.match(r"(/\S+)\s+(\S*cap_[a-z_,]+\S*)\s*$", line.strip())
        if m:
            out.append(Capability(path=m.group(1), caps=m.group(2)))
    return out


def _parse_sudo_rights(text: str) -> list[str]:
    section = _slice(
        text,
        "Checking 'sudo -l'",
        "Checking sudo tokens", "Checking Pkexec",
    )
    out: list[str] = []
    for line in section.splitlines():
        s = line.strip()
        # A real `sudo -l` entitlement: "(ALL : ALL) ALL", "(root) NOPASSWD: /x".
        if re.search(r"NOPASSWD:", s) or re.match(r"\((ALL|root|%?\w[\w\\ ]*)\s*[:)]", s):
            out.append(s)
    return out


def _parse_debug_ports(text: str) -> list[DebugProcess]:
    """Processes exposing a JDWP debug agent, read from the ps dump.

    The signature (`transport=dt_socket` next to `jdwp`) is unique to a real
    debug agent, so the whole output is scanned rather than a single section. The
    owning user and PID are the first two ps columns; `address=[host:]PORT` gives
    the listener. Deduped by (user, pid) in case ps is printed more than once.
    """
    out: list[DebugProcess] = []
    seen: set[tuple[str, str]] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not _JDWP.search(line):
            continue
        # BSD ps: USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND...
        m = re.match(
            r"(\S+)\s+(\d+)\s+[\d.]+\s+[\d.]+\s+\d+\s+\d+\s+\S+\s+\S+\s+\S+\s+[\d:]+\s+(.+)$",
            line,
        )
        if m:
            user, pid, cmd = m.group(1), m.group(2), m.group(3)
        else:
            m2 = re.match(r"(\S+)\s+(\d+)\b", line)
            if not m2:
                continue
            user, pid = m2.group(1), m2.group(2)
            cmd = line[m2.end():]
        if (user, pid) in seen:
            continue
        seen.add((user, pid))
        # Drop any ps forest-tree art ("\_", "|") left on the command.
        cmd = re.sub(r"^[\s_|\\]+", "", cmd).strip()
        addr = re.search(r"address=(?:(\[?[\w.:*-]+\]?):)?(\d+)", line)
        bind = addr.group(1) if addr else None
        port = addr.group(2) if addr else None
        out.append(DebugProcess(user=user, pid=pid, port=port, bind=bind, command=cmd))
    return out


def parse_linpeas(raw: str) -> LinpeasResult:
    text = strip_ansi(raw)
    res = LinpeasResult()

    res.os_line = _first(r"OS:\s*(Linux version .+)", text)
    res.kernel = _first(r"Linux version (\S+)", text)
    res.distro = _first(r"Description:\s*(.+)", text)
    res.hostname = _first(r"Hostname:\s*(\S.*)", text)
    res.current_user = _first(r"User & Groups:\s*(uid=\S.*)", text)
    # Header line "Sudo version" has no number; the real line does.
    res.sudo_version = _first(r"Sudo version (\d\S*)", text)

    ips: list[str] = []
    for m in re.finditer(r"\binet (\d{1,3}(?:\.\d{1,3}){3})\b", text):
        ip = m.group(1)
        if not ip.startswith("127.") and ip not in ips:
            ips.append(ip)
    res.local_ips = ips

    res.kernel_exploits = _parse_kernel_exploits(text)
    res.suid_hints = _parse_suid_hints(text)
    res.capabilities = _parse_capabilities(text)
    res.sudo_rights = _parse_sudo_rights(text)
    res.debug_processes = _parse_debug_ports(text)
    return res
