"""Parse socket listings taken on a compromised host, for when nmap can't run.

Handles
    Windows  netstat -ano            Proto  Local  Foreign  State  PID
    Linux    netstat -ano / -tulpn   Proto  Recv-Q Send-Q  Local  Foreign  State  [PID/Program]
    Linux    ss -tulpn / -tuapn      Netid  State  Recv-Q Send-Q  Local  Peer  [users:(("prog",pid=N,..))]

Each line is read by shape rather than fixed columns: the protocol is the first
token, the first two host:port tokens are the local and remote address, and a
known state word is the state. Header lines and anything unrecognised are
skipped.

Listening sockets become the host's open ports, keeping which address they are
bound to: a service bound only to 127.0.0.1 is invisible to nmap from outside
and needs a port forward, and a bind on an unfamiliar address means a second
network interface. Established connections name neighbours this host talks to.
"""
from __future__ import annotations

import ipaddress
import re
from collections import Counter
from dataclasses import dataclass, field

_LISTEN = {"LISTEN", "LISTENING"}
_CONNECTED = {"ESTABLISHED", "TIME_WAIT", "CLOSE_WAIT", "SYN_SENT", "SYN_RECEIVED", "SYN_RECV",
              "FIN_WAIT_1", "FIN_WAIT_2", "FIN_WAIT1", "FIN_WAIT2", "LAST_ACK", "CLOSING", "ESTAB"}
_UDP_BOUND = {None, "UNCONN"}
_ADDR = re.compile(r"^(?P<host>.*):(?P<port>\d+|\*)$")
_EPHEMERAL = 49152  # IANA dynamic range; UDP sockets here are client noise


@dataclass
class Listener:
    proto: str  # tcp | udp
    port: int
    addresses: set[str] = field(default_factory=set)  # bound addresses, "*" = all interfaces
    pid: str | None = None
    program: str | None = None

    @property
    def scope(self) -> str:
        """all | loopback | specific (bound only to particular non-loopback addresses)."""
        if "*" in self.addresses:
            return "all"
        if all(_is_loopback(a) for a in self.addresses):
            return "loopback"
        return "specific"


@dataclass
class Connection:
    proto: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    state: str
    pid: str | None = None


@dataclass
class NetstatResult:
    listeners: list[Listener] = field(default_factory=list)
    connections: list[Connection] = field(default_factory=list)
    local_ips: list[str] = field(default_factory=list)  # this host's addresses, most used first
    lines_read: int = 0


def _is_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip.split("%")[0]).is_loopback
    except ValueError:
        return ip.lower() == "localhost"


def _is_link_local(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip.split("%")[0]).is_link_local
    except ValueError:
        return False


def _is_wildcard(ip: str) -> bool:
    return ip in ("*", "0.0.0.0", "::", "")


def _split_addr(token: str) -> tuple[str, int | None] | None:
    m = _ADDR.match(token)
    if not m:
        return None
    host = m.group("host").strip("[]")
    port = None if m.group("port") == "*" else int(m.group("port"))
    return host, port


def _pid_program(tokens: list[str]) -> tuple[str | None, str | None]:
    """PID (and program name when the tool prints one) from the trailing tokens."""
    for tok in reversed(tokens):
        m = re.search(r'\("([^"]+)",pid=(\d+)', tok)  # ss: users:(("sshd",pid=812,fd=3))
        if m:
            return m.group(2), m.group(1)
        m = re.match(r"^(\d+)/(.+)$", tok)  # netstat -p: 812/sshd
        if m:
            return m.group(1), m.group(2)
        if tok.isdigit():  # Windows -ano: bare PID
            return tok, None
        if tok == "-":
            return None, None
    return None, None


def parse_netstat(raw: str) -> NetstatResult:
    result = NetstatResult()
    listeners: dict[tuple[str, int], Listener] = {}
    local_ips: Counter[str] = Counter()

    for line in raw.splitlines():
        tokens = line.split()
        if not tokens:
            continue
        proto = tokens[0].lower()
        if proto.startswith("tcp"):
            proto = "tcp"
        elif proto.startswith("udp"):
            proto = "udp"
        else:
            continue
        addrs = [a for a in (_split_addr(t) for t in tokens[1:]) if a]
        if len(addrs) < 2:
            continue
        (lip, lport), (rip, rport) = addrs[0], addrs[1]
        if lport is None:
            continue
        upper = [t.upper() for t in tokens]
        state = next((t for t in upper if t in _LISTEN | _CONNECTED | {"UNCONN"}), None)
        # The PID sits after the addresses; don't mistake Recv-Q / Send-Q for it.
        after = tokens[tokens.index(next(t for t in tokens if _split_addr(t))) + 2:]
        pid, program = _pid_program(after)
        result.lines_read += 1

        if not _is_wildcard(lip) and not _is_loopback(lip) and ":" not in lip:
            local_ips[lip] += 1  # IPv4 addresses this host owns

        listening = state in _LISTEN if proto == "tcp" else state in _UDP_BOUND
        if listening:
            if proto == "udp" and lport >= _EPHEMERAL:
                continue
            if _is_link_local(lip):
                continue  # fe80:: binds sit beside the real ones and don't change reachability
            lst = listeners.setdefault((proto, lport), Listener(proto, lport))
            lst.addresses.add("*" if _is_wildcard(lip) else lip)
            lst.pid = lst.pid or pid
            lst.program = lst.program or program
        elif state in _CONNECTED and rport and not _is_wildcard(rip) and not _is_loopback(rip):
            result.connections.append(Connection(proto, lip, lport, rip, rport, state, pid))

    result.listeners = sorted(listeners.values(), key=lambda l: (l.proto, l.port))
    result.local_ips = [ip for ip, _ in local_ips.most_common()]
    return result
