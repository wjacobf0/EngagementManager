"""Scan ingestion shared by the web UI and the CLI.

Both the browser upload and `engagement-manager import ...` call these, so
parsing and merge behaviour stays identical regardless of entry point.
"""
import ipaddress
import json
from datetime import datetime, timezone
from urllib.parse import urlsplit

from sqlalchemy import func
from sqlmodel import Session, select

from .crypto import decrypt_secret, encrypt_secret
from .models import (
    AccessLevel,
    Credential,
    CredentialSource,
    DomainUser,
    GroupMembership,
    Host,
    HostCredential,
    HostStatus,
    OPEN_PORT_STATES,
    Reachability,
    ReachMethod,
    ScanImport,
    SecretType,
    Service,
    WebPath,
)
from .parsers.gobuster import parse_gobuster
from .parsers.mimikatz import EMPTY_NT, parse_mimikatz
from .parsers.netstat import parse_netstat
from .parsers.nmap import parse_nmap_xml
from .parsers.nxc import parse_nxc_output
from .parsers.nxc_users import parse_nxc_users
from .parsers.roast import parse_roast
from .parsers.groups import parse_groups
from .parsers.ldap_query import parse_ldap_query, _cn_from_dn

# Order access levels so a stronger result replaces a weaker one on re-import.
_LEVEL_RANK = {
    AccessLevel.none: 0,
    AccessLevel.user: 1,
    AccessLevel.admin: 2,
    AccessLevel.domain_admin: 3,
}


def decode_text(data: bytes) -> str:
    """Decode an uploaded tool output, whatever wrote it.

    PowerShell's `>` and Out-File (Windows PowerShell 5.1) write UTF-16LE with a
    BOM, so `netstat -ano > out.txt` on a target arrives as UTF-16; most other
    tools write UTF-8. Detect the BOM, or the telltale NUL bytes of BOM-less
    UTF-16, before falling back to UTF-8.
    """
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="replace")
    sample = data[:4000]
    if sample and sample.count(b"\0") > len(sample) // 4:
        # ASCII text in UTF-16 has a NUL in every other byte; its position says which order.
        le = sample[1::2].count(0) > sample[0::2].count(0)
        return data.decode("utf-16-le" if le else "utf-16-be", errors="replace")
    return data.decode("utf-8", errors="replace")


def _get_or_create_host(session: Session, engagement_id: int, ip: str) -> tuple[Host, bool]:
    host = session.exec(
        select(Host).where(Host.engagement_id == engagement_id, Host.ip == ip)
    ).first()
    if host:
        return host, False
    host = Host(engagement_id=engagement_id, ip=ip)
    session.add(host)
    session.flush()
    return host, True


def _record_reach(
    session: Session,
    engagement_id: int,
    host_id: int,
    vantage_host_id: int | None,
    scan_id: int | None,
) -> None:
    """Ensure a reach edge from the scan's vantage to this host exists.

    A host scanned from the operator box (vantage None) is reachable directly; a
    host scanned from a pivot is reachable through it. We don't self-link a pivot
    to itself, and we don't duplicate an edge that's already recorded.
    """
    if host_id == vantage_host_id:
        return
    existing = session.exec(
        select(Reachability).where(
            Reachability.engagement_id == engagement_id,
            Reachability.host_id == host_id,
            Reachability.via_host_id == vantage_host_id,
        )
    ).first()
    if existing:
        return
    session.add(
        Reachability(
            engagement_id=engagement_id,
            host_id=host_id,
            via_host_id=vantage_host_id,
            method=ReachMethod.direct if vantage_host_id is None else ReachMethod.other,
            discovered_by_scan_id=scan_id,
        )
    )


def _guess_secret_type(secret: str) -> SecretType:
    if ":" in secret and all(len(p) == 32 for p in secret.split(":")[:2]):
        return SecretType.ntlm
    if len(secret) == 32 and all(c in "0123456789abcdefABCDEF" for c in secret):
        return SecretType.nt_hash
    return SecretType.password


def import_nmap(
    session: Session,
    engagement_id: int,
    raw: str,
    filename: str | None = None,
    vantage_host_id: int | None = None,
) -> ScanImport:
    parsed_hosts = parse_nmap_xml(raw)
    created = updated = skipped = 0
    touched: list[int] = []
    for ph in parsed_hosts:
        host, is_new = _get_or_create_host(session, engagement_id, ph.ip)
        created += is_new
        updated += not is_new
        touched.append(host.id)
        if ph.hostname:
            host.hostname = ph.hostname
        if ph.os:
            host.os = ph.os
        if ph.status in HostStatus.__members__:
            host.status = HostStatus(ph.status)
        host.last_seen = datetime.now(timezone.utc)

        existing = {(s.port, s.protocol): s for s in host.services}
        for svc in ph.services:
            is_open = svc.state in OPEN_PORT_STATES
            known = existing.get((svc.port, svc.protocol))
            if known is not None:
                if not is_open:
                    continue  # a closed/filtered result says nothing new about a stored port
                if known.state not in OPEN_PORT_STATES:
                    known.state = svc.state  # this scan reached it, e.g. direct after a proxied one
                # Fill blanks from a later or deeper scan; never overwrite
                # values the user edited or an earlier scan already found.
                for attr in ("service_name", "product", "version", "banner"):
                    if not getattr(known, attr) and getattr(svc, attr):
                        setattr(known, attr, getattr(svc, attr))
                continue
            if not is_open:
                # Closed / filtered aren't open ports. Through proxychains nmap
                # reports nearly every port this way, so storing them buries the real ones.
                skipped += 1
                continue
            session.add(
                Service(
                    host_id=host.id,
                    port=svc.port,
                    protocol=svc.protocol,
                    state=svc.state,
                    service_name=svc.service_name,
                    product=svc.product,
                    version=svc.version,
                    banner=svc.banner,
                )
            )

    summary = f"Parsed {len(parsed_hosts)} host(s): {created} new, {updated} updated."
    if skipped:
        summary += f" {skipped} closed/filtered port result(s) not stored."
    record = ScanImport(
        engagement_id=engagement_id,
        tool="nmap",
        vantage_host_id=vantage_host_id,
        filename=filename,
        raw=raw,
        summary=summary,
        hosts_created=created,
        hosts_updated=updated,
    )
    session.add(record)
    session.flush()
    for host_id in touched:
        _record_reach(session, engagement_id, host_id, vantage_host_id, record.id)
    session.commit()
    session.refresh(record)
    return record


def import_nxc(
    session: Session,
    engagement_id: int,
    raw: str,
    filename: str | None = None,
    vantage_host_id: int | None = None,
) -> ScanImport:
    parsed = parse_nxc_output(raw)
    created = updated = 0
    touched: list[int] = []
    for ip, ph in parsed.hosts.items():
        host, is_new = _get_or_create_host(session, engagement_id, ip)
        created += is_new
        updated += not is_new
        touched.append(host.id)
        if ph.hostname:
            host.hostname = ph.hostname
        if ph.domain:
            host.domain = ph.domain
        if ph.os:
            host.os = ph.os
        host.status = HostStatus.alive
        host.last_seen = datetime.now(timezone.utc)

    creds_added = 0
    for auth in parsed.auths:
        host = session.exec(
            select(Host).where(Host.engagement_id == engagement_id, Host.ip == auth.ip)
        ).first()
        # Match on username + domain. A local account (no domain) and a domain
        # account can share a username and even a secret yet be different
        # principals, so they stay distinct here; merge them by hand on the
        # Credentials page if they turn out to be the same.
        cred = session.exec(
            select(Credential).where(
                Credential.engagement_id == engagement_id,
                Credential.username == auth.username,
                Credential.domain == auth.domain,
            )
        ).first()
        if not cred:
            cred = Credential(
                engagement_id=engagement_id,
                domain=auth.domain,
                username=auth.username,
                secret_encrypted=encrypt_secret(auth.secret),
                secret_type=_guess_secret_type(auth.secret),
                source=CredentialSource.nxc,
                validated=auth.success,  # a failed guess is not validated
            )
            session.add(cred)
            session.flush()
            creds_added += 1
        elif auth.success and not cred.validated:
            cred.validated = True
            session.add(cred)
        if host:
            if auth.success:
                level = AccessLevel.admin if auth.admin else AccessLevel.user
            else:
                level = AccessLevel.none
            # One result per host+protocol: keep the best (a later success beats
            # an earlier failure; admin beats user) instead of duplicating rows.
            existing = session.exec(
                select(HostCredential).where(
                    HostCredential.host_id == host.id,
                    HostCredential.credential_id == cred.id,
                    HostCredential.proto == auth.proto,
                )
            ).first()
            if existing is None:
                session.add(
                    HostCredential(
                        host_id=host.id,
                        credential_id=cred.id,
                        access_level=level,
                        proven=auth.success,
                        proto=auth.proto,
                    )
                )
            elif auth.success and (
                not existing.proven
                or _LEVEL_RANK[level] > _LEVEL_RANK.get(existing.access_level, 0)
            ):
                existing.proven = True
                existing.access_level = level
                session.add(existing)

    summary = (
        f"Parsed {len(parsed.hosts)} host(s): {created} new, {updated} updated; "
        f"{creds_added} new credential(s), {len(parsed.auths)} auth result(s)."
    )
    record = ScanImport(
        engagement_id=engagement_id,
        tool="nxc",
        vantage_host_id=vantage_host_id,
        filename=filename,
        raw=raw,
        summary=summary,
        hosts_created=created,
        hosts_updated=updated,
    )
    session.add(record)
    session.flush()
    for host_id in touched:
        _record_reach(session, engagement_id, host_id, vantage_host_id, record.id)
    session.commit()
    session.refresh(record)
    return record


def import_gobuster(
    session: Session,
    engagement_id: int,
    raw: str,
    filename: str | None = None,
    vantage_host_id: int | None = None,
    url: str | None = None,
) -> ScanImport:
    """Store web paths found by `gobuster dir` on the target host.

    The target comes from the `[+] Url:` banner in the output; an `-o` results
    file has no banner, so `url` lets the caller supply (or override) it. The
    host is matched by IP or hostname from the URL — created if new — and the
    web port itself is recorded as an open service. Paths de-duplicate on
    (host, base URL, path); a re-import refreshes status, size, and redirect.
    """
    parsed = parse_gobuster(raw)
    base = (url or "").strip().rstrip("/") or parsed.url
    if not base:
        raise ValueError(
            "no '[+] Url:' banner in the output (a gobuster -o file omits it); "
            "enter the target URL"
        )
    if "://" not in base:
        base = "http://" + base
    if not parsed.entries:
        raise ValueError("no gobuster result lines found")

    parts = urlsplit(base)
    name = parts.hostname or ""
    if not name:
        raise ValueError(f"can't tell the target host from URL {base!r}")
    scheme = (parts.scheme or "http").lower()
    port = parts.port or (443 if scheme == "https" else 80)

    # Match the URL's name against a known host by IP or hostname; create by IP
    # (or by name, for a vhost we only know by name) if it's new.
    host = session.exec(
        select(Host).where(
            Host.engagement_id == engagement_id,
            (Host.ip == name) | (func.lower(Host.hostname) == name.lower()),
        )
    ).first()
    created = 0
    if host is None:
        host, is_new = _get_or_create_host(session, engagement_id, name)
        created += is_new
    host.status = HostStatus.alive
    host.last_seen = datetime.now(timezone.utc)
    session.add(host)

    # Something answered on this port, so record the service if nmap hasn't.
    svc = next((s for s in host.services if s.port == port and s.protocol == "tcp"), None)
    if svc is None:
        session.add(Service(host_id=host.id, port=port, protocol="tcp", state="open", service_name=scheme))
    elif not svc.service_name:
        svc.service_name = scheme
        session.add(svc)

    existing = {
        (w.base_url.lower(), w.path): w
        for w in session.exec(
            select(WebPath).where(WebPath.host_id == host.id)
        ).all()
    }
    added = updated = known = 0
    for e in parsed.entries:
        cur = existing.get((base.lower(), e.path))
        if cur is None:
            session.add(
                WebPath(
                    host_id=host.id,
                    base_url=base,
                    port=port,
                    path=e.path,
                    status=e.status,
                    size=e.size,
                    redirect=e.redirect,
                )
            )
            added += 1
        elif (cur.status, cur.size, cur.redirect) != (e.status, e.size, e.redirect):
            cur.status, cur.size, cur.redirect = e.status, e.size, e.redirect
            session.add(cur)
            updated += 1
        else:
            known += 1

    summary = f"Parsed {len(parsed.entries)} path(s) on {base}: {added} new"
    if updated:
        summary += f", {updated} updated"
    if known:
        summary += f", {known} already known"
    summary += "."
    record = ScanImport(
        engagement_id=engagement_id,
        tool="gobuster",
        vantage_host_id=vantage_host_id,
        filename=filename,
        raw=raw,
        summary=summary,
        hosts_created=created,
        hosts_updated=0 if created else 1,
    )
    session.add(record)
    session.flush()
    _record_reach(session, engagement_id, host.id, vantage_host_id, record.id)
    session.commit()
    session.refresh(record)
    return record


def import_mimikatz(
    session: Session,
    engagement_id: int,
    raw: str,
    filename: str | None = None,
    source_host_id: int | None = None,
) -> ScanImport:
    """Store hashes and passwords from mimikatz output as credentials.

    `source_host_id` is the box the dump was taken on. It is recorded on the
    import and named in each credential's notes; it is not a pivot, so no
    reach edge is added. Accounts merge on username + domain (case-insensitive):
    a known account gains a missing cracked password, and a different hash is
    noted rather than overwriting what is already stored.
    """
    dump = parse_mimikatz(raw)
    host = session.get(Host, source_host_id) if source_host_id else None
    if host is not None and host.engagement_id != engagement_id:
        host = None
    if host is not None:
        # The dump names the box and its AD domain; fill them in if unknown.
        if dump.computer and not host.hostname:
            host.hostname = dump.computer
        if dump.domain_fqdn and not host.domain:
            host.domain = dump.domain_fqdn
        session.add(host)
    where = f" on {host.hostname or host.ip}" if host else (f" on {dump.computer}" if dump.computer else "")

    added = updated = known = 0
    for pc in dump.creds:
        secret = pc.nt_hash or pc.password
        if not secret:
            continue
        cracked = pc.password if pc.nt_hash else None
        notes = [f"mimikatz {pc.source}{where}"]
        if pc.machine_account:
            notes.append("machine account")
        if pc.nt_hash == EMPTY_NT:
            notes.append("NT hash of an empty password")
        if pc.previous_nt:
            notes.append("previous NT hashes: " + ", ".join(pc.previous_nt))

        stmt = select(Credential).where(
            Credential.engagement_id == engagement_id,
            func.lower(Credential.username) == pc.username.lower(),
        )
        stmt = stmt.where(
            func.lower(Credential.domain) == pc.domain.lower() if pc.domain else Credential.domain.is_(None)
        )
        cred = next((c for c in session.exec(stmt).all() if not c.ticket_filename), None)

        if cred is None:
            session.add(Credential(
                engagement_id=engagement_id,
                domain=pc.domain,
                username=pc.username,
                secret_encrypted=encrypt_secret(secret),
                cracked_encrypted=encrypt_secret(cracked) if cracked else None,
                secret_type=SecretType.nt_hash if pc.nt_hash else SecretType.password,
                source=CredentialSource.dump,
                notes="; ".join(notes),
            ))
            added += 1
            continue

        try:
            stored = decrypt_secret(cred.secret_encrypted)
        except ValueError:
            stored = None
        changed = False
        if cracked and not cred.cracked_encrypted and stored and stored.lower() == (pc.nt_hash or "").lower():
            cred.cracked_encrypted = encrypt_secret(cracked)
            changed = True
        if stored is None or stored.lower() not in {s.lower() for s in (pc.nt_hash, pc.password) if s}:
            # Different secret (password changed, or the stored one is a
            # password and this is its hash): keep both, don't overwrite.
            extra = f"mimikatz{where}: {'NT hash ' + pc.nt_hash if pc.nt_hash else 'password ' + pc.password}"
            if extra not in (cred.notes or ""):
                cred.notes = f"{cred.notes}; {extra}" if cred.notes else extra
                changed = True
        if changed:
            session.add(cred)
            updated += 1
        else:
            known += 1

    cmds = ", ".join(c for c in dict.fromkeys(dump.commands) if c != "exit") or "mimikatz"
    summary = (
        f"Parsed {len(dump.creds)} account(s) from {cmds}{where}: "
        f"{added} new credential(s), {updated} updated, {known} already known."
    )
    record = ScanImport(
        engagement_id=engagement_id,
        tool="mimikatz",
        vantage_host_id=host.id if host else None,
        filename=filename,
        raw=raw,
        summary=summary,
        hosts_created=0,
        hosts_updated=1 if host else 0,
    )
    session.add(record)
    session.commit()
    session.refresh(record)
    return record


NETSTAT_BANNER = "netstat:"  # banners we write; exploit hints treat these as "no product detected"


def import_netstat(
    session: Session,
    engagement_id: int,
    raw: str,
    filename: str | None = None,
    host_id: int | None = None,
    add_peers: bool = False,
) -> ScanImport:
    """Record a host's listening ports from netstat / ss output taken on it.

    For when nmap can't run (no route, no tooling, firewall). `host_id` is the
    box the command ran on; without it the host is found, or created, from the
    addresses in the output. Listening sockets become its open ports, filling
    gaps only: ports an nmap scan already described keep that data. A port bound
    only to loopback is stored with state "localhost" (reach it with a port
    forward). With `add_peers`, hosts this box has connections with are added
    too, as reachable through it, along with the server ports seen on them.
    """
    parsed = parse_netstat(raw)
    if not parsed.listeners and not parsed.connections:
        raise ValueError("no netstat / ss socket lines found")

    host = session.get(Host, host_id) if host_id else None
    if host is not None and host.engagement_id != engagement_id:
        host = None
    created = 0
    if host is None:
        if not parsed.local_ips:
            raise ValueError("couldn't tell which host this ran on; pick it under 'Ran on'")
        # Prefer an address already in the engagement, else the busiest one.
        known = {
            h.ip: h for h in session.exec(
                select(Host).where(Host.engagement_id == engagement_id, Host.ip.in_(parsed.local_ips))
            ).all()
        }
        ip = next((a for a in parsed.local_ips if a in known), parsed.local_ips[0])
        host, is_new = _get_or_create_host(session, engagement_id, ip)
        created += is_new
    host.status = HostStatus.alive
    host.last_seen = datetime.now(timezone.utc)
    own_ips = set(parsed.local_ips) | {host.ip}

    # Other addresses this box owns: a second NIC is a route into another network.
    other_ips = [a for a in parsed.local_ips if a != host.ip]
    if other_ips:
        line = "netstat: also has address " + ", ".join(other_ips) + " (another network interface: possible pivot)"
        if line not in (host.notes or ""):
            host.notes = f"{host.notes}\n{line}" if host.notes else line
    session.add(host)

    existing = {(s.port, s.protocol): s for s in host.services}
    ports_added = ports_filled = local_only = 0
    for lst in parsed.listeners:
        state = "localhost" if lst.scope == "loopback" else "open"
        local_only += state == "localhost"
        bits = [f"PID {lst.pid}" if lst.pid else None, lst.program]
        if lst.scope == "loopback":
            bits.append("only on " + ", ".join(sorted(lst.addresses)) + ": needs a port forward")
        elif lst.scope == "specific":
            off_host = sorted(a for a in lst.addresses if a not in (host.ip, "*"))
            if off_host:
                bits.append("only on " + ", ".join(off_host))
        banner = f"{NETSTAT_BANNER} " + ", ".join(b for b in bits if b) if any(bits) else NETSTAT_BANNER
        svc = existing.get((lst.port, lst.proto))
        if svc is None:
            session.add(Service(host_id=host.id, port=lst.port, protocol=lst.proto, state=state, banner=banner))
            ports_added += 1
        elif not svc.banner and not svc.product:
            svc.banner = banner  # nmap saw the port but not what it is; the PID helps
            session.add(svc)
            ports_filled += 1

    peers: dict[str, set[int]] = {}  # remote IP -> server ports seen on it
    inbound: dict[str, set[int]] = {}  # remote IP -> our ports it connects in to
    for c in parsed.connections:
        if c.remote_ip in own_ips:
            continue
        ports = peers.setdefault(c.remote_ip, set())
        if any(l.port == c.local_port and l.proto == c.proto for l in parsed.listeners):
            inbound.setdefault(c.remote_ip, set()).add(c.local_port)  # a client of ours
        else:
            ports.add(c.remote_port)  # outbound: the peer serves on remote_port

    def describe(ip: str) -> str:
        parts = []
        if peers[ip]:
            parts.append("serves " + ", ".join(f":{p}" for p in sorted(peers[ip])))
        if inbound.get(ip):
            parts.append("connects in to " + ", ".join(f":{p}" for p in sorted(inbound[ip])))
        return f"{ip} ({'; '.join(parts)})" if parts else ip

    summary_bits = [
        f"{len(parsed.listeners)} listening port(s) on {host.ip}: {ports_added} new, {ports_filled} filled in",
    ]
    if local_only:
        summary_bits.append(f"{local_only} bound to localhost only")
    if other_ips:
        summary_bits.append("also has address " + ", ".join(other_ips))
    if peers:
        summary_bits.append("talks to " + ", ".join(describe(ip) for ip in sorted(peers, key=ipaddress_key)))

    record = ScanImport(
        engagement_id=engagement_id,
        tool="netstat",
        vantage_host_id=host.id,  # ran on this host; peers are reached through it
        filename=filename,
        raw=raw,
        summary="",
        hosts_created=created,
        hosts_updated=0 if created else 1,
    )
    session.add(record)
    session.flush()

    if add_peers:
        peers_added = 0
        for ip, ports in peers.items():
            peer, is_new = _get_or_create_host(session, engagement_id, ip)
            peers_added += is_new
            record.hosts_created += is_new
            peer.status = HostStatus.alive
            have = {(s.port, s.protocol) for s in peer.services}
            for port in sorted(ports):
                if (port, "tcp") not in have:
                    session.add(Service(host_id=peer.id, port=port, protocol="tcp", state="open",
                                        banner=f"{NETSTAT_BANNER} seen from {host.ip}"))
            session.add(peer)
            _record_reach(session, engagement_id, peer.id, host.id, record.id)
        summary_bits.append(f"{peers_added} neighbour host(s) added")

    record.summary = "; ".join(summary_bits) + "."
    session.add(record)
    session.commit()
    session.refresh(record)
    return record


def ipaddress_key(ip: str) -> tuple:
    """Sort key that orders IPs numerically (IPv4 before IPv6), anything unparsable last."""
    try:
        addr = ipaddress.ip_address(ip)
        return (0, addr.version, int(addr), "")
    except ValueError:
        return (1, 0, 0, ip)


def import_nxc_users(
    session: Session,
    engagement_id: int,
    raw: str,
    filename: str | None = None,
    default_domain: str | None = None,
) -> tuple[int, int, int]:
    """Merge a NetExec user listing into the engagement's DomainUser inventory.

    Accounts are matched case-insensitively on (domain, username); a re-upload
    updates an existing row only where it fills in a blank field, so repeatedly
    importing the same export is harmless and later runs enrich earlier ones.

    `default_domain` is applied to every parsed account the export carried no
    domain for (a plain list, or a table with no `(domain:...)` banner); an
    account that already has an explicit `DOMAIN\\` domain keeps it.

    Returns (created, updated, parsed) so the caller can report the result.
    """
    parsed = parse_nxc_users(raw)
    if default_domain:
        for pu in parsed:
            if not pu.domain:
                pu.domain = default_domain
    existing = session.exec(
        select(DomainUser).where(DomainUser.engagement_id == engagement_id)
    ).all()
    index = {((u.domain or "").lower(), u.username.lower()): u for u in existing}

    created = updated = 0
    for pu in parsed:
        key = ((pu.domain or "").lower(), pu.username.lower())
        cur = index.get(key)
        if cur is None:
            cur = DomainUser(
                engagement_id=engagement_id,
                domain=pu.domain,
                username=pu.username,
                rid=pu.rid,
                description=pu.description,
                bad_pwd_count=pu.bad_pwd_count,
                last_pw_set=pu.last_pw_set,
                source="nxc",
            )
            session.add(cur)
            index[key] = cur
            created += 1
            continue
        changed = False
        if cur.domain is None and pu.domain:
            cur.domain, changed = pu.domain, True
        if cur.rid is None and pu.rid is not None:
            cur.rid, changed = pu.rid, True
        if not cur.description and pu.description:
            cur.description, changed = pu.description, True
        if cur.bad_pwd_count is None and pu.bad_pwd_count is not None:
            cur.bad_pwd_count, changed = pu.bad_pwd_count, True
        if not cur.last_pw_set and pu.last_pw_set:
            cur.last_pw_set, changed = pu.last_pw_set, True
        if changed:
            session.add(cur)
            updated += 1

    session.commit()
    return created, updated, len(parsed)


def _dom_key(domain: str | None) -> str:
    """Comparable domain key: first label, lowercased (so FQDN/NetBIOS collapse)."""
    return (domain or "").split(".", 1)[0].strip().lower()


def import_roast(
    session: Session,
    engagement_id: int,
    raw: str,
    filename: str | None = None,
    default_domain: str | None = None,
) -> tuple[int, int, int]:
    """Attach NetExec Kerberoast / AS-REP hashes to the matching DomainUser rows.

    Each hash carries its principal and realm, which are matched against the
    enumerated accounts on (domain, username), case- and NetBIOS/FQDN-
    insensitively. A matched account is annotated in place; an account not seen
    before is created so the result isn't lost. The crackable hash is stored
    encrypted, and the SPN (for Kerberoast) is kept as plain metadata.

    Returns (matched, created, parsed).
    """
    parsed = parse_roast(raw)
    existing = session.exec(
        select(DomainUser).where(DomainUser.engagement_id == engagement_id)
    ).all()
    index = {(_dom_key(u.domain), u.username.lower()): u for u in existing}

    matched = created = 0
    for pr in parsed:
        domain = pr.realm or default_domain
        key = (_dom_key(domain), pr.username.lower())
        cur = index.get(key)
        if cur is None:
            cur = DomainUser(
                engagement_id=engagement_id,
                domain=domain,
                username=pr.username,
                source="nxc",
            )
            session.add(cur)
            session.flush()
            index[key] = cur
            created += 1
        else:
            matched += 1
        if pr.roast_type == "kerberoast":
            cur.kerberoast_encrypted = encrypt_secret(pr.hash)
            if pr.spn:
                cur.spn = pr.spn
        else:
            cur.asrep_encrypted = encrypt_secret(pr.hash)
        session.add(cur)

    session.commit()
    return matched, created, len(parsed)


def import_groups(
    session: Session,
    engagement_id: int,
    raw: str,
    filename: str | None = None,
    default_domain: str | None = None,
    group_hint: str | None = None,
) -> tuple[int, int, int]:
    """Store NetExec group-membership edges for the engagement.

    Handles the ``groupmembership`` module output directly; for a ``--groups
    "<group>"`` member list, pass `group_hint` (the output omits the group
    name). `default_domain` fills in when no `(domain:...)` banner is present.
    Edges de-duplicate on (domain, group, member), so re-importing is safe.

    Returns (added, groups, members): new edges stored, and the distinct group
    and member counts seen in this file.
    """
    parsed = parse_groups(raw, group_hint=group_hint)
    existing = session.exec(
        select(GroupMembership).where(GroupMembership.engagement_id == engagement_id)
    ).all()
    seen = {
        (_dom_key(e.domain), e.group_name.lower(), e.member.lower()) for e in existing
    }

    added = 0
    groups: set[str] = set()
    members: set[str] = set()
    for pm in parsed:
        domain = pm.domain or default_domain
        groups.add(pm.group.lower())
        members.add(pm.member.lower())
        key = (_dom_key(domain), pm.group.lower(), pm.member.lower())
        if key in seen:
            continue
        seen.add(key)
        session.add(
            GroupMembership(
                engagement_id=engagement_id,
                domain=domain,
                group_name=pm.group,
                member=pm.member,
                source="nxc",
            )
        )
        added += 1

    session.commit()
    return added, len(groups), len(members)


def import_ldap_query(
    session: Session,
    engagement_id: int,
    raw: str,
    filename: str | None = None,
    default_domain: str | None = None,
) -> tuple[int, int, int, int]:
    """Import NetExec ``--query`` output and attach it to the matching accounts.

    Each returned object is matched to a DomainUser by (domain, sAMAccountName)
    — the sAMAccountName attribute if the query returned it, else the DN's CN —
    creating the account if it isn't in the inventory yet. ``memberOf`` becomes
    group memberships (so it shows in the Groups column); every other returned
    attribute, including the DC-computed effective write permissions
    (``allowedAttributesEffective`` etc.), is stored on the account as JSON and
    merged with anything already there.

    Returns (matched, created, groups_added, attrs_updated).
    """
    objects = parse_ldap_query(raw)
    users = session.exec(
        select(DomainUser).where(DomainUser.engagement_id == engagement_id)
    ).all()
    uindex = {(_dom_key(u.domain), u.username.lower()): u for u in users}
    gms = session.exec(
        select(GroupMembership).where(GroupMembership.engagement_id == engagement_id)
    ).all()
    gseen = {(_dom_key(e.domain), e.group_name.lower(), e.member.lower()) for e in gms}

    matched = created = groups_added = attrs_updated = 0
    for obj in objects:
        # Case-insensitive view of the returned attributes.
        attrs_ci = {k.lower(): (k, v) for k, v in obj.attrs.items()}
        sam = attrs_ci.get("samaccountname")
        username = (sam[1][0] if sam and sam[1] else None) or obj.cn
        if not username:
            continue
        domain = obj.domain or default_domain
        key = (_dom_key(domain), username.lower())

        user = uindex.get(key)
        if user is None:
            user = DomainUser(
                engagement_id=engagement_id, domain=domain, username=username, source="nxc"
            )
            session.add(user)
            session.flush()
            uindex[key] = user
            created += 1
        else:
            matched += 1

        # memberOf -> group memberships (shown in the Groups column).
        member_of = attrs_ci.get("memberof")
        if member_of:
            for dn in member_of[1]:
                group = _cn_from_dn(dn) or dn
                gkey = (_dom_key(domain), group.lower(), username.lower())
                if gkey in gseen:
                    continue
                gseen.add(gkey)
                session.add(
                    GroupMembership(
                        engagement_id=engagement_id,
                        domain=domain,
                        group_name=group,
                        member=username,
                        source="nxc",
                    )
                )
                groups_added += 1

        # Every other attribute is stored on the account (merged with existing).
        stored = {}
        if user.ldap_attrs:
            try:
                stored = json.loads(user.ldap_attrs)
            except ValueError:
                stored = {}
        changed = False
        for lk, (orig_key, values) in attrs_ci.items():
            if lk in ("memberof", "samaccountname") or not values:
                continue
            stored[orig_key] = values
            changed = True
        if changed:
            user.ldap_attrs = json.dumps(stored)
            session.add(user)
            attrs_updated += 1

    session.commit()
    return matched, created, groups_added, attrs_updated
