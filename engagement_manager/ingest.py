"""Scan ingestion shared by the web UI and the CLI.

Both the browser upload and `engagement-manager import ...` call these, so
parsing and merge behaviour stays identical regardless of entry point.
"""
import json
from datetime import datetime, timezone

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
    Reachability,
    ReachMethod,
    ScanImport,
    SecretType,
    Service,
)
from .parsers.mimikatz import EMPTY_NT, parse_mimikatz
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
    created = updated = 0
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
            known = existing.get((svc.port, svc.protocol))
            if known is not None:
                # Fill blanks from a later or deeper scan; never overwrite
                # values the user edited or an earlier scan already found.
                for attr in ("service_name", "product", "version", "banner"):
                    if not getattr(known, attr) and getattr(svc, attr):
                        setattr(known, attr, getattr(svc, attr))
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
