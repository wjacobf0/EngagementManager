"""Parse a BloodHound / SharpHound collection zip into outbound-control findings.

A SharpHound (BloodHound CE, "version 6") collection is a zip of JSON files —
``*_users.json``, ``*_groups.json``, ``*_computers.json``, ``*_domains.json``,
``*_gpos.json``, ``*_ous.json``, ``*_containers.json`` and the AD CS files. Each
object carries an ``Aces`` list: the access-control entries *on that object*,
each naming a ``PrincipalSID`` that holds a ``RightName`` over it.

We invert that view. The question an operator asks is the opposite of what the
ACE stores: not "who can touch this object", but "what can this principal
touch". So for every dangerous ACE we emit one finding ``<principal> can
<right> <object>``, and — because control is almost always granted to *groups*,
not users — we expand each principal through group membership to the set of real
user accounts it ultimately grants the capability to.

Two categories answer the two usual questions:

* ``add_to_group`` — control over a **group** object. Whoever holds GenericAll /
  GenericWrite / WriteDacl / WriteOwner / Owns / AddMember / AddSelf on a group
  can add an arbitrary member to it, including themselves.
* ``edit_object``  — control over any **other** object (user, computer, GPO, OU,
  domain, container): they can rewrite it, reset its password, set a shadow
  credential, take it over, or (on the domain head) DCSync.

Each finding is flagged ``default_privileged`` when the principal is a built-in
tier-0 group or account (Domain Admins, Administrators, …). Those hold sweeping
control by design and drown out the real misconfigurations, so the page hides
them unless asked. The parser keeps them; the filtering is a view choice.

The parser is pure: it takes the zip bytes and returns plain dicts, so it can be
unit-tested and the web layer can store the result however it likes.
"""
from __future__ import annotations

import io
import json
import zipfile
from dataclasses import dataclass, field

# Rights that let the holder modify or take over the target object. BloodHound
# collapses "add a member" into GenericAll/GenericWrite over the group, so an
# explicit AddMember rarely appears; the ones that do are kept here too.
_CONTROL_RIGHTS = {
    "GenericAll",
    "GenericWrite",
    "WriteDacl",
    "WriteOwner",
    "Owns",
    "AllExtendedRights",
    "AddMember",
    "AddSelf",
    "AddKeyCredentialLink",
    "ForceChangePassword",
    "WriteSPN",
    "ReadGMSAPassword",
    "ReadLAPSPassword",
    "GetChanges",
    "GetChangesAll",
    "DCSync",
}

# Rights over a *group* that let the holder add a member (themselves included).
_ADD_MEMBER_RIGHTS = {
    "GenericAll",
    "GenericWrite",
    "WriteDacl",
    "WriteOwner",
    "Owns",
    "AddMember",
    "AddSelf",
}

# Plain-English consequence of each right, shown next to the finding so the
# report reads without a BloodHound cheat-sheet.
RIGHT_IMPACT = {
    "GenericAll": "full control",
    "GenericWrite": "write any attribute",
    "WriteDacl": "rewrite the ACL, then grant itself full control",
    "WriteOwner": "take ownership, then grant itself full control",
    "Owns": "owner — can rewrite the ACL",
    "AllExtendedRights": "all extended rights (e.g. force password reset / DCSync)",
    "AddMember": "add a member",
    "AddSelf": "add itself as a member",
    "AddKeyCredentialLink": "add a shadow credential (Key Credential) and log in as it",
    "ForceChangePassword": "reset the password without knowing the old one",
    "WriteSPN": "write an SPN, then Kerberoast",
    "ReadGMSAPassword": "read the gMSA managed password",
    "ReadLAPSPassword": "read the LAPS local-admin password",
    "GetChanges": "replicate directory changes (half of DCSync)",
    "GetChangesAll": "replicate secrets — DCSync (dump every hash)",
    "DCSync": "DCSync — dump every account's hash",
}

# meta.type -> a readable object-kind label.
_KIND_LABELS = {
    "users": "User",
    "groups": "Group",
    "computers": "Computer",
    "domains": "Domain",
    "gpos": "GPO",
    "ous": "OU",
    "containers": "Container",
    "certtemplates": "CertTemplate",
    "enterprisecas": "EnterpriseCA",
    "rootcas": "RootCA",
    "ntauthstores": "NTAuthStore",
    "aiacas": "AIACA",
}

# Built-in / well-known SIDs that may appear as a principal but carry no name in
# the collection. Only the ones useful as an ACE principal are listed.
_WELL_KNOWN = {
    "S-1-0-0": "Nobody",
    "S-1-1-0": "Everyone",
    "S-1-3-0": "Creator Owner",
    "S-1-5-7": "Anonymous",
    "S-1-5-9": "Enterprise Domain Controllers",
    "S-1-5-10": "Self",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-18": "Local System",
    "S-1-5-32-544": "Administrators",
    "S-1-5-32-548": "Account Operators",
    "S-1-5-32-549": "Server Operators",
    "S-1-5-32-550": "Print Operators",
    "S-1-5-32-551": "Backup Operators",
    "S-1-5-32-552": "Replicators",
    "S-1-5-32-554": "Pre-Windows 2000 Compatible Access",
}

# Built-in local groups (full SID) that are tier-0 / expected to hold control.
_DEFAULT_PRIV_SIDS = {
    "S-1-5-9",        # Enterprise Domain Controllers
    "S-1-5-18",       # Local System
    "S-1-5-32-544",   # Administrators
    "S-1-5-32-548",   # Account Operators
    "S-1-5-32-549",   # Server Operators
    "S-1-5-32-550",   # Print Operators
    "S-1-5-32-551",   # Backup Operators
}

# Domain-relative RIDs (the tail of the SID) that are tier-0 / built-in admin
# principals. These are "expected" holders of sweeping control.
_DEFAULT_PRIV_RIDS = {
    "500",   # Administrator
    "502",   # krbtgt
    "512",   # Domain Admins
    "516",   # Domain Controllers
    "518",   # Schema Admins
    "519",   # Enterprise Admins
    "520",   # Group Policy Creator Owners
    "521",   # Read-only Domain Controllers
    "498",   # Enterprise Read-only Domain Controllers
    "526",   # Key Admins
    "527",   # Enterprise Key Admins
}

_DEFAULT_PRIV_NAMES = {
    "domain admins",
    "enterprise admins",
    "administrators",
    "schema admins",
    "account operators",
    "server operators",
    "print operators",
    "backup operators",
    "domain controllers",
    "enterprise domain controllers",
    "key admins",
    "enterprise key admins",
    "administrator",
    "krbtgt",
    "local system",
}


@dataclass
class BloodHoundFinding:
    principal_name: str
    principal_type: str
    principal_sid: str
    right: str
    impact: str
    inherited: bool
    target_name: str
    target_type: str
    target_sid: str
    category: str                      # "add_to_group" | "edit_object"
    default_privileged: bool           # principal is a built-in tier-0 admin
    effective_users: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "principal_name": self.principal_name,
            "principal_type": self.principal_type,
            "principal_sid": self.principal_sid,
            "right": self.right,
            "impact": self.impact,
            "inherited": self.inherited,
            "target_name": self.target_name,
            "target_type": self.target_type,
            "target_sid": self.target_sid,
            "category": self.category,
            "default_privileged": self.default_privileged,
            "effective_users": list(self.effective_users),
        }


@dataclass
class BloodHoundResult:
    domain: str | None
    counts: dict[str, int]
    findings: list[BloodHoundFinding]

    def as_dict(self) -> dict:
        return {
            "domain": self.domain,
            "counts": self.counts,
            "findings": [f.as_dict() for f in self.findings],
        }


def _short_name(name: str | None, sid: str) -> str:
    """A display name, falling back to the SID when the object had no name."""
    return name or sid


def _domain_sid_of(sid: str) -> str | None:
    """The domain portion of a domain SID (everything before the final RID)."""
    if sid.startswith("S-1-5-21-"):
        return sid.rsplit("-", 1)[0]
    return None


def _is_default_privileged(sid: str, name: str) -> bool:
    if sid in _DEFAULT_PRIV_SIDS:
        return True
    if sid.startswith("S-1-5-21-"):
        rid = sid.rsplit("-", 1)[-1]
        if rid in _DEFAULT_PRIV_RIDS:
            return True
    base = (name or "").split("@", 1)[0].strip().lower()
    return base in _DEFAULT_PRIV_NAMES


def _iter_json_members(data: bytes):
    """Yield (meta, object) pairs from every JSON file in the collection zip.

    Accepts either a zip (the normal SharpHound output) or a single raw JSON
    document, so a lone exported file can be dropped in too.
    """
    if data[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist():
                if info.is_dir() or not info.filename.lower().endswith(".json"):
                    continue
                with zf.open(info) as fh:
                    yield json.loads(fh.read().decode("utf-8", errors="replace"))
    else:
        yield json.loads(data.decode("utf-8", errors="replace"))


def parse_bloodhound_zip(data: bytes) -> BloodHoundResult:
    """Invert the ACLs in a BloodHound collection into outbound-control findings.

    Raises ValueError when the bytes are not a readable collection.
    """
    if not data:
        raise ValueError("empty upload")

    documents: list[dict] = []
    try:
        for doc in _iter_json_members(data):
            if isinstance(doc, dict):
                documents.append(doc)
    except (zipfile.BadZipFile, json.JSONDecodeError, UnicodeError) as exc:
        raise ValueError(f"not a readable BloodHound collection: {exc}") from exc

    if not documents:
        raise ValueError("no JSON data found in the upload")

    # First pass: an identity map (SID -> name, kind) over every object, and the
    # membership edges we need to expand a group principal to its users.
    sid_name: dict[str, str] = {}
    sid_kind: dict[str, str] = {}
    members: dict[str, list[str]] = {}
    counts: dict[str, int] = {}
    domain_name: str | None = None
    objects: list[tuple[str, dict]] = []  # (kind_label, object)

    for doc in documents:
        meta = doc.get("meta") or {}
        kind = _KIND_LABELS.get(meta.get("type"), (meta.get("type") or "Object").title())
        rows = doc.get("data") or []
        counts[meta.get("type") or kind.lower()] = len(rows)
        for obj in rows:
            if not isinstance(obj, dict):
                continue
            sid = obj.get("ObjectIdentifier")
            if not sid:
                continue
            props = obj.get("Properties") or {}
            name = props.get("name") or sid
            sid_name[sid] = name
            sid_kind[sid] = kind
            objects.append((kind, obj))
            if kind == "Group":
                members[sid] = [
                    m.get("ObjectIdentifier")
                    for m in (obj.get("Members") or [])
                    if m.get("ObjectIdentifier")
                ]
            if kind == "Domain" and domain_name is None:
                domain_name = name

    def resolve(sid: str) -> tuple[str, str]:
        if sid in sid_name:
            return sid_name[sid], sid_kind.get(sid, "Object")
        if sid in _WELL_KNOWN:
            return _WELL_KNOWN[sid], "WellKnown"
        return sid, "Unknown"

    def effective_users(sid: str, seen: set[str] | None = None) -> set[str]:
        """User leaves reachable from a principal by walking group membership."""
        if seen is None:
            seen = set()
        if sid in seen:
            return set()
        seen.add(sid)
        _, kind = resolve(sid)
        if kind == "User":
            return {sid}
        found: set[str] = set()
        for member_sid in members.get(sid, ()):
            found |= effective_users(member_sid, seen)
        return found

    # Second pass: invert each dangerous ACE into a finding. Deduplicate on the
    # (principal, right, target, inherited) tuple — the same control can appear
    # verbatim on an object from more than one collection method.
    seen_keys: set[tuple] = set()
    findings: list[BloodHoundFinding] = []

    for kind, obj in objects:
        target_sid = obj["ObjectIdentifier"]
        target_name = _short_name((obj.get("Properties") or {}).get("name"), target_sid)
        for ace in obj.get("Aces") or []:
            right = ace.get("RightName")
            if right not in _CONTROL_RIGHTS:
                continue
            principal_sid = ace.get("PrincipalSID")
            if not principal_sid:
                continue
            inherited = bool(ace.get("IsInherited"))
            key = (principal_sid, right, target_sid, inherited)
            if key in seen_keys:
                continue
            seen_keys.add(key)

            principal_name, principal_type = resolve(principal_sid)
            # BloodHound sometimes tags the principal type on the ACE itself;
            # trust the resolved object kind first, fall back to the ACE's hint.
            if principal_type in ("Unknown", "WellKnown") and ace.get("PrincipalType"):
                principal_type = ace["PrincipalType"]

            if kind == "Group" and right in _ADD_MEMBER_RIGHTS:
                category = "add_to_group"
            else:
                category = "edit_object"

            users = sorted(
                resolve(u)[0] for u in effective_users(principal_sid)
            )

            findings.append(
                BloodHoundFinding(
                    principal_name=principal_name,
                    principal_type=principal_type,
                    principal_sid=principal_sid,
                    right=right,
                    impact=RIGHT_IMPACT.get(right, right),
                    inherited=inherited,
                    target_name=target_name,
                    target_type=kind,
                    target_sid=target_sid,
                    category=category,
                    default_privileged=_is_default_privileged(principal_sid, principal_name),
                    effective_users=users,
                )
            )

    # Stable, readable order: notable (non-default) first, then by target name.
    findings.sort(
        key=lambda f: (
            f.default_privileged,
            f.category,
            f.target_name.lower(),
            f.principal_name.lower(),
            f.right,
        )
    )
    return BloodHoundResult(domain=domain_name, counts=counts, findings=findings)
