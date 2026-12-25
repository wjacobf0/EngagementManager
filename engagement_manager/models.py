"""Database models.

    Engagement                   -- one assessment; scopes everything below
      |- Host                    -- a target computer
      |    |- Service            -- an open port / service on that host
      |    |- WebPath            -- a web path found on it (gobuster dir)
      |- Credential              -- a username + secret (encrypted at rest)
      |- ScanImport              -- a raw nmap/nxc upload + parsed summary
      |- DomainUser              -- an account enumerated from an nxc user listing
      |- GroupMembership         -- a "<member> is in <group>" edge from LDAP
      |- AclFinding              -- one "<principal> can <right> <object>" edge
                                    inverted from a BloodHound collection
    HostCredential               -- which credential works on which host, and how
    Reachability                 -- a reach edge: you get to host X *via* host Y
                                    (via = null means straight from the operator box)
"""
from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from sqlmodel import Field, Relationship, SQLModel


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class EngagementStatus(str, Enum):
    planning = "planning"
    active = "active"
    reporting = "reporting"
    closed = "closed"


class HostStatus(str, Enum):
    unknown = "unknown"
    alive = "alive"
    down = "down"


class SecretType(str, Enum):
    password = "password"
    ntlm = "ntlm"
    nt_hash = "nt_hash"
    lm_hash = "lm_hash"
    dcc2 = "dcc2"  # MS-Cache v2 cached domain hash; crackable offline, no pass-the-hash
    kerberos = "kerberos"
    ssh_key = "ssh_key"
    other = "other"


class CredentialSource(str, Enum):
    manual = "manual"
    nxc = "nxc"
    dump = "dump"
    guess = "guess"
    other = "other"


class AccessLevel(str, Enum):
    none = "none"
    user = "user"
    admin = "admin"
    domain_admin = "domain_admin"


class Severity(str, Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class Engagement(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    name: str = Field(index=True)
    client: Optional[str] = None
    scope: Optional[str] = None
    status: EngagementStatus = Field(default=EngagementStatus.active)
    created_at: datetime = Field(default_factory=_utcnow)

    hosts: list["Host"] = Relationship(
        back_populates="engagement",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"},
    )
    credentials: list["Credential"] = Relationship(
        back_populates="engagement",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"},
    )
    scans: list["ScanImport"] = Relationship(
        back_populates="engagement",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"},
    )
    findings: list["Finding"] = Relationship(
        back_populates="engagement",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"},
    )
    domain_users: list["DomainUser"] = Relationship(
        back_populates="engagement",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"},
    )
    group_memberships: list["GroupMembership"] = Relationship(
        back_populates="engagement",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"},
    )
    acl_findings: list["AclFinding"] = Relationship(
        back_populates="engagement",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"},
    )


class Host(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    ip: str = Field(index=True)
    hostname: Optional[str] = Field(default=None, index=True)
    # Operator-chosen label (e.g. "web front", "DC") shown on the topology map.
    nickname: Optional[str] = None
    os: Optional[str] = None
    domain: Optional[str] = Field(default=None, index=True)
    status: HostStatus = Field(default=HostStatus.unknown)
    tags: Optional[str] = None
    notes: Optional[str] = None
    first_seen: datetime = Field(default_factory=_utcnow)
    last_seen: datetime = Field(default_factory=_utcnow)

    # OSCP progress: a shell, the user flag, privesc, and the proof flag. The
    # flag fields hold the actual local.txt / proof.txt contents when captured.
    foothold: bool = Field(default=False)
    local_flag: Optional[str] = None
    rooted: bool = Field(default=False)
    proof_flag: Optional[str] = None

    engagement: Optional[Engagement] = Relationship(back_populates="hosts")
    services: list["Service"] = Relationship(
        back_populates="host",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"},
    )
    web_paths: list["WebPath"] = Relationship(
        back_populates="host",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"},
    )
    host_credentials: list["HostCredential"] = Relationship(
        back_populates="host",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"},
    )
    scripts: list["Script"] = Relationship(
        back_populates="host",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"},
    )
    evidence: list["Evidence"] = Relationship(
        back_populates="host",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"},
    )
    exploits: list["Exploit"] = Relationship(
        back_populates="host",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"},
    )
    check_results: list["CheckResult"] = Relationship(
        back_populates="host",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"},
    )


# Port states that mean "something answers here". nmap's closed / filtered
# results aren't stored by imports (a scan through proxychains reports most
# ports as closed), and rows a user sets to those states are listed apart.
OPEN_PORT_STATES = ("open", "open|filtered", "localhost")  # localhost: netstat, loopback-only bind


class Service(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    host_id: int = Field(foreign_key="host.id", index=True)
    port: int
    protocol: str = Field(default="tcp")
    state: str = Field(default="open")
    service_name: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    banner: Optional[str] = None

    host: Optional[Host] = Relationship(back_populates="services")


class WebPath(SQLModel, table=True):
    """A web path found on a host by directory brute force (gobuster dir).

    `base_url` is the URL the scan targeted (scheme, name, optional port), kept
    whole so paths found on different virtual hosts of the same box stay
    distinct. Rows de-duplicate on (host, base_url, path); a re-import updates
    the stored status/size/redirect to the latest result.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    host_id: int = Field(foreign_key="host.id", index=True)
    base_url: str                 # e.g. "http://192.168.189.149" (no trailing /)
    port: int = Field(default=80)
    path: str                     # e.g. "/admin", always with a leading /
    status: Optional[int] = None  # HTTP status gobuster saw
    size: Optional[int] = None    # response size in bytes
    redirect: Optional[str] = None  # [--> target] if the response redirected
    source: str = Field(default="gobuster")
    created_at: datetime = Field(default_factory=_utcnow)

    host: Optional[Host] = Relationship(back_populates="web_paths")


class Credential(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    domain: Optional[str] = Field(default=None, index=True)
    username: str = Field(index=True)
    secret_encrypted: str  # ciphertext only; see crypto.py
    # Recovered plaintext for a hash credential (e.g. hashcat cracked the NTLM).
    # Lets one credential hold both the hash and the password it cracked to.
    cracked_encrypted: Optional[str] = None
    secret_type: SecretType = Field(default=SecretType.password)
    source: CredentialSource = Field(default=CredentialSource.manual)
    validated: bool = Field(default=False)
    # For a Kerberos ticket imported from a mimikatz `.kirbi` export: the
    # original filename. The raw ticket bytes live base64-encoded inside
    # secret_encrypted, so one credential row carries the whole ticket and an
    # engagement stays portable as engagement.db + secret.key.
    ticket_filename: Optional[str] = None
    notes: Optional[str] = None
    created_at: datetime = Field(default_factory=_utcnow)

    engagement: Optional[Engagement] = Relationship(back_populates="credentials")
    host_credentials: list["HostCredential"] = Relationship(
        back_populates="credential",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"},
    )


class HostCredential(SQLModel, table=True):
    """A credential proven (or attempted) against a host."""
    id: Optional[int] = Field(default=None, primary_key=True)
    host_id: int = Field(foreign_key="host.id", index=True)
    credential_id: int = Field(foreign_key="credential.id", index=True)
    access_level: AccessLevel = Field(default=AccessLevel.user)
    proven: bool = Field(default=True)
    proto: Optional[str] = None
    notes: Optional[str] = None
    created_at: datetime = Field(default_factory=_utcnow)

    host: Optional[Host] = Relationship(back_populates="host_credentials")
    credential: Optional[Credential] = Relationship(back_populates="host_credentials")


class Script(SQLModel, table=True):
    """A script or note attached to a host (e.g. a tunnel/pivot script)."""
    id: Optional[int] = Field(default=None, primary_key=True)
    host_id: int = Field(foreign_key="host.id", index=True)
    name: str
    description: Optional[str] = None
    filename: Optional[str] = None  # suggested download name
    content: str = ""
    created_at: datetime = Field(default_factory=_utcnow)

    host: Optional[Host] = Relationship(back_populates="scripts")


class Exploit(SQLModel, table=True):
    """An exploit used against a host, documented to OSCP report standard.

    Unmodified exploit  -> record only the title and the source `url`.
    Modified exploit     -> also record the modified `code`, the `shellcode_cmd`
    used to generate any shellcode, the `changes` made (highlighted), and the
    `explanation` of why. The report renders the two cases accordingly.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    host_id: int = Field(foreign_key="host.id", index=True)
    title: str
    url: Optional[str] = None       # source / original exploit location
    modified: bool = Field(default=False)
    code: Optional[str] = None      # modified exploit code (only if modified)
    shellcode_cmd: Optional[str] = None  # command used to generate shellcode
    changes: Optional[str] = None   # highlighted changes made
    explanation: Optional[str] = None    # why those changes were made
    created_at: datetime = Field(default_factory=_utcnow)

    host: Optional["Host"] = Relationship(back_populates="exploits")


class EvidenceKind(str, Enum):
    local = "local"    # local.txt proof screenshot
    proof = "proof"    # proof.txt proof screenshot
    other = "other"


class Evidence(SQLModel, table=True):
    """A proof screenshot attached to a host.

    The OSCP requires each local.txt / proof.txt to be shown in a screenshot
    that also shows the target's IP (ipconfig / ip addr) in the same frame.
    The image bytes live in the database (not on disk) so an engagement stays
    two portable files: copy engagement.db + secret.key and the proof comes too.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    host_id: int = Field(foreign_key="host.id", index=True)
    kind: EvidenceKind = Field(default=EvidenceKind.other)
    filename: Optional[str] = None
    content_type: str = Field(default="image/png")
    data: bytes = b""
    caption: Optional[str] = None
    created_at: datetime = Field(default_factory=_utcnow)

    host: Optional["Host"] = Relationship(back_populates="evidence")


class CheckResult(SQLModel, table=True):
    """The recorded outcome of a service check (e.g. FTP anonymous login).

    The service "checks" on the host page (the orange "N to check" flags) are
    computed live from the open ports, so without a stored result they reappear
    on every visit. Uploading the output of a check's command resolves it:

      * ``negative``  -- the check failed (anonymous login refused, host
        unreachable). The flag is retired so it stops nagging.
      * ``confirmed`` -- the check succeeded; kept as a real lead, highlighted.
      * ``unknown``   -- the output was inconclusive; the flag stays with a note.

    One result is kept per (host, check_key); re-uploading replaces it, and a
    "clear" restores the live flag.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    host_id: int = Field(foreign_key="host.id", index=True)
    check_key: str = Field(index=True)       # CheckGroup key, e.g. "ftp"
    outcome: str = Field(default="unknown")  # confirmed | negative | unknown
    detail: Optional[str] = None             # the output line the verdict came from
    raw: Optional[str] = None                # the uploaded output (capped)
    created_at: datetime = Field(default_factory=_utcnow)

    host: Optional["Host"] = Relationship(back_populates="check_results")


class ReachMethod(str, Enum):
    direct = "direct"        # straight from the operator box, no tunnel
    ssh = "ssh"              # ssh -L / -D port forward
    socks = "socks"          # socks proxy (e.g. proxychains over a pivot)
    chisel = "chisel"
    ligolo = "ligolo"
    rdp = "rdp"
    other = "other"


class Reachability(SQLModel, table=True):
    """How a host was reached: directly, or tunneled through another host.

    `via_host_id` is the pivot you went through; null means you reached it
    straight from the operator/engagement box. The graph of these edges, rooted
    at the operator box, is the engagement's network topology.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    host_id: int = Field(foreign_key="host.id", index=True)
    via_host_id: Optional[int] = Field(default=None, foreign_key="host.id", index=True)
    method: ReachMethod = Field(default=ReachMethod.direct)
    port: Optional[int] = None
    script_id: Optional[int] = Field(default=None, foreign_key="script.id")
    discovered_by_scan_id: Optional[int] = Field(default=None, foreign_key="scanimport.id")
    notes: Optional[str] = None
    created_at: datetime = Field(default_factory=_utcnow)


class Finding(SQLModel, table=True):
    """A vulnerability / finding, optionally tied to a host.

    Severity and the free-text fields map onto the usual report sections:
    `description` (what it is / impact) and `steps` (how it was exploited).
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    host_id: Optional[int] = Field(default=None, foreign_key="host.id", index=True)
    title: str
    severity: Severity = Field(default=Severity.medium)
    description: Optional[str] = None
    steps: Optional[str] = None
    created_at: datetime = Field(default_factory=_utcnow)

    engagement: Optional[Engagement] = Relationship(back_populates="findings")
    host: Optional[Host] = Relationship()


class ScanImport(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    tool: str
    vantage_host_id: Optional[int] = Field(default=None, foreign_key="host.id")
    filename: Optional[str] = None
    raw: str
    summary: Optional[str] = None
    hosts_created: int = Field(default=0)
    hosts_updated: int = Field(default=0)
    imported_at: datetime = Field(default_factory=_utcnow)

    engagement: Optional[Engagement] = Relationship(back_populates="scans")


class DomainUser(SQLModel, table=True):
    """A domain/local account enumerated during the engagement.

    These come from a NetExec user listing (``--users`` / ``--rid-brute``) or
    are added by hand. They are an inventory of accounts in scope — distinct
    from Credential, which holds secrets we actually captured. Matching the two
    by username shows which enumerated accounts we already own.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    domain: Optional[str] = Field(default=None, index=True)
    username: str = Field(index=True)
    rid: Optional[int] = None
    description: Optional[str] = None
    bad_pwd_count: Optional[int] = None
    last_pw_set: Optional[str] = None  # kept as text; NetExec prints dates or "<never>"
    enabled: Optional[bool] = None
    source: str = Field(default="manual")  # "nxc" for imports, "manual" otherwise
    notes: Optional[str] = None
    # Roast results matched to this account. The SPN (if kerberoastable) is plain
    # metadata; the crackable hashes are encrypted at rest like other secrets.
    spn: Optional[str] = None
    kerberoast_encrypted: Optional[str] = None  # $krb5tgs$... ciphertext
    asrep_encrypted: Optional[str] = None       # $krb5asrep$... ciphertext
    # Attributes pulled with LDAP --query (incl. effective write permissions),
    # stored as a JSON object {attribute: [values]}. memberOf is routed to
    # GroupMembership instead and not kept here.
    ldap_attrs: Optional[str] = None
    created_at: datetime = Field(default_factory=_utcnow)

    engagement: Optional[Engagement] = Relationship(back_populates="domain_users")


class GroupMembership(SQLModel, table=True):
    """One "<member> is in <group>" edge enumerated over LDAP.

    Stored as plain (group, member) name pairs rather than foreign keys so a
    membership survives whether or not the member is in the DomainUser
    inventory, and so a group needs no separate table. The Domain Users page
    joins these to each account by (domain, username) to show its groups.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    domain: Optional[str] = Field(default=None, index=True)
    group_name: str = Field(index=True)
    member: str = Field(index=True)  # the member's sAMAccountName
    source: str = Field(default="nxc")
    created_at: datetime = Field(default_factory=_utcnow)

    engagement: Optional[Engagement] = Relationship(back_populates="group_memberships")


class AclFinding(SQLModel, table=True):
    """One outbound-control edge inverted from a BloodHound/SharpHound collection.

    A SharpHound collection records, on each object, the ACEs that apply *to*
    it. This table stores the inverted view — "``principal`` can exercise
    ``right`` over ``target``" — which is what an operator actually hunts for.
    Because control is almost always granted to a group rather than a user, each
    row also carries ``effective_users``: the real accounts the principal
    expands to through (nested) group membership, newline-separated. That answers
    "which *users* can do this" directly, even when no user holds the ACE itself.

    Rows are rebuilt wholesale on every import for an engagement (the collection
    is a point-in-time snapshot, not an accumulating log), so there is no
    per-row de-duplication across imports to maintain.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    engagement_id: int = Field(foreign_key="engagement.id", index=True)
    principal_name: str = Field(index=True)
    principal_type: Optional[str] = None       # User | Group | Computer | …
    principal_sid: Optional[str] = None
    right: str                                  # GenericAll, WriteDacl, …
    impact: Optional[str] = None                # plain-English consequence
    inherited: bool = Field(default=False)
    target_name: str = Field(index=True)
    target_type: Optional[str] = None           # Group | User | Computer | …
    target_sid: Optional[str] = None
    # "add_to_group" (control over a group) or "edit_object" (control over any
    # other object). The two questions the page is built to answer.
    category: str = Field(default="edit_object", index=True)
    # The principal is a built-in tier-0 admin (Domain Admins, Administrators…),
    # which holds sweeping control by design. Hidden from the default view.
    default_privileged: bool = Field(default=False, index=True)
    # Newline-separated user account names the principal expands to.
    effective_users: Optional[str] = None
    # The collection this came from, for provenance on the page.
    source_file: Optional[str] = None
    domain: Optional[str] = Field(default=None, index=True)
    created_at: datetime = Field(default_factory=_utcnow)

    engagement: Optional[Engagement] = Relationship(back_populates="acl_findings")
