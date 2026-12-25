"""Inverting a BloodHound collection's ACLs into object-control findings."""
import io
import json
import zipfile

from sqlmodel import Session, select

from engagement_manager.database import engine, init_db
from engagement_manager.ingest import import_bloodhound
from engagement_manager.models import AclFinding, Engagement
from engagement_manager.parsers.bloodhound import parse_bloodhound_zip

DOM = "S-1-5-21-111-222-333"


def _collection() -> bytes:
    """A tiny synthetic SharpHound-shaped collection.

    HELPDESK (holding only the user mallory) has GenericAll over the IT ADMINS
    group (so mallory can add herself to it) and GenericWrite over the user ceo
    (so mallory can edit that account). DOMAIN ADMINS (RID 512) also controls
    IT ADMINS — the built-in, expected case.
    """
    def doc(kind, data):
        return {"meta": {"type": kind, "count": len(data), "version": 6}, "data": data}

    users = [
        {
            "ObjectIdentifier": f"{DOM}-1106",
            "Properties": {"name": "MALLORY@CORP.LOCAL"},
            "Aces": [],
        },
        {
            "ObjectIdentifier": f"{DOM}-1108",
            "Properties": {"name": "CEO@CORP.LOCAL"},
            # HELPDESK can write any attribute on the CEO account.
            "Aces": [
                {
                    "RightName": "GenericWrite",
                    "PrincipalSID": f"{DOM}-1105",
                    "PrincipalType": "Group",
                    "IsInherited": False,
                }
            ],
        },
    ]
    groups = [
        {
            "ObjectIdentifier": f"{DOM}-1105",
            "Properties": {"name": "HELPDESK@CORP.LOCAL"},
            "Members": [{"ObjectIdentifier": f"{DOM}-1106", "ObjectType": "User"}],
            "Aces": [],
        },
        {
            "ObjectIdentifier": f"{DOM}-1107",
            "Properties": {"name": "IT ADMINS@CORP.LOCAL"},
            "Members": [],
            "Aces": [
                {   # non-privileged: HELPDESK can add members to IT ADMINS
                    "RightName": "GenericAll",
                    "PrincipalSID": f"{DOM}-1105",
                    "PrincipalType": "Group",
                    "IsInherited": False,
                },
                {   # built-in tier-0: Domain Admins also control it (expected)
                    "RightName": "GenericAll",
                    "PrincipalSID": f"{DOM}-512",
                    "PrincipalType": "Group",
                    "IsInherited": True,
                },
            ],
        },
        {
            "ObjectIdentifier": f"{DOM}-512",
            "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL"},
            "Members": [],
            "Aces": [],
        },
    ]
    domains = [
        {
            "ObjectIdentifier": DOM,
            "Properties": {"name": "CORP.LOCAL"},
            "Aces": [],
        }
    ]

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("x_users.json", json.dumps(doc("users", users)))
        zf.writestr("x_groups.json", json.dumps(doc("groups", groups)))
        zf.writestr("x_domains.json", json.dumps(doc("domains", domains)))
    return buf.getvalue()


def _find(findings, principal, right, target):
    for f in findings:
        if (
            f.principal_name.startswith(principal)
            and f.right == right
            and f.target_name.startswith(target)
        ):
            return f
    raise AssertionError(f"no finding {principal} {right} -> {target}")


def test_parser_inverts_and_categorizes():
    result = parse_bloodhound_zip(_collection())
    assert result.domain == "CORP.LOCAL"

    # Control over a group is an "add to group" finding; the holder expands to
    # the real user that can then add themselves.
    add = _find(result.findings, "HELPDESK", "GenericAll", "IT ADMINS")
    assert add.category == "add_to_group"
    assert add.default_privileged is False
    assert add.effective_users == ["MALLORY@CORP.LOCAL"]

    # Control over a user is an "edit object" finding — note the object name.
    edit = _find(result.findings, "HELPDESK", "GenericWrite", "CEO")
    assert edit.category == "edit_object"
    assert edit.target_type == "User"
    assert edit.effective_users == ["MALLORY@CORP.LOCAL"]


def test_builtin_admins_flagged_not_dropped():
    result = parse_bloodhound_zip(_collection())
    da = _find(result.findings, "DOMAIN ADMINS", "GenericAll", "IT ADMINS")
    assert da.default_privileged is True
    # Still present in the raw result — only the view hides it.
    assert da.category == "add_to_group"


def test_single_json_document_without_zip():
    """A lone exported .json (not a zip) is accepted too."""
    doc = {
        "meta": {"type": "groups", "count": 1, "version": 6},
        "data": [
            {
                "ObjectIdentifier": f"{DOM}-1107",
                "Properties": {"name": "IT ADMINS@CORP.LOCAL"},
                "Members": [],
                "Aces": [
                    {
                        "RightName": "WriteOwner",
                        "PrincipalSID": f"{DOM}-1106",
                        "PrincipalType": "User",
                        "IsInherited": False,
                    }
                ],
            }
        ],
    }
    result = parse_bloodhound_zip(json.dumps(doc).encode())
    f = _find(result.findings, f"{DOM}-1106", "WriteOwner", "IT ADMINS")
    assert f.category == "add_to_group"


def test_bad_input_raises():
    import pytest

    with pytest.raises(ValueError):
        parse_bloodhound_zip(b"")
    with pytest.raises(ValueError):
        parse_bloodhound_zip(b"not json or a zip at all")


def test_import_replaces_prior_snapshot():
    init_db()
    with Session(engine) as s:
        eng = Engagement(name="bh-import")
        s.add(eng)
        s.commit()
        s.refresh(eng)
        eid = eng.id

    with Session(engine) as s:
        total, notable, domain = import_bloodhound(s, eid, _collection(), "run1.zip")
        assert domain == "CORP.LOCAL"
        assert notable >= 2          # HELPDESK's two edges
        assert total > notable       # plus the built-in Domain Admins edge

    # Re-importing the same snapshot must not accumulate duplicates.
    with Session(engine) as s:
        import_bloodhound(s, eid, _collection(), "run2.zip")
        rows = s.exec(
            select(AclFinding).where(AclFinding.engagement_id == eid)
        ).all()
        assert len(rows) == total
        # effective_users round-trips as newline-joined text
        add = next(
            r for r in rows
            if r.principal_name.startswith("HELPDESK") and r.target_name.startswith("IT ADMINS")
        )
        assert add.effective_users == "MALLORY@CORP.LOCAL"
