"""Linking existing (known) credentials to a host from the host page."""
from sqlmodel import Session, select

from engagement_manager.crypto import encrypt_secret
from engagement_manager.database import engine, init_db
from engagement_manager.models import (
    Credential,
    CredentialSource,
    Engagement,
    Host,
    HostCredential,
    SecretType,
)


def _client():
    from fastapi.testclient import TestClient
    from engagement_manager.app import app

    init_db()
    return TestClient(app)


def _seed():
    """One engagement with two hosts and two known credentials; a second
    engagement with its own credential, to prove scoping."""
    with Session(engine) as s:
        eng = Engagement(name="link-creds")
        s.add(eng)
        s.flush()
        h1 = Host(engagement_id=eng.id, ip="10.9.0.5", hostname="dc01")
        h2 = Host(engagement_id=eng.id, ip="10.9.0.6", hostname="fs01")
        cred = Credential(
            engagement_id=eng.id,
            domain="corp.local",
            username="svc_backup",
            secret_encrypted=encrypt_secret("hunter2"),
            secret_type=SecretType.password,
            source=CredentialSource.manual,
            validated=True,
        )
        cred2 = Credential(
            engagement_id=eng.id,
            domain="corp.local",
            username="svc_sql",
            secret_encrypted=encrypt_secret("hunter3"),
            secret_type=SecretType.ntlm,
        )
        other = Engagement(name="link-creds-other")
        s.add(other)
        s.flush()
        foreign = Credential(
            engagement_id=other.id,
            username="outsider",
            secret_encrypted=encrypt_secret("x"),
        )
        s.add(h1), s.add(h2), s.add(cred), s.add(cred2), s.add(foreign)
        s.commit()
        return eng.id, h2.id, cred.id, cred2.id, foreign.id


def _links(host_id):
    with Session(engine) as s:
        return s.exec(
            select(HostCredential).where(HostCredential.host_id == host_id)
        ).all()


def test_known_creds_offered_in_host_page_picker():
    client = _client()
    _, host_id, _, _, _ = _seed()
    page = client.get(f"/hosts/{host_id}").text
    assert f"/hosts/{host_id}/host-credentials/link" in page
    assert "svc_backup" in page and "svc_sql" in page


def test_link_known_creds_creates_links_without_new_credential_rows():
    client = _client()
    eng_id, host_id, cred_id, cred2_id, _ = _seed()
    r = client.post(
        f"/hosts/{host_id}/host-credentials/link",
        data={
            "credential_ids": [cred_id, cred2_id],
            "access_level": "admin",
            "proto": "smb",
        },
        follow_redirects=False,
    )
    assert r.status_code == 303
    links = _links(host_id)
    assert sorted(
        (l.credential_id, l.proto, l.access_level.value) for l in links
    ) == [(cred_id, "smb", "admin"), (cred2_id, "smb", "admin")]
    with Session(engine) as s:
        creds = s.exec(
            select(Credential).where(Credential.engagement_id == eng_id)
        ).all()
    assert len(creds) == 2  # linked, not duplicated


def test_relink_same_proto_is_noop_but_new_proto_adds_link():
    client = _client()
    _, host_id, cred_id, _, _ = _seed()
    for proto in ("smb", "smb", "winrm"):
        client.post(
            f"/hosts/{host_id}/host-credentials/link",
            data={"credential_ids": cred_id, "access_level": "user", "proto": proto},
        )
    assert sorted(l.proto for l in _links(host_id)) == ["smb", "winrm"]


def test_cross_engagement_credential_is_refused():
    client = _client()
    _, host_id, cred_id, _, foreign_id = _seed()
    # The foreign cred is skipped; the in-engagement one in the same batch still links.
    client.post(
        f"/hosts/{host_id}/host-credentials/link",
        data={
            "credential_ids": [foreign_id, cred_id],
            "access_level": "admin",
            "proto": "",
        },
    )
    assert [l.credential_id for l in _links(host_id)] == [cred_id]
