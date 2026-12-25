"""Importing an NTDS hash dump into credentials (import_ntds).

Covers the first import, idempotent re-import, and merging with a credential
already captured another way: a weaker stored secret (a DCC2) is promoted to the
NT hash, while an equally usable but different NT hash is kept in the notes.
"""
from sqlmodel import Session, select

from engagement_manager.crypto import decrypt_secret, encrypt_secret
from engagement_manager.database import engine, init_db
from engagement_manager.ingest import import_mimikatz, import_ntds
from engagement_manager.models import (
    Credential,
    CredentialSource,
    Engagement,
    SecretType,
)

NTDS = """\
Administrator:500:aad3b435b51404eeaad3b435b51404ee:c33b5cf9fa1b1bb4894d4a6cd7c54034::: (status=Enabled)
Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0::: (status=Disabled)
joe:1106:aad3b435b51404eeaad3b435b51404ee:08d7a47a6f9f66b97b1bae4178747494::: (status=Enabled)
DC01$:1001:aad3b435b51404eeaad3b435b51404ee:5d4a49a194cd560a2fd583025dff2f16::: (status=Enabled)
"""

JOE_NT = "08d7a47a6f9f66b97b1bae4178747494"


def _engagement(name: str) -> Engagement:
    init_db()
    with Session(engine) as session:
        eng = session.exec(select(Engagement).where(Engagement.name == name)).first()
        if not eng:
            eng = Engagement(name=name)
            session.add(eng)
            session.commit()
            session.refresh(eng)
        return eng


def _creds(eng_id: int) -> dict[str, Credential]:
    with Session(engine) as session:
        rows = session.exec(
            select(Credential).where(Credential.engagement_id == eng_id)
        ).all()
        for c in rows:
            session.expunge(c)
        return {c.username: c for c in rows}


def test_first_import_creates_pth_credentials():
    eng = _engagement("ntds-first")
    with Session(engine) as session:
        record = import_ntds(session, eng.id, NTDS, "dc01.ntds")

    creds = _creds(eng.id)
    assert set(creds) == {"Administrator", "Guest", "joe", "DC01$"}

    admin = creds["Administrator"]
    assert admin.secret_type == SecretType.nt_hash
    assert admin.source == CredentialSource.dump
    assert decrypt_secret(admin.secret_encrypted) == "c33b5cf9fa1b1bb4894d4a6cd7c54034"
    assert "RID 500" in admin.notes

    # Status and machine-account facts land in the notes.
    assert "account disabled" in creds["Guest"].notes
    assert "NT hash of an empty password" in creds["Guest"].notes
    assert "machine account" in creds["DC01$"].notes

    assert "4 account(s)" in record.summary
    assert "1 machine account(s)" in record.summary
    assert record.tool == "ntds"


def test_reimport_is_idempotent():
    eng = _engagement("ntds-reimport")
    with Session(engine) as session:
        import_ntds(session, eng.id, NTDS, "dc01.ntds")
    before = len(_creds(eng.id))
    with Session(engine) as session:
        record = import_ntds(session, eng.id, NTDS, "dc01.ntds")
    after = _creds(eng.id)
    assert len(after) == before  # no duplicate rows
    assert "0 new credential(s)" in record.summary
    assert decrypt_secret(after["joe"].secret_encrypted) == JOE_NT


def test_promotes_over_a_weaker_dcc2():
    """A crack-only DCC2 already stored is replaced by the usable NT hash."""
    eng = _engagement("ntds-over-dcc2")
    # No "Domain name" line, so the cached account parses with no domain and
    # merges with the bare "joe" the NTDS dump carries.
    dcc2 = (
        "mimikatz # lsadump::cache\n"
        "\n"
        "[NL$1 - 12/25/2026 5:02:00 PM]\n"
        "RID       : 00000456 (1106)\n"
        "User      : joe\n"
        "MsCacheV2 : cd21be418f01f5591ac8df1fdeaa54b6\n"
        "mimikatz # exit\n"
    )
    with Session(engine) as session:
        import_mimikatz(session, eng.id, dcc2, "cache.txt")
    # Precondition: joe is stored as a DCC2 only.
    assert _creds(eng.id)["joe"].secret_type == SecretType.dcc2

    with Session(engine) as session:
        import_ntds(session, eng.id, NTDS, "dc01.ntds")

    joe = _creds(eng.id)["joe"]
    assert joe.secret_type == SecretType.nt_hash
    assert decrypt_secret(joe.secret_encrypted) == JOE_NT
    # The DCC2 isn't lost — it stays in the notes.
    assert "cd21be418f01f5591ac8df1fdeaa54b6" in (joe.notes or "")


def test_keeps_a_differing_nt_hash_in_notes():
    """An equally usable but different NT hash doesn't overwrite the primary."""
    eng = _engagement("ntds-differing-hash")
    other_hash = "ffffffffffffffffffffffffffffffff"
    with Session(engine) as session:
        session.add(Credential(
            engagement_id=eng.id,
            username="joe",
            secret_encrypted=encrypt_secret(other_hash),
            secret_type=SecretType.nt_hash,
            source=CredentialSource.dump,
        ))
        session.commit()

    with Session(engine) as session:
        import_ntds(session, eng.id, NTDS, "dc01.ntds")

    joe = _creds(eng.id)["joe"]
    # Primary is untouched; the NTDS hash is recorded alongside it.
    assert decrypt_secret(joe.secret_encrypted) == other_hash
    assert JOE_NT in (joe.notes or "")
