"""Cross-upload merge of mimikatz dumps in import_mimikatz.

A DCC2 (lsadump::cache) dump and an lsass (sekurlsa::logonpasswords) dump often
cover the same accounts. Whichever is uploaded first, the account must end up
with the most usable secret as its primary (an NT hash / plaintext, not the
crack-only DCC2) and keep the other secret rather than dropping it.
"""
from sqlmodel import Session, select

from engagement_manager.crypto import decrypt_secret
from engagement_manager.database import engine, init_db
from engagement_manager.ingest import import_mimikatz
from engagement_manager.models import Credential, Engagement, SecretType

# yoshi and leon appear in both dumps; the cache dump has only their DCC2 hash,
# the logon dump has the NT hash (and, for the kerberos package, the plaintext).
DCC2 = """\
mimikatz # lsadump::cache
Domain : DEV04
SysKey : f7cee984f750db37e50721c73aa631ad
Local name : DEV04 ( S-1-5-21-1033687970-4021173991-2854936728 )
Domain name : MEDTECH ( S-1-5-21-976142013-3766213998-138799841 )
Domain FQDN : medtech.com

[NL$2 - 12/25/2026 5:02:00 PM]
RID       : 00000456 (1110)
User      : MEDTECH\\yoshi
MsCacheV2 : cd21be418f01f5591ac8df1fdeaa54b6

[NL$3 - 7/27/2026 3:58:40 PM]
RID       : 00000451 (1105)
User      : MEDTECH\\leon
MsCacheV2 : f8f0f2ff3a78fb0cac47cc35cc2731fe

mimikatz # exit
"""

LSASS = """\
mimikatz # sekurlsa::logonpasswords

Authentication Id : 0 ; 23861703 (00000000:016c19c7)
Session           : CachedInteractive from 2
User Name         : yoshi
Domain            : MEDTECH
Logon Server      : DC01
	msv :
	 [00000003] Primary
	 * Username : yoshi
	 * Domain   : MEDTECH
	 * NTLM     : fdf36048c1cf88f5630381c5e38feb8e
	 * SHA1     : 46d778aa60c13155094d085faef70a1f92442773
	kerberos :
	 * Username : yoshi
	 * Domain   : MEDTECH.COM
	 * Password : Mushroom!

Authentication Id : 0 ; 515849 (00000000:0007df09)
Session           : Interactive from 1
User Name         : leon
Domain            : MEDTECH
Logon Server      : DC01
	msv :
	 [00000003] Primary
	 * Username : leon
	 * Domain   : MEDTECH
	 * NTLM     : 2e208ad146efda5bc44869025e06544a
	 * SHA1     : 8d1c9e13d2d2c20dbee8b4eacb20b73f06573c96
	kerberos :
	 * Username : leon
	 * Domain   : MEDTECH.COM
	 * Password : rabbit:)

mimikatz # exit
"""

YOSHI_DCC2 = "$DCC2$10240#yoshi#cd21be418f01f5591ac8df1fdeaa54b6"
YOSHI_NT = "fdf36048c1cf88f5630381c5e38feb8e"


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


def _yoshi(eng_id: int) -> Credential:
    with Session(engine) as session:
        creds = session.exec(
            select(Credential).where(
                Credential.engagement_id == eng_id,
                Credential.username == "yoshi",
            )
        ).all()
        assert len(creds) == 1, f"expected one yoshi credential, got {len(creds)}"
        cred = creds[0]
        # Detach a plain copy so assertions can run after the session closes.
        session.expunge(cred)
        return cred


def test_dcc2_then_lsass_promotes_nt_hash():
    """The reported bug: dcc2.txt uploaded first, then lsass.txt."""
    eng = _engagement("mimikatz-dcc2-first")
    with Session(engine) as session:
        import_mimikatz(session, eng.id, DCC2, "dcc2.txt")
    with Session(engine) as session:
        import_mimikatz(session, eng.id, LSASS, "lsass.txt")

    cred = _yoshi(eng.id)
    # The usable NT hash is now the primary secret, not the crack-only DCC2.
    assert cred.secret_type == SecretType.nt_hash
    assert decrypt_secret(cred.secret_encrypted) == YOSHI_NT
    # The plaintext from the kerberos package rides along as the cracked value.
    assert cred.cracked_encrypted and decrypt_secret(cred.cracked_encrypted) == "Mushroom!"
    # The DCC2 is not lost — it is preserved in the notes.
    assert YOSHI_DCC2 in (cred.notes or "")


def test_lsass_then_dcc2_matches_other_order():
    """The opposite order must reach the same end state."""
    eng = _engagement("mimikatz-lsass-first")
    with Session(engine) as session:
        import_mimikatz(session, eng.id, LSASS, "lsass.txt")
    with Session(engine) as session:
        import_mimikatz(session, eng.id, DCC2, "dcc2.txt")

    cred = _yoshi(eng.id)
    assert cred.secret_type == SecretType.nt_hash
    assert decrypt_secret(cred.secret_encrypted) == YOSHI_NT
    assert cred.cracked_encrypted and decrypt_secret(cred.cracked_encrypted) == "Mushroom!"
    assert YOSHI_DCC2 in (cred.notes or "")
