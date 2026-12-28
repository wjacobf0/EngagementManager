"""Importing NetExec SAM / LSA secret dumps (parse_nxc_secrets, import_nxc_secrets).

Covers the parser's recognition of each line type and the importer's behaviour:
local accounts stamped with the host name, the machine-account and cached-logon
secrets keeping their own domain, Kerberos keys / key material dropped, idempotent
re-import, and merging with an account already captured another way.
"""
import pytest
from sqlmodel import Session, select

from engagement_manager.crypto import decrypt_secret, encrypt_secret
from engagement_manager.database import engine, init_db
from engagement_manager.ingest import import_nxc, import_nxc_secrets
from engagement_manager.parsers.nxc_secrets import parse_nxc_secrets
from engagement_manager.models import (
    Credential,
    CredentialSource,
    Engagement,
    Host,
    SecretType,
)

SAM = """\
SMB   172.16.156.13   445    PROD01    [*] Windows Server 2022 Build 20348 x64 (name:PROD01) (domain:medtech.com) (signing:False) (SMBv1:False)
SMB   172.16.156.13   445    PROD01    [+] medtech.com\\leon:rabbit:) (Pwn3d!)
SMB   172.16.156.13   445    PROD01    [*] Dumping SAM hashes
SMB   172.16.156.13   445    PROD01    Administrator:500:aad3b435b51404eeaad3b435b51404ee:aa53d35834f2cf125422f48091de5a42:::
SMB   172.16.156.13   445    PROD01    Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
SMB   172.16.156.13   445    PROD01    offsec:1000:aad3b435b51404eeaad3b435b51404ee:2892d26cdf84d7a70e2eb3b9f05c425e:::
SMB   172.16.156.13   445    PROD01    cloudbase-init:1001:aad3b435b51404eeaad3b435b51404ee:0a743a3cd302ee7359876883e30bd9ee:::
SMB   172.16.156.13   445    PROD01    [+] Added 7 SAM hashes to the database
"""

LSA = """\
SMB   172.16.156.13   445    PROD01    [*] Windows Server 2022 Build 20348 x64 (name:PROD01) (domain:medtech.com) (signing:False) (SMBv1:False)
SMB   172.16.156.13   445    PROD01    [+] medtech.com\\leon:rabbit:) (Pwn3d!)
SMB   172.16.156.13   445    PROD01    [*] Dumping LSA secrets
SMB   172.16.156.13   445    PROD01    MEDTECH.COM /Administrator:$DCC2$10240#Administrator#a7c5480e8c1ef0ffec54e99275e6e0f7: (2022-10-07 10:14:07.203149+00:00)
SMB   172.16.156.13   445    PROD01    MEDTECH\\PROD01$:aes256-cts-hmac-sha1-96:c4bc1926148cefad2982964c1a1e39c755d3f9fded3bd49c21dbc1e89a47d9be
SMB   172.16.156.13   445    PROD01    MEDTECH\\PROD01$:aes128-cts-hmac-sha1-96:bcb33ecffbf988adaed709daa8415b81
SMB   172.16.156.13   445    PROD01    MEDTECH\\PROD01$:des-cbc-md5:5b3be5df6d80947f
SMB   172.16.156.13   445    PROD01    MEDTECH\\PROD01$:plain_password_hex:2f3be6a4caa786a140069f110e3a9b0208275f5e3882f9dae042a79720218e16
SMB   172.16.156.13   445    PROD01    MEDTECH\\PROD01$:aad3b435b51404eeaad3b435b51404ee:592feaef5615133e10bca670b772dd1b:::
SMB   172.16.156.13   445    PROD01    dpapi_machinekey:2f1c686517b729573bf63bd6c1b232cd7abef214
SMB   172.16.156.13   445    PROD01    dpapi_userkey:381bd7aa24e7a5bca4c61cebe045cae0fb0427f1
SMB   172.16.156.13   445    PROD01    cloudbase-init:GIAiAPSNcb8ATH29cZKD
SMB   172.16.156.13   445    PROD01    [+] Dumped 8 LSA secrets to /home/kali/.nxc/logs/lsa/x.secrets
"""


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


def _creds_all(eng_id: int) -> list[Credential]:
    with Session(engine) as session:
        rows = session.exec(
            select(Credential).where(Credential.engagement_id == eng_id)
        ).all()
        for c in rows:
            session.expunge(c)
        return list(rows)


def _by_user(eng_id: int) -> dict[str, Credential]:
    return {c.username: c for c in _creds_all(eng_id)}


# --------------------------------------------------------------------------- #
# Parser
# --------------------------------------------------------------------------- #
def test_parse_sam_reads_host_and_local_accounts():
    dump = parse_nxc_secrets(SAM)
    assert dump.ip == "172.16.156.13"
    assert dump.hostname == "PROD01"
    assert dump.ad_domain == "medtech.com"
    assert dump.os == "Windows Server 2022 Build 20348 x64"
    assert dump.kind == "SAM"
    names = {s.username: s for s in dump.secrets}
    # Local accounts, each with an NT hash; the login line is not a secret.
    assert set(names) == {"Administrator", "Guest", "offsec", "cloudbase-init"}
    assert names["Administrator"].nt_hash == "aa53d35834f2cf125422f48091de5a42"
    assert names["Administrator"].rid == 500
    assert all(s.domain is None for s in dump.secrets)  # bare until the importer stamps


def test_parse_lsa_recognises_each_secret_type_and_skips_the_rest():
    dump = parse_nxc_secrets(LSA)
    assert dump.kind == "LSA"
    by_user = {s.username: s for s in dump.secrets}
    # Only the three reusable secrets survive.
    assert set(by_user) == {"Administrator", "PROD01$", "cloudbase-init"}

    cached = by_user["Administrator"]
    assert cached.domain == "MEDTECH.COM"
    assert cached.dcc2 == "$DCC2$10240#Administrator#a7c5480e8c1ef0ffec54e99275e6e0f7"

    machine = by_user["PROD01$"]
    assert machine.domain == "MEDTECH"
    assert machine.machine_account is True
    assert machine.nt_hash == "592feaef5615133e10bca670b772dd1b"

    svc = by_user["cloudbase-init"]
    assert svc.password == "GIAiAPSNcb8ATH29cZKD"
    # Kerberos keys, plain_password_hex and dpapi_* are dropped entirely.
    assert not any(s.password and s.password.startswith("aes") for s in dump.secrets)


# --------------------------------------------------------------------------- #
# Importer
# --------------------------------------------------------------------------- #
def test_sam_import_stamps_host_name_on_local_accounts():
    eng = _engagement("nxc-sam")
    with Session(engine) as session:
        record = import_nxc_secrets(session, eng.id, SAM, "sam.txt")

    creds = _by_user(eng.id)
    assert set(creds) == {"Administrator", "Guest", "offsec", "cloudbase-init"}
    admin = creds["Administrator"]
    assert admin.domain == "PROD01"  # stamped with the machine name
    assert admin.secret_type == SecretType.nt_hash
    assert admin.source == CredentialSource.dump
    assert decrypt_secret(admin.secret_encrypted) == "aa53d35834f2cf125422f48091de5a42"
    assert "RID 500" in admin.notes
    assert "nxc SAM on PROD01" in admin.notes
    assert "NT hash of an empty password" in creds["Guest"].notes
    assert "nxc SAM dump on PROD01" in record.summary

    # The host is matched/created from the output and gets its identity filled in.
    with Session(engine) as session:
        host = session.exec(
            select(Host).where(Host.engagement_id == eng.id, Host.ip == "172.16.156.13")
        ).first()
        assert host.hostname == "PROD01"
        assert host.domain == "medtech.com"
        assert record.vantage_host_id == host.id


def test_lsa_import_keeps_explicit_domains_and_stamps_local_secret():
    eng = _engagement("nxc-lsa")
    with Session(engine) as session:
        import_nxc_secrets(session, eng.id, LSA, "lsa.txt")

    creds = _by_user(eng.id)
    assert set(creds) == {"Administrator", "PROD01$", "cloudbase-init"}

    cached = creds["Administrator"]
    assert cached.domain == "MEDTECH.COM"
    assert cached.secret_type == SecretType.dcc2
    assert "hashcat -m 2100" in cached.notes

    machine = creds["PROD01$"]
    assert machine.domain == "MEDTECH"
    assert machine.secret_type == SecretType.nt_hash
    assert "machine account" in machine.notes

    svc = creds["cloudbase-init"]
    assert svc.domain == "PROD01"  # bare local account gets the host name
    assert svc.secret_type == SecretType.password
    assert decrypt_secret(svc.secret_encrypted) == "GIAiAPSNcb8ATH29cZKD"


SAM_WITH_ERROR = """\
SMB   172.16.156.10   445    DC01    [*] Windows Server 2022 Build 20348 x64 (name:DC01) (domain:medtech.com) (signing:True) (SMBv1:False) (DC:True)
SMB   172.16.156.10   445    DC01    [+] medtech.com\\leon:rabbit:) (Pwn3d!)
SMB   172.16.156.10   445    DC01    [*] Dumping SAM hashes
SMB   172.16.156.10   445    DC01    Administrator:500:aad3b435b51404eeaad3b435b51404ee:6bff4295a37d9c810ab95210a732f25a:::
SMB   172.16.156.10   445    DC01    Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
SMB   172.16.156.10   445    DC01    DefaultAccount:503:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
[10:25:43] ERROR    SAM hashes extraction for user WDAGUtilityAccount failed. The account doesn't have hash information.                              regsecrets.py:595
SMB   172.16.156.10   445    DC01    [+] Added 3 SAM hashes to the database
"""


def test_nxc_error_lines_are_ignored():
    """A NetExec per-account ERROR line (no column header) is skipped, and the
    surrounding hash lines still import."""
    eng = _engagement("nxc-secrets-error")
    with Session(engine) as session:
        record = import_nxc_secrets(session, eng.id, SAM_WITH_ERROR, "sam.txt")
    creds = _by_user(eng.id)
    # The failed WDAGUtilityAccount isn't present; the three real hashes are.
    assert set(creds) == {"Administrator", "Guest", "DefaultAccount"}
    assert creds["Administrator"].domain == "DC01"
    assert "3 new credential(s)" in record.summary


PLAIN_SCAN = """\
SMB   10.0.0.5   445    DC01    [*] Windows 10.0 Build 19041 x64 (name:DC01) (domain:corp.local) (signing:True) (SMBv1:False)
SMB   10.0.0.5   445    DC01    [+] corp.local\\admin:P@ssw0rd (Pwn3d!)
"""


def test_plain_scan_in_the_secrets_importer_is_rejected():
    """A plain NetExec scan dropped in the SAM/LSA importer gets a clear error
    pointing at the right tab, rather than a silent empty import."""
    eng = _engagement("nxc-secrets-wrong-plain")
    with Session(engine) as session:
        with pytest.raises(ValueError, match="NetExec"):
            import_nxc_secrets(session, eng.id, PLAIN_SCAN, "scan.txt")


def test_sam_dump_in_the_plain_importer_is_rejected():
    """The mistake the other way around: a --sam dump dropped in the plain
    NetExec importer is steered to the SAM/LSA tab instead of importing nothing."""
    eng = _engagement("nxc-wrong-sam")
    with Session(engine) as session:
        with pytest.raises(ValueError, match="SAM/LSA"):
            import_nxc(session, eng.id, SAM, "sam.txt")


def test_reimport_is_idempotent():
    eng = _engagement("nxc-secrets-reimport")
    with Session(engine) as session:
        import_nxc_secrets(session, eng.id, SAM, "sam.txt")
    before = len(_creds_all(eng.id))
    with Session(engine) as session:
        record = import_nxc_secrets(session, eng.id, SAM, "sam.txt")
    assert len(_creds_all(eng.id)) == before  # no duplicates
    assert "0 new credential(s)" in record.summary


def test_lsa_plaintext_becomes_cracked_value_behind_the_sam_hash():
    """cloudbase-init: the LSA cleartext is kept as the cracked value when the
    SAM NT hash (more usable) is promoted over it."""
    eng = _engagement("nxc-secrets-merge")
    # LSA first: cloudbase-init stored as a plaintext (domain PROD01).
    with Session(engine) as session:
        import_nxc_secrets(session, eng.id, LSA, "lsa.txt")
    cbi = _by_user(eng.id)["cloudbase-init"]
    assert cbi.secret_type == SecretType.password

    # Then SAM: the NT hash is promoted, the plaintext retained as the crack.
    with Session(engine) as session:
        import_nxc_secrets(session, eng.id, SAM, "sam.txt")

    rows = [c for c in _creds_all(eng.id) if c.username == "cloudbase-init"]
    assert len(rows) == 1  # merged on PROD01\\cloudbase-init, not duplicated
    cbi = rows[0]
    assert cbi.secret_type == SecretType.nt_hash
    assert decrypt_secret(cbi.secret_encrypted) == "0a743a3cd302ee7359876883e30bd9ee"
    assert cbi.cracked_encrypted and decrypt_secret(cbi.cracked_encrypted) == "GIAiAPSNcb8ATH29cZKD"


def test_source_host_attaches_the_import_banner_names_the_machine():
    """The chosen 'Dumped on' host receives the import; the banner still names
    the machine whose local accounts these are, so that is what is stamped."""
    eng = _engagement("nxc-secrets-source-host")
    with Session(engine) as session:
        box = Host(engagement_id=eng.id, ip="10.9.9.9", hostname="DUMPBOX")
        session.add(box)
        session.commit()
        session.refresh(box)
        box_id = box.id
    with Session(engine) as session:
        record = import_nxc_secrets(session, eng.id, SAM, "sam.txt", source_host_id=box_id)
    assert record.vantage_host_id == box_id
    assert _by_user(eng.id)["Administrator"].domain == "PROD01"


def test_stamps_source_host_name_when_output_has_no_banner():
    """With only hash lines (no banner), the local accounts are stamped with the
    chosen host's name."""
    eng = _engagement("nxc-secrets-no-banner")
    bare = (
        "SMB  10.0.0.5  445  WS01  Administrator:500:"
        + "aad3b435b51404eeaad3b435b51404ee:aa53d35834f2cf125422f48091de5a42:::\n"
    )
    with Session(engine) as session:
        box = Host(engagement_id=eng.id, ip="10.0.0.5", hostname="WS01")
        session.add(box)
        session.commit()
        session.refresh(box)
        box_id = box.id
    with Session(engine) as session:
        import_nxc_secrets(session, eng.id, bare, "sam.txt", source_host_id=box_id)
    assert _by_user(eng.id)["Administrator"].domain == "WS01"
