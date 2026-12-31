"""Parsing the three mimikatz dumps the importer accepts.

Covers sekurlsa::logonpasswords, lsadump::sam and lsadump::secrets, including
the secrets handler that pulls the computer-account hash and cleartext service
passwords out of an `lsadump::secrets` dump.
"""
from engagement_manager.parsers.mimikatz import parse_mimikatz


def _by_user(dump):
    return {(c.domain, c.username): c for c in dump.creds}


SECRETS = """\
mimikatz # lsadump::secrets
Domain : FILES02
SysKey : 9ee80337b5848e02903e9c792b816b42

Local name : FILES02 ( S-1-5-21-617574027-3497765368-2664405491 )
Domain name : MEDTECH ( S-1-5-21-976142013-3766213998-138799841 )
Domain FQDN : medtech.com

Secret  : $MACHINE.ACC
cur/hex : a6 f0 8a 04 c3 8f 12 de
    NTLM:77d567b783dd58507369afd6ce84fa5a
    SHA1:69c5c597c5521b4a5f3dedbfcbecd098e0f845c6
old/hex : c5 91 22 23 43 f8 55 0c
    NTLM:6b1182b3252cf5d7c3cc5650068d2abc
    SHA1:6c40d2d7549b97922defa28d62c2244cad4b1ace

Secret  : DefaultPassword

Secret  : DPAPI_SYSTEM
cur/hex : 01 00 00 00 8b ed 59 6d
    full: 8bed596d110c49ab7a6306035a48131dbe104cce

Secret  : NL$KM
cur/hex : c3 ab 94 be fa cb 08 8c

Secret  : _SC_cloudbase-init / service 'cloudbase-init' with username : .\\cloudbase-init
cur/text: QLsBWbV3YF31SRPJ7zLA
old/text: WeXA9VzitwWQZrH14CXL

Secret  : _SC_MSSQLSERVER / service 'MSSQLSERVER' with username : MEDTECH\\svc_sql
cur/text: Summ3r2026!

Secret  : _SC_Spooler / service 'Spooler' with username : LocalSystem

mimikatz # exit
Bye!
"""


def test_secrets_machine_account_and_services():
    dump = parse_mimikatz(SECRETS)
    assert dump.computer == "FILES02"
    assert dump.domain_fqdn == "medtech.com"
    creds = _by_user(dump)

    # $MACHINE.ACC -> the computer account, NTLM now + the previous one.
    machine = creds[("medtech.com", "FILES02$")]
    assert machine.machine_account is True
    assert machine.nt_hash == "77d567b783dd58507369afd6ce84fa5a"
    assert machine.previous_nt == ["6b1182b3252cf5d7c3cc5650068d2abc"]
    assert machine.password is None

    # A local service account (.\user) is stored under the box's name.
    svc = creds[("FILES02", "cloudbase-init")]
    assert svc.password == "QLsBWbV3YF31SRPJ7zLA"
    assert svc.nt_hash is None

    # A service running as a domain account keeps that domain.
    sql = creds[("MEDTECH", "svc_sql")]
    assert sql.password == "Summ3r2026!"


def test_secrets_drops_key_material_and_virtual_accounts():
    dump = parse_mimikatz(SECRETS)
    names = {c.username.lower() for c in dump.creds}
    # Key material and the blank DefaultPassword are not credentials.
    assert not names & {"dpapi_system", "nl$km", "defaultpassword"}
    # A service that logs on as LocalSystem has no reusable password.
    assert "spooler" not in names
    assert "localsystem" not in names
    assert len(dump.creds) == 3


SAM = """\
mimikatz # lsadump::sam
Domain : WEB02
SysKey : 15e1050a6b4a11f2c1ebe8aaa2a80fc5
Local SID : S-1-5-21-1364059446-3280107051-2039649012

RID  : 000001f4 (500)
User : Administrator
  Hash NTLM: b2c03054c306ac8fc5f9d188710b0168
    ntlm- 0: b2c03054c306ac8fc5f9d188710b0168
    ntlm- 1: 863ebf87756cc17378b73c5a599ee46e

RID  : 000003f8 (504)
User : WDAGUtilityAccount
  Hash NTLM: 6085c974624ef685a86737c960a5d405
"""


def test_sam_history_and_skipped_account():
    dump = parse_mimikatz(SAM)
    assert dump.computer == "WEB02"
    creds = _by_user(dump)
    admin = creds[("WEB02", "Administrator")]
    assert admin.nt_hash == "b2c03054c306ac8fc5f9d188710b0168"
    # The current hash is not repeated in the history list.
    assert admin.previous_nt == ["863ebf87756cc17378b73c5a599ee46e"]
    # WDAGUtilityAccount (random hash, disabled) is dropped.
    assert all(c.username.lower() != "wdagutilityaccount" for c in dump.creds)


LOGON = """\
mimikatz # sekurlsa::logonpasswords

Authentication Id : 0 ; 228277
Session           : Service from 0
User Name         : joe
Domain            : MEDTECH
	msv :
	 [00000003] Primary
	 * Username : joe
	 * Domain   : MEDTECH
	 * NTLM     : 08d7a47a6f9f66b97b1bae4178747494
	kerberos :
	 * Username : joe
	 * Domain   : MEDTECH.COM
	 * Password : Flowers1
"""


def test_logonpasswords_hash_and_plaintext_merge():
    dump = parse_mimikatz(LOGON)
    joe = _by_user(dump)[("medtech.com", "joe")]
    assert joe.nt_hash == "08d7a47a6f9f66b97b1bae4178747494"
    assert joe.password == "Flowers1"


MACHINE_LOGON = """\
mimikatz # sekurlsa::logonpasswords

Authentication Id : 0 ; 996 (00000000:000003e4)
Session           : Service from 0
User Name         : MS01$
Domain            : OSCP
	msv :
	 [00000003] Primary
	 * Username : MS01$
	 * Domain   : OSCP
	 * NTLM     : cbe2aba6fb6a9a54c889087fab8afeba
	 * SHA1     : d655f9adcbc76cfddb675a8accca0292ae346abd
	kerberos :
	 * Username : MS01$
	 * Domain   : oscp.exam
	 * Password : 0a 53 d4 0c 1e 21 7a 33 e4 b2 5c 69 52 a8 ce 85 47 d8 f0 c0 87 03 d2 2a 85 79 e8 0a
"""


def test_logonpasswords_hex_kerberos_password_kept():
    """A machine account's Kerberos password is raw bytes printed as hex pairs.

    It is the account's real cleartext secret, so it is kept (compacted to hex),
    not dropped as noise, and flagged so the importer can label it.
    """
    dump = parse_mimikatz(MACHINE_LOGON)
    ms01 = _by_user(dump)[("oscp.exam", "MS01$")]
    assert ms01.nt_hash == "cbe2aba6fb6a9a54c889087fab8afeba"
    assert ms01.machine_account is True
    assert ms01.password_is_hex is True
    # Spaces stripped, lowercased, nothing else changed.
    assert ms01.password == "0a53d40c1e217a33e4b25c6952a8ce8547d8f0c08703d22a8579e80a"


CACHE = """\
mimikatz # lsadump::cache
Domain : FILES02
SysKey : 9ee80337b5848e02903e9c792b816b42

Local name : FILES02 ( S-1-5-21-617574027-3497765368-2664405491 )
Domain name : MEDTECH ( S-1-5-21-976142013-3766213998-138799841 )
Domain FQDN : medtech.com

* Iteration is set to default (10240)

[NL$1 - 10/18/2022 6:29:00 AM]
RID       : 000001f4 (500)
User      : MEDTECH\\Administrator
MsCacheV2 : a7c5480e8c1ef0ffec54e99275e6e0f7

[NL$2 - 12/24/2026 7:30:40 PM]
RID       : 00000452 (1106)
User      : MEDTECH\\joe
MsCacheV2 : 464f388c3fe52a0fa0a6c8926d62059c

mimikatz #
"""


def test_cache_dcc2_hashcat_ready_and_fqdn():
    dump = parse_mimikatz(CACHE)
    creds = _by_user(dump)
    # The NetBIOS domain in each entry is swapped for the header's FQDN so the
    # account merges with the same principal from a logon dump or LDAP.
    joe = creds[("medtech.com", "joe")]
    assert joe.nt_hash is None and joe.password is None
    # Stored hashcat-ready: $DCC2$<iterations>#<user>#<hash>.
    assert joe.dcc2 == "$DCC2$10240#joe#464f388c3fe52a0fa0a6c8926d62059c"
    assert ("medtech.com", "Administrator") in creds


def test_cache_merges_with_logon_account():
    """A cached DCC2 for joe lands on the same account the logon dump found."""
    dump = parse_mimikatz(LOGON + "\n" + CACHE)
    joe = _by_user(dump)[("medtech.com", "joe")]
    # The usable secrets win as the primary; the DCC2 rides along.
    assert joe.nt_hash == "08d7a47a6f9f66b97b1bae4178747494"
    assert joe.password == "Flowers1"
    assert joe.dcc2 == "$DCC2$10240#joe#464f388c3fe52a0fa0a6c8926d62059c"


def test_all_commands_in_one_paste():
    """All four commands concatenated parse into one merged set."""
    dump = parse_mimikatz(SAM + "\n" + SECRETS + "\n" + LOGON + "\n" + CACHE)
    users = {c.username for c in dump.creds}
    assert {"Administrator", "FILES02$", "cloudbase-init", "svc_sql", "joe"} <= users
    # joe carries the NT hash from the logon dump and the DCC2 from the cache dump.
    joe = _by_user(dump)[("medtech.com", "joe")]
    assert joe.nt_hash and joe.dcc2
