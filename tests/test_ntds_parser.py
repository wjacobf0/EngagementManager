"""Parsing an NTDS (secretsdump / NetExec --ntds) hash dump."""
from engagement_manager.parsers.ntds import EMPTY_NT, parse_ntds

# The shape NetExec --ntds writes: a status suffix per line, mixed enabled/disabled,
# built-ins, the krbtgt account, regular users, and machine accounts.
NETEXEC = """\
Administrator:500:aad3b435b51404eeaad3b435b51404ee:c33b5cf9fa1b1bb4894d4a6cd7c54034::: (status=Enabled)
Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0::: (status=Disabled)
krbtgt:502:aad3b435b51404eeaad3b435b51404ee:7e68841e296897d2343488c23265e8b8::: (status=Disabled)
joe:1106:aad3b435b51404eeaad3b435b51404ee:08d7a47a6f9f66b97b1bae4178747494::: (status=Enabled)
DC01$:1001:aad3b435b51404eeaad3b435b51404ee:5d4a49a194cd560a2fd583025dff2f16::: (status=Enabled)
"""


def _by_user(entries):
    return {(e.domain, e.username): e for e in entries}


def test_netexec_shape():
    entries = parse_ntds(NETEXEC)
    by = _by_user(entries)
    assert len(entries) == 5

    admin = by[(None, "Administrator")]
    assert admin.rid == 500
    assert admin.nt_hash == "c33b5cf9fa1b1bb4894d4a6cd7c54034"
    assert admin.lm_hash is None  # the empty-LM placeholder is dropped
    assert admin.enabled is True
    assert not admin.machine_account

    guest = by[(None, "Guest")]
    assert guest.enabled is False
    assert guest.nt_hash == EMPTY_NT  # blank password

    dc = by[(None, "DC01$")]
    assert dc.machine_account is True
    assert dc.rid == 1001


def test_impacket_shape_without_status():
    """impacket's default lines have no "(status=...)" suffix; enabled stays None."""
    raw = "svc_sql:1120:aad3b435b51404eeaad3b435b51404ee:08d7a47a6f9f66b97b1bae4178747494:::\n"
    (e,) = parse_ntds(raw)
    assert e.username == "svc_sql"
    assert e.rid == 1120
    assert e.enabled is None
    assert e.nt_hash == "08d7a47a6f9f66b97b1bae4178747494"


def test_domain_prefix_and_real_lm_hash():
    raw = (
        "MEDTECH\\legacy:1200:"
        "e52cac67419a9a224a3b108f3fa6cb6d:"  # a real (non-empty) LM hash
        "8846f7eaee8fb117ad06bdd830b7586c:::\n"
    )
    (e,) = parse_ntds(raw)
    assert e.domain == "MEDTECH"
    assert e.username == "legacy"
    assert e.lm_hash == "e52cac67419a9a224a3b108f3fa6cb6d"
    assert e.nt_hash == "8846f7eaee8fb117ad06bdd830b7586c"


def test_ignores_non_hash_lines():
    """Kerberos-key, cleartext and banner lines a dump can carry are skipped."""
    raw = (
        "[*] Dumping Domain Credentials (domain\\uid:rid:lmhash:nthash)\n"
        "Administrator:500:aad3b435b51404eeaad3b435b51404ee:c33b5cf9fa1b1bb4894d4a6cd7c54034:::\n"
        "Administrator:aes256-cts-hmac-sha1-96:b4cd...deadbeef\n"
        "Administrator:aes128-cts-hmac-sha1-96:0f0f0f0f\n"
        "Administrator:des-cbc-md5:1122334455667788\n"
        "MEDTECH\\joe:CLEARTEXT:Summer2026!\n"
        "[*] Cleaning up...\n"
    )
    entries = parse_ntds(raw)
    assert len(entries) == 1
    assert entries[0].username == "Administrator"


def test_duplicate_lines_merge_and_enrich():
    """A repeat enriches gaps rather than producing a second row."""
    raw = (
        "joe:1106:aad3b435b51404eeaad3b435b51404ee:08d7a47a6f9f66b97b1bae4178747494:::\n"
        "joe:1106:aad3b435b51404eeaad3b435b51404ee:08d7a47a6f9f66b97b1bae4178747494::: (status=Enabled)\n"
    )
    (e,) = parse_ntds(raw)
    assert e.enabled is True  # the status from the second line filled the gap
