"""Downloading aligned user/secret pairs for nxc --no-bruteforce."""
import io
import zipfile

from sqlmodel import Session

from engagement_manager.crypto import encrypt_secret
from engagement_manager.database import engine, init_db
from engagement_manager.models import (
    Credential,
    CredentialSource,
    Engagement,
    SecretType,
)


def _client():
    from fastapi.testclient import TestClient
    from engagement_manager.app import app

    init_db()
    return TestClient(app)


def _seed():
    """One engagement whose credentials exercise each pairing rule."""
    with Session(engine) as s:
        eng = Engagement(name="pairs")
        s.add(eng)
        s.flush()
        creds = [
            # plaintext password -> password pair
            Credential(
                engagement_id=eng.id, username="alice",
                secret_encrypted=encrypt_secret("Spring2024!"),
                secret_type=SecretType.password,
                source=CredentialSource.manual,
            ),
            # NT hash -> hash pair, lowercased
            Credential(
                engagement_id=eng.id, username="bob",
                secret_encrypted=encrypt_secret("AAD3B435B51404EEAAD3B435B51404EE"),
                secret_type=SecretType.ntlm,
            ),
            # cracked hash -> both a hash pair and a password pair. (A real NT
            # hash, not the all-31d6 empty-password one, which is handled apart.)
            Credential(
                engagement_id=eng.id, username="carol",
                secret_encrypted=encrypt_secret("c33b5cf9fa1b1bb4894d4a6cd7c54034"),
                secret_type=SecretType.nt_hash,
                cracked_encrypted=encrypt_secret("Winter2024!"),
            ),
            # no username -> contributes nothing
            Credential(
                engagement_id=eng.id, username="(unknown)",
                secret_encrypted=encrypt_secret("orphan"),
                secret_type=SecretType.password,
            ),
        ]
        for c in creds:
            s.add(c)
        s.commit()
        return eng.id


def _unzip(content: bytes) -> dict[str, list[str]]:
    with zipfile.ZipFile(io.BytesIO(content)) as zf:
        return {
            name: zf.read(name).decode().splitlines()
            for name in zf.namelist()
        }


def test_password_pairs_zip_is_aligned_and_includes_cracked():
    client = _client()
    _seed()
    r = client.get("/credentials/download/pairs/passwords")
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/zip"
    assert "matching_passwords.zip" in r.headers["content-disposition"]
    files = _unzip(r.content)
    assert set(files) == {"users.txt", "passwords.txt"}
    # Same length == aligned, and line i pairs user i with password i.
    assert len(files["users.txt"]) == len(files["passwords.txt"])
    pairs = dict(zip(files["users.txt"], files["passwords.txt"]))
    assert pairs == {"alice": "Spring2024!", "carol": "Winter2024!"}
    assert "(unknown)" not in files["users.txt"]


def test_hash_pairs_zip_is_aligned_and_lowercased():
    client = _client()
    _seed()
    r = client.get("/credentials/download/pairs/hashes")
    assert r.status_code == 200
    files = _unzip(r.content)
    assert set(files) == {"users.txt", "nt_hashes.txt"}
    assert len(files["users.txt"]) == len(files["nt_hashes.txt"])
    pairs = dict(zip(files["users.txt"], files["nt_hashes.txt"]))
    assert pairs == {
        "bob": "aad3b435b51404eeaad3b435b51404ee",
        "carol": "c33b5cf9fa1b1bb4894d4a6cd7c54034",
    }


def test_bad_pair_kind_redirects():
    client = _client()
    _seed()
    r = client.get("/credentials/download/pairs/nope", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/credentials"


def test_pair_counts_shown_on_page():
    client = _client()
    _seed()
    page = client.get("/credentials").text
    assert "/credentials/download/pairs/passwords" in page
    assert "/credentials/download/pairs/hashes" in page
    assert "2 matching passwords (zip)" in page
    assert "2 matching NT hashes (zip)" in page


def test_blank_password_hash_offered_as_empty_password():
    """An all-31d6 NT hash is a blank password: it downloads as an empty-string
    password (for `-p ''`) in both the known-passwords list and the matching-
    passwords pairs, stays a pass-the-hash hash, and is marked on the page."""
    from engagement_manager.parsers.ntds import EMPTY_NT

    client = _client()
    with Session(engine) as s:
        eng = Engagement(name="blank")
        s.add(eng)
        s.flush()
        s.add(Credential(
            engagement_id=eng.id, username="svc_blank",
            secret_encrypted=encrypt_secret(EMPTY_NT),
            secret_type=SecretType.nt_hash,
            source=CredentialSource.dump,
        ))
        s.commit()

    # Known-passwords wordlist (-p): the blank password is the empty line.
    pw = client.get("/credentials/download/passwords")
    assert pw.status_code == 200
    assert pw.text.splitlines() == [""]

    # Still a pass-the-hash target too.
    assert EMPTY_NT in client.get("/credentials/download/hashes").text.splitlines()

    # Matching-passwords zip (--no-bruteforce): svc_blank aligned with "".
    files = _unzip(client.get("/credentials/download/pairs/passwords").content)
    assert dict(zip(files["users.txt"], files["passwords.txt"])) == {"svc_blank": ""}

    # And it's marked on the page rather than shown as an opaque hash.
    assert "blank password" in client.get("/credentials").text
