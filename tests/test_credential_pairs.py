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
            # cracked hash -> both a hash pair and a password pair
            Credential(
                engagement_id=eng.id, username="carol",
                secret_encrypted=encrypt_secret("31d6cfe0d16ae931b73c59d7e0c089c0"),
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
        "carol": "31d6cfe0d16ae931b73c59d7e0c089c0",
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
