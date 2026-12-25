"""Host identity edits, duplicate IPs, blank-only scan fills, and evidence uploads."""
from sqlmodel import Session, select

from engagement_manager.app import MAX_EVIDENCE_BYTES, MAX_EVIDENCE_LABEL
from engagement_manager.database import engine, init_db
from engagement_manager.ingest import import_nmap, import_nxc
from engagement_manager.models import Engagement, Evidence, Host

# 1x1 PNG
_PNG = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\nIDATx\x9cc\x00\x01"
    b"\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
)

_NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="{ip}" addrtype="ipv4"/>
    <hostnames><hostname name="{hostname}"/></hostnames>
    <os><osmatch name="{os_name}"/></os>
  </host>
</nmaprun>
"""

_NXC_LINE = (
    "SMB         {ip}    445    {hostname}     "
    "[*] {os_name} (name:{hostname}) (domain:{domain})\n"
)


def _client():
    from fastapi.testclient import TestClient
    from engagement_manager.app import app

    init_db()
    return TestClient(app)


def _engagement(client, name: str) -> Engagement:
    resp = client.post("/engagements", data={"name": name}, follow_redirects=False)
    assert resp.status_code == 303
    with Session(engine) as session:
        eng = session.exec(select(Engagement).where(Engagement.name == name)).first()
        assert eng is not None
        return eng


def _host(engagement_id: int, ip: str) -> Host | None:
    with Session(engine) as session:
        return session.exec(
            select(Host).where(Host.engagement_id == engagement_id, Host.ip == ip)
        ).first()


def test_duplicate_manual_ip_is_rejected():
    with _client() as client:
        eng = _engagement(client, "dup-ip-add")
        first = client.post(
            "/hosts",
            data={"ip": "10.10.10.5", "hostname": "web", "domain": ""},
            follow_redirects=False,
        )
        assert first.status_code == 303
        second = client.post(
            "/hosts",
            data={"ip": "10.10.10.5", "hostname": "other", "domain": ""},
            follow_redirects=False,
        )
        assert second.status_code == 409
        assert "already exists" in second.text
        with Session(engine) as session:
            hosts = session.exec(
                select(Host).where(Host.engagement_id == eng.id, Host.ip == "10.10.10.5")
            ).all()
            assert len(hosts) == 1
            assert hosts[0].hostname == "web"


def test_changing_ip_to_an_existing_host_is_rejected():
    with _client() as client:
        eng = _engagement(client, "dup-ip-edit")
        client.post("/hosts", data={"ip": "10.10.10.8"}, follow_redirects=False)
        client.post("/hosts", data={"ip": "10.10.10.9"}, follow_redirects=False)
        host = _host(eng.id, "10.10.10.9")
        assert host is not None
        resp = client.post(
            f"/hosts/{host.id}/identity",
            data={
                "ip": "10.10.10.8",
                "hostname": "renamed",
                "os": "",
                "domain": "",
                "tags": "",
            },
            follow_redirects=False,
        )
        assert resp.status_code == 409
        assert "already exists" in resp.text
        unchanged = _host(eng.id, "10.10.10.9")
        assert unchanged is not None
        assert unchanged.hostname is None


def test_host_identity_can_be_edited():
    with _client() as client:
        eng = _engagement(client, "edit-identity")
        client.post("/hosts", data={"ip": "10.10.10.20"}, follow_redirects=False)
        host = _host(eng.id, "10.10.10.20")
        assert host is not None
        page = client.get(f"/hosts/{host.id}")
        assert page.status_code == 200
        assert 'name="ip"' in page.text
        assert "Save identity" in page.text
        resp = client.post(
            f"/hosts/{host.id}/identity",
            data={
                "ip": "10.10.10.21",
                "hostname": "fileserver",
                "os": "Windows Server 2019",
                "domain": "lab.local",
                "tags": "standalone",
            },
            follow_redirects=False,
        )
        assert resp.status_code == 303
        updated = _host(eng.id, "10.10.10.21")
        assert updated is not None
        assert updated.hostname == "fileserver"
        assert updated.os == "Windows Server 2019"
        assert updated.domain == "lab.local"
        assert updated.tags == "standalone"


def test_nmap_reimport_fills_blank_identity_only():
    init_db()
    with Session(engine) as session:
        eng = Engagement(name="nmap-blank-fill")
        session.add(eng)
        session.commit()
        session.refresh(eng)
        host = Host(
            engagement_id=eng.id,
            ip="10.10.10.30",
            hostname="operator-set",
            os="Operator OS",
        )
        blank = Host(engagement_id=eng.id, ip="10.10.10.31")
        session.add(host)
        session.add(blank)
        session.commit()
        eng_id = eng.id

        import_nmap(
            session,
            eng_id,
            _NMAP_XML.format(ip="10.10.10.30", hostname="scan-name", os_name="Scan OS"),
        )
        import_nmap(
            session,
            eng_id,
            _NMAP_XML.format(ip="10.10.10.31", hostname="filled-name", os_name="Filled OS"),
        )

        kept = session.exec(
            select(Host).where(Host.engagement_id == eng_id, Host.ip == "10.10.10.30")
        ).first()
        filled = session.exec(
            select(Host).where(Host.engagement_id == eng_id, Host.ip == "10.10.10.31")
        ).first()
        assert kept is not None and filled is not None
        assert kept.hostname == "operator-set"
        assert kept.os == "Operator OS"
        assert filled.hostname == "filled-name"
        assert filled.os == "Filled OS"


def test_nxc_reimport_fills_blank_identity_only():
    init_db()
    with Session(engine) as session:
        eng = Engagement(name="nxc-blank-fill")
        session.add(eng)
        session.commit()
        session.refresh(eng)
        host = Host(
            engagement_id=eng.id,
            ip="10.10.10.40",
            hostname="kept-host",
            domain="kept.local",
            os="Kept OS",
        )
        blank = Host(engagement_id=eng.id, ip="10.10.10.41")
        session.add(host)
        session.add(blank)
        session.commit()
        eng_id = eng.id

        import_nxc(
            session,
            eng_id,
            _NXC_LINE.format(
                ip="10.10.10.40",
                hostname="SCANHOST",
                os_name="Windows 10.0 Build 19041",
                domain="scan.local",
            ),
        )
        import_nxc(
            session,
            eng_id,
            _NXC_LINE.format(
                ip="10.10.10.41",
                hostname="BLANKHOST",
                os_name="Windows 10.0 Build 19041",
                domain="fill.local",
            ),
        )

        kept = session.exec(
            select(Host).where(Host.engagement_id == eng_id, Host.ip == "10.10.10.40")
        ).first()
        filled = session.exec(
            select(Host).where(Host.engagement_id == eng_id, Host.ip == "10.10.10.41")
        ).first()
        assert kept is not None and filled is not None
        assert kept.hostname == "kept-host"
        assert kept.domain == "kept.local"
        assert kept.os == "Kept OS"
        assert filled.hostname == "BLANKHOST"
        assert filled.domain == "fill.local"
        assert filled.os


def test_evidence_upload_rejects_empty_non_image_and_oversize():
    with _client() as client:
        eng = _engagement(client, "evidence-reject")
        client.post("/hosts", data={"ip": "10.10.10.50"}, follow_redirects=False)
        host = _host(eng.id, "10.10.10.50")
        assert host is not None

        empty = client.post(
            f"/hosts/{host.id}/evidence",
            data={"kind": "local", "caption": ""},
            files={"file": ("empty.png", b"", "image/png")},
            follow_redirects=False,
        )
        assert empty.status_code == 400
        assert "empty" in empty.text.lower()

        text = client.post(
            f"/hosts/{host.id}/evidence",
            data={"kind": "local", "caption": ""},
            files={"file": ("notes.txt", b"not an image", "text/plain")},
            follow_redirects=False,
        )
        assert text.status_code == 400
        assert "not an image" in text.text.lower()

        huge = _PNG + b"\x00" * (MAX_EVIDENCE_BYTES + 1 - len(_PNG))
        oversize = client.post(
            f"/hosts/{host.id}/evidence",
            data={"kind": "proof", "caption": ""},
            files={"file": ("huge.png", huge, "image/png")},
            follow_redirects=False,
        )
        assert oversize.status_code == 400
        assert MAX_EVIDENCE_LABEL in oversize.text

        with Session(engine) as session:
            shots = session.exec(select(Evidence).where(Evidence.host_id == host.id)).all()
            assert shots == []


def test_evidence_upload_accepts_png_and_sanitizes_download_name():
    with _client() as client:
        eng = _engagement(client, "evidence-ok")
        client.post("/hosts", data={"ip": "10.10.10.51"}, follow_redirects=False)
        host = _host(eng.id, "10.10.10.51")
        assert host is not None
        ok = client.post(
            f"/hosts/{host.id}/evidence",
            data={"kind": "local", "caption": "flag"},
            files={"file": ('../weird"name.png', _PNG, "image/png")},
            follow_redirects=False,
        )
        assert ok.status_code == 303
        with Session(engine) as session:
            shot = session.exec(select(Evidence).where(Evidence.host_id == host.id)).first()
            assert shot is not None
            assert shot.filename == "weird_name.png"
            evidence_id = shot.id
        download = client.get(f"/evidence/{evidence_id}/download")
        assert download.status_code == 200
        disposition = download.headers["content-disposition"]
        assert "weird_name.png" in disposition
        assert "weird\"name.png" not in disposition
