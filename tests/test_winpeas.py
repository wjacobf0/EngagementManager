"""winPEAS parsing, OS-aware host update, and the privesc findings it produces."""
from sqlmodel import Session, select

from engagement_manager.crypto import decrypt_secret
from engagement_manager.database import engine, init_db
from engagement_manager.ingest import import_nmap, import_winpeas
from engagement_manager.models import Credential, Engagement, Finding, Host, Severity
from engagement_manager.parsers.winpeas import parse_winpeas

# A compact winPEAS output with the exploitable paths present, ANSI colour codes
# left in (the parser must strip them), and the Start/Stop service noise that
# must NOT become a finding. Section headers match winPEAS' real text so the
# parser's slicing is exercised, not a simplified stand-in.
VULN = """\x1b[1;33m  WinPEAS-ng\x1b[0m by @hacktricks_live

\x1b[1;36m╔══════════╣ \x1b[1;32mBasic System Information\x1b[0m
\x1b[1;37m    OS Name: \x1b[0mMicrosoft Windows Server 2019 Standard
\x1b[1;37m    OS Version: \x1b[0m10.0.17763 N/A Build 17763
\x1b[1;37m    Hostname: \x1b[0mWEB01
\x1b[1;37m    Domain Name: \x1b[0mcorp.local
\x1b[1;37m    PartOfDomain: \x1b[0m\x1b[1;31mTrue\x1b[0m

\x1b[1;36m╔══════════╣ \x1b[1;32mWdigest\x1b[0m
    Wdigest is enabled

\x1b[1;36m╔══════════╣ \x1b[1;32mLSA Protection\x1b[0m
    LSA Protection is not enabled

\x1b[1;36m╔══════════╣ \x1b[1;32mCredentials Guard\x1b[0m
    CredentialGuard is not enabled

\x1b[1;36m╔══════════╣ \x1b[1;32mCached Creds\x1b[0m
    cachedlogonscount is 10

\x1b[1;36m╔══════════╣ \x1b[1;32mChecking AlwaysInstallElevated\x1b[0m
    AlwaysInstallElevated set to 1 in HKLM and HKCU!

\x1b[1;36m╔══════════╣ \x1b[1;32mUsers\x1b[0m
  Current user: \x1b[1;35mbob\x1b[0m

\x1b[1;36m╔══════════╣ \x1b[1;32mCurrent Token privileges\x1b[0m
\x1b[1;37m    SeChangeNotifyPrivilege: \x1b[0mSE_PRIVILEGE_ENABLED_BY_DEFAULT, SE_PRIVILEGE_ENABLED
\x1b[1;37m    SeImpersonatePrivilege: \x1b[0mSE_PRIVILEGE_ENABLED
\x1b[1;37m    SeBackupPrivilege: \x1b[0mDISABLED

\x1b[1;36m╔══════════╣ \x1b[1;32mClipboard text\x1b[0m

\x1b[1;36m╔══════════╣ \x1b[1;32mModifiable Services\x1b[0m
\x1b[1;31m    LOOKS LIKE YOU CAN MODIFY OR START/STOP SOME SERVICE/s:\x1b[0m
    RmSvc: GenericExecute (Start/Stop)
    VulnSvc: AllAccess (ChangeConfig)

\x1b[1;36m╔══════════╣ \x1b[1;32mLooking if you can modify any service registry\x1b[0m

\x1b[1;36m╔══════════╣ \x1b[1;32mLooking for AutoLogon credentials\x1b[0m
\x1b[1;31m    Some AutoLogon credentials were found\x1b[0m
    DefaultDomainName             :  corp.local
    DefaultUserName               :  svc_admin
    DefaultPassword               :  Sup3rS3cret!

\x1b[1;36m╔══════════╣ \x1b[1;32mPassword Policies\x1b[0m

\x1b[1;36m╔══════════╣ \x1b[1;32mNetwork Ifaces and known hosts\x1b[0m
    eth0[FA:16:3E:4A:EE:43]: 10.10.10.25, fe80::1%14 / 255.255.255.0
        Known hosts:
          10.10.10.254        FA-16-3E-53-49-A0     Dynamic

\x1b[1;36m╔══════════╣ \x1b[1;32mCurrent TCP Listening Ports\x1b[0m

\x1b[1;36m╔══════════╣ \x1b[1;32mEnumerating Security Packages Credentials\x1b[0m
\x1b[1;31m  Version: NetNTLMv2
  Hash:    bob::CORP:1122334455667788:d2fa8adfd6384bc7ab1c131a3f8948a7:0101000000000000
\x1b[0m

\x1b[1;36m════════════════════════════════════╣ \x1b[1;32mRegistry permissions\x1b[0m

\x1b[1;36m╔══════════╣ \x1b[1;32mSearching executable files in non-default folders with write (equivalent) permissions\x1b[0m
\x1b[1;31m     File Permissions "C:\\$Recycle.Bin\\S-1-5-21-x\\$RT2SWOE.exe": Users [Allow: AppendData]\x1b[0m
\x1b[1;31m     File Permissions "C:\\TEMP\\backup.exe": bob [Allow: AllAccess]\x1b[0m
     File Permissions "C:\\Users\\bob\\Desktop\\winPEASx64.exe": bob [Allow: AllAccess]

\x1b[1;36m╔══════════╣ \x1b[1;32mLooking for Linux shells\x1b[0m
"""


def test_parse_identity_and_ips():
    r = parse_winpeas(VULN)
    assert r.is_winpeas
    assert r.os_name == "Microsoft Windows Server 2019 Standard"
    assert r.build == 17763
    assert r.os_summary == "Microsoft Windows Server 2019 Standard (build 17763)"
    assert r.hostname == "WEB01"
    assert r.domain == "corp.local"
    assert r.part_of_domain is True
    assert r.current_user == "bob"
    # The interface IPv4 only — not the ARP neighbour, not link-local/loopback.
    assert r.local_ips == ["10.10.10.25"]


def test_parse_dangerous_privileges_only():
    r = parse_winpeas(VULN)
    names = {p.name for p in r.dangerous_privileges}
    assert names == {"SeImpersonatePrivilege", "SeBackupPrivilege"}
    # SeChangeNotify is held by every user; it is not flagged.
    assert "SeChangeNotifyPrivilege" not in names
    byname = {p.name: p for p in r.privileges}
    assert byname["SeImpersonatePrivilege"].enabled is True
    assert byname["SeBackupPrivilege"].enabled is False  # disabled, still dangerous


def test_modifiable_service_drops_start_stop_noise():
    r = parse_winpeas(VULN)
    # Both rows parse, but only the one whose ACL rewrites config is actionable.
    assert {s.name for s in r.modifiable_services} == {"RmSvc", "VulnSvc"}
    assert [s.name for s in r.config_modifiable_services] == ["VulnSvc"]


def test_parse_autologon_wdigest_ntlm_exes():
    r = parse_winpeas(VULN)
    assert r.always_install_elevated is True
    assert r.wdigest_enabled is True
    assert r.lsa_protection_enabled is False
    assert r.cached_logons_count == 10
    assert r.autologon and r.autologon.username == "svc_admin"
    assert r.autologon.password == "Sup3rS3cret!" and r.autologon.usable
    assert len(r.ntlm_hashes) == 1
    h = r.ntlm_hashes[0]
    assert h.version == "NetNTLMv2" and h.username == "bob" and h.hashcat_mode == "5600"
    # Recycle Bin copy and winPEAS' own binary are dropped; the real one stays.
    assert [w.path for w in r.writable_exes] == ["C:\\TEMP\\backup.exe"]


def test_not_winpeas_output():
    assert not parse_winpeas("just some unrelated text\nwith no sections").is_winpeas


# --------------------------------------------------------------------------- #
# End-to-end import
# --------------------------------------------------------------------------- #
_NMAP_XML = """<?xml version="1.0"?>
<nmaprun><host><status state="up"/>
<address addr="10.10.10.25" addrtype="ipv4"/>
<os><osmatch name="Windows (guessed)"/></os>
</host></nmaprun>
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


def test_import_matches_host_updates_os_and_adds_findings():
    eng = _engagement("winpeas-e2e")
    with Session(engine) as session:
        # An nmap run already placed the host with a weak OS guess.
        import_nmap(session, eng.id, _NMAP_XML)
    with Session(engine) as session:
        rec = import_winpeas(session, eng.id, VULN, "winpeas.txt")
        assert rec.tool == "winpeas"
        assert rec.hosts_created == 0 and rec.hosts_updated == 1  # matched, not created

    with Session(engine) as session:
        host = session.exec(
            select(Host).where(Host.engagement_id == eng.id, Host.ip == "10.10.10.25")
        ).first()
        # On-box reading overrides the nmap guess; hostname/domain fill blanks.
        assert host.os == "Microsoft Windows Server 2019 Standard (build 17763)"
        assert host.hostname == "WEB01"
        assert host.domain == "corp.local"

        titles = {f.title: f for f in session.exec(
            select(Finding).where(Finding.host_id == host.id)
        ).all()}
        assert "Dangerous token privileges (local SYSTEM)" in titles
        # SeImpersonate is a one-step SYSTEM -> critical.
        assert titles["Dangerous token privileges (local SYSTEM)"].severity == Severity.critical
        assert "AlwaysInstallElevated (MSI runs as SYSTEM)" in titles
        assert "Modifiable service configuration (SYSTEM)" in titles
        assert "VulnSvc" in titles["Modifiable service configuration (SYSTEM)"].description
        assert "RmSvc" not in titles["Modifiable service configuration (SYSTEM)"].description
        assert "AutoLogon credentials in the registry" in titles
        assert "WDigest stores plaintext credentials in LSASS" in titles
        assert "Captured NetNTLM response (crackable)" in titles
        assert "Writable executables in non-default folders" in titles

        # The AutoLogon plaintext became a usable, validated credential.
        cred = session.exec(
            select(Credential).where(
                Credential.engagement_id == eng.id, Credential.username == "svc_admin"
            )
        ).first()
        assert cred is not None and cred.validated
        assert decrypt_secret(cred.secret_encrypted) == "Sup3rS3cret!"


def test_reimport_is_idempotent():
    eng = _engagement("winpeas-reimport")
    with Session(engine) as session:
        import_winpeas(session, eng.id, VULN, "winpeas.txt")
    with Session(engine) as session:
        import_winpeas(session, eng.id, VULN, "winpeas.txt")  # again
    with Session(engine) as session:
        host = session.exec(
            select(Host).where(Host.engagement_id == eng.id, Host.ip == "10.10.10.25")
        ).first()
        findings = session.exec(select(Finding).where(Finding.host_id == host.id)).all()
        # Fixed titles -> refreshed in place, not duplicated.
        assert len(findings) == len({f.title for f in findings})
        creds = session.exec(
            select(Credential).where(
                Credential.engagement_id == eng.id, Credential.username == "svc_admin"
            )
        ).all()
        assert len(creds) == 1  # merged on username+domain


def test_import_rejects_non_winpeas():
    eng = _engagement("winpeas-reject")
    with Session(engine) as session:
        try:
            import_winpeas(session, eng.id, "not a peas file", "x.txt")
            assert False, "expected ValueError"
        except ValueError as exc:
            assert "winPEAS" in str(exc)
