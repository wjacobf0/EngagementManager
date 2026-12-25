"""OS-aware filtering of service checks and the Windows build resolver."""
import pytest

from engagement_manager.known_exploits import exploit_checks, win_build


def _smb_titles(os):
    groups = exploit_checks(port=445, service_name="microsoft-ds", ip="10.0.0.1", os=os)
    return [c.title for g in groups for c in g.checks]


@pytest.mark.parametrize(
    "os_str, build",
    [
        ("Microsoft Windows Server 2019", 17763),
        ("Windows Server 2019 Build 17763 x64", 17763),  # nxc form
        ("Windows 10.0.17763", 17763),
        ("Windows 10 1909", 18363),
        ("Windows 10 1903", 18362),
        ("Microsoft Windows 7", 7601),
        ("Windows Server 2008 R2", 7601),
        ("Windows Server 2008", 6002),
        ("Windows XP SP3", 2600),
        ("Windows Server 2003", 3790),
        ("Microsoft Windows 6.1.7601", 7601),  # lone build number
        ("Windows", None),  # nothing pins a build
        (None, None),
        ("Linux 5.4", None),
    ],
)
def test_win_build_resolution(os_str, build):
    assert win_build(os_str) == build


def test_server_2019_drops_legacy_smb_rce():
    titles = _smb_titles("Microsoft Windows Server 2019")
    assert "MS17-010 EternalBlue" not in titles
    assert "MS08-067 NetAPI" not in titles
    assert "SMBGhost - SMBv3.1.1 compression" not in titles
    # Version-independent recon still applies.
    assert "Null / guest session shares" in titles


def test_win7_keeps_eternalblue_only():
    titles = _smb_titles("Microsoft Windows 7")
    assert "MS17-010 EternalBlue" in titles
    assert "MS08-067 NetAPI" not in titles  # XP/2003 only
    assert "SMBGhost - SMBv3.1.1 compression" not in titles


def test_xp_keeps_ms08_067():
    titles = _smb_titles("Windows XP SP3")
    assert "MS08-067 NetAPI" in titles
    assert "MS17-010 EternalBlue" in titles


def test_smbghost_only_on_affected_builds():
    assert "SMBGhost - SMBv3.1.1 compression" in _smb_titles("Windows 10 1909")
    assert "SMBGhost - SMBv3.1.1 compression" not in _smb_titles("Windows 10 1809")


def test_unknown_os_keeps_every_check():
    titles = _smb_titles(None)
    for expected in (
        "MS17-010 EternalBlue",
        "MS08-067 NetAPI",
        "SMBGhost - SMBv3.1.1 compression",
        "Null / guest session shares",
    ):
        assert expected in titles


def test_bluekeep_dropped_on_modern_rdp_host():
    groups = exploit_checks(
        port=3389, service_name="ms-wbt-server", ip="10.0.0.1",
        os="Microsoft Windows Server 2019",
    )
    titles = [c.title for g in groups for c in g.checks]
    assert "BlueKeep - RDP pre-auth RCE" not in titles
    assert "Log in with found credentials" in titles


def test_known_os_sets_os_label():
    groups = exploit_checks(port=445, service_name="microsoft-ds", ip="10.0.0.1",
                            os="Microsoft Windows Server 2019")
    assert groups and all(g.os_label == "Microsoft Windows Server 2019" for g in groups)
