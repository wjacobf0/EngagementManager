# Engagement Manager

![Topology page showing the operator box, a pivot, and hosts reached through ligolo, chisel, and ssh tunnels](docs/topology.png)

A local, **Python-only** tool for keeping track of a penetration test: hosts,
services, users, credentials (passwords and hashes), per-host progress
(foothold / local.txt / privesc / proof.txt), proof screenshots, exploits,
findings, and the output of `nmap`, NetExec (`nxc`), and `gobuster` scans. No Node, no
Docker, no database server. It runs on
Kali or Windows from a single downloaded binary or a `pipx install`, stores
everything in a local SQLite file, and opens a web UI in your browser.

> For authorized assessments only. This is record-keeping for tests you already
> have permission to run.

## Why it stays out of your way

- **One install, one command.** Download the binary (or `pipx install .`), then
  run `engagement-manager`.
- **Runs on localhost.** Binds to `127.0.0.1` by default; nothing is exposed.
- **Zero config.** The SQLite database and a per-user encryption key are created
  automatically on first run under `~/.local/share/engagement-manager/`.
- **Terminal-first import.** Pipe your scans straight in without opening the UI.
- **Secrets encrypted at rest.** Captured passwords and hashes are Fernet-
  encrypted before they touch the database.

## Install

Either download a prebuilt binary (no Python needed) or install from source
with `pipx`.

### Prebuilt binary

Each [release](https://github.com/wjacobf0/EngagementManager/releases) has a
standalone, single-file build attached:

| Platform | File |
| --- | --- |
| Windows (x64) | `engagement-manager-windows-x64.exe` |
| Linux (x64) | `engagement-manager-linux-x64` |

Rename it to `engagement-manager` (`engagement-manager.exe` on Windows) and put
it somewhere on your `PATH` so the commands in this README work as written. On
Linux, make it executable first:

```bash
chmod +x engagement-manager-linux-x64
sudo mv engagement-manager-linux-x64 /usr/local/bin/engagement-manager
```

Things to know:

- The Windows build is unsigned, so SmartScreen warns on first run (**More
  info → Run anyway**), and some antivirus products flag single-file Python
  builds.
- The Linux build needs glibc 2.39 or newer (current Kali, Ubuntu 24.04+). On
  an older distro, install from source instead.
- The binary has no `em` alias; that comes only with the `pipx` install.
- It uses the same data directory as a source install, so you can switch
  between the two without moving anything.

### From source

Runs on Python 3.11 through 3.14. Either path below gives you two commands:
`engagement-manager` and the short alias `em`.

### Linux (Kali)

```bash
# from the project directory
pipx install .          # or: pip install --user .
```

Kali's system Python works as-is.

For development:

```bash
python3 -m venv .venv && . .venv/bin/activate && pip install -e .
pip install pytest httpx
pytest
```

### Windows

```powershell
# from the project directory, in PowerShell
py -m pip install --user pipx     # skip if pipx is already installed
py -m pipx ensurepath             # adds pipx + installed apps to PATH
py -m pipx install .
```

`py -m pipx` works immediately; the bare `pipx`, `engagement-manager`, and `em`
commands become available after you open a **new** terminal (the `ensurepath`
PATH change doesn't apply to the terminal you ran it in).

For development, use the venv's interpreter directly — no activation needed:

```powershell
py -m venv .venv
.venv\Scripts\python.exe -m pip install -e .
.venv\Scripts\engagement-manager.exe where   # run it from the venv
```

(`.venv\Scripts\Activate.ps1` also works, but fails with a "not digitally
signed" error if your execution policy is `AllSigned` or `Restricted`; either
use the direct paths above or run
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once.)

## Use it

### Web UI

```bash
engagement-manager          # starts the server and opens your browser
engagement-manager serve --no-open --port 8000   # headless / custom port
```

Create an engagement, then add hosts and credentials or import scans. The active
engagement is remembered across pages and shown in the top selector. Each host
page lets you correct IP, hostname, OS, domain, and tags after the host exists.
Adding a host, or changing its IP, is rejected when that IP is already used in
the same engagement.

The **Scan Imports** page takes nmap XML or NetExec output from the browser.
Select several files at once and each is imported on its own, so one malformed
file doesn't stop the rest. Each import records where the scan was run from
(see [Topology and pivots](#topology-and-pivots)), and you can correct that
afterwards from the import list. You can also delete an import there; the
hosts, ports, and credentials it merged in stay, since later scans may share
them.

### Import scans from the terminal

On Linux (Kali):

```bash
# nmap: produce XML with -oX, then import it
nmap -oX acme.xml 10.0.0.0/24
engagement-manager import nmap acme.xml -e "ACME Internal"

# NetExec: redirect console output to a file, then import it
nxc smb 10.0.0.0/24 -u users.txt -p passwords.txt | tee acme-nxc.txt
engagement-manager import nxc acme-nxc.txt -e "ACME Internal"

# NetExec SAM / LSA secret dump (once you have admin on a box), then import it
nxc smb 10.0.0.7 -u admin -p 'Pass!' --sam | tee acme-sam.txt
nxc smb 10.0.0.7 -u admin -p 'Pass!' --lsa | tee acme-lsa.txt
engagement-manager import nxc_secrets acme-sam.txt -e "ACME Internal" --from 10.0.0.7
engagement-manager import nxc_secrets acme-lsa.txt -e "ACME Internal" --from 10.0.0.7

# gobuster dir: capture the console output (or use -o), then import it
gobuster dir -u http://10.0.0.7 -w /usr/share/dirb/wordlists/big.txt -k -r | tee acme-gb.txt
engagement-manager import gobuster acme-gb.txt -e "ACME Internal"
# a -o results file has no "[+] Url:" banner, so name the target yourself:
engagement-manager import gobuster acme-gb-o.txt -e "ACME Internal" --url http://10.0.0.7

# LinPEAS: run it on a shelled Linux host, capture the output, then import it
./linpeas.sh | tee acme-linpeas.txt
engagement-manager import linpeas acme-linpeas.txt -e "ACME Internal" --from 10.0.0.7

# winPEAS: run it on a shelled Windows host, capture the output, then import it
winPEASx64.exe | tee acme-winpeas.txt   # or: winPEASx64.exe > acme-winpeas.txt
engagement-manager import winpeas acme-winpeas.txt -e "ACME Internal" --from 10.0.0.7
```

On Windows the same commands work, with one catch: the importer expects UTF-8,
and Windows PowerShell 5.1's `tee` and `>` write UTF-16 by default. Save the
NetExec output with an explicit encoding instead:

```powershell
nmap -oX acme.xml 10.0.0.0/24
engagement-manager import nmap acme.xml -e "ACME Internal"

nxc smb 10.0.0.0/24 -u users.txt -p passwords.txt | Out-File -Encoding utf8 acme-nxc.txt
engagement-manager import nxc acme-nxc.txt -e "ACME Internal"
```

(PowerShell 7+ and `cmd.exe` redirection write UTF-8 already, so plain `tee` or
`>` is fine there.)

The engagement is created automatically if the name is new. Re-importing merges
by IP, so running the same scan twice updates hosts instead of duplicating them.
NetExec lines ending in `Pwn3d!` are recorded as admin access only on the
protocols whose exec method requires it (SMB, WMI, MSSQL). A `Pwn3d!` over SSH,
WinRM, or RDP only proves command execution as the account that logged in —
often unprivileged — so it is recorded as user-level access, not admin.

### Topology and pivots

A scan run straight from your box reaches hosts directly; a scan you run after
tunneling through a foothold reaches the hosts behind it. Tell the importer
where a scan was run from and it records that reachability for you:

```bash
# scanned directly from your operator box (the default)
engagement-manager import nmap acme.xml -e "ACME Internal"

# scanned after tunneling through a pivot (by IP or host id)
engagement-manager import nmap internal.xml -e "ACME Internal" --from 10.0.0.5
```

The **Topology** page then draws the reach graph rooted at your operator box,
laid out by hop count: directly reachable hosts in the first rank, hosts behind
a pivot in the next, with the pivot marked and each tunnel labeled by method.
Pivots with no recorded inbound path are attached to the operator with a dashed
"assumed" edge so nothing behind them disappears. In the web UI the same
"Scanned from" choice appears on the import dialog, and each host page lists and
lets you edit how that host is reached.

Each node is labeled with the host's nickname, which defaults to its hostname
(or IP). Set a nickname such as "Domain controller" or "Web front" on the host
page to make the map easier to read.

### Other commands

```bash
engagement-manager engagements   # list engagements
engagement-manager where         # print the data directory, db, and key paths
```

## What gets parsed

- **nmap XML** (`nmap -oX`): hosts, status, hostname, OS guess, and open
  ports with service/product/version. Parsed with `defusedxml` so malformed or
  hostile scan files cannot trigger XXE.
- **NetExec / CrackMapExec** console output: hosts, domain, OS banner, and
  `domain\user:secret` results, including which succeeded and where they gained
  admin. Hashes vs. passwords are detected heuristically.
- **NTDS hash dump** (impacket `secretsdump.py -just-dc-ntlm`, NetExec
  `--ntds`): the `user:rid:lm:nt:::` line per account. Each NT hash becomes a
  pass-the-hash credential that feeds the `-H` wordlist; the RID, the
  `(status=Enabled/Disabled)` suffix, any non-empty LM hash, and machine /
  blank-password accounts are noted. Merges on username+domain like the other
  dumps, so re-importing is idempotent and an account already captured another
  way keeps its primary secret.
- **NetExec SAM / LSA secret dump** (`nxc smb ... --sam` / `--lsa`): the SAM
  local-account NT hashes, plus from LSA the computer account's NT hash, cached
  domain logons as crack-only `$DCC2$` (hashcat `-m 2100`) hashes, and any
  cleartext service / default-password secrets — each stored as a credential.
  Kerberos keys, the machine account's binary `plain_password_hex`, and raw key
  material (`dpapi_*`, `NL$KM`) are skipped, as are NetExec's per-account error
  lines. Local accounts are stamped with the host's NetBIOS name so you can see
  which box each came from and a local `Administrator` stays distinct from the
  domain one and from other boxes' local admins; the machine account and cached
  logons keep their own domain. Merges like the other dumps, so re-importing is
  idempotent and a more usable secret (an NT hash over a stored DCC2) is promoted
  while the demoted one is kept.
- **gobuster dir** output (console capture or a `-o` results file): the target
  host and web port, plus each discovered path with its status code, response
  size, and redirect target. Paths are listed on the host page and de-duplicate
  per URL, so re-running with a bigger wordlist only adds what's new.
- **LinPEAS** output (`linpeas.sh | tee out.txt`): the ANSI colour codes are
  stripped and the host's OS is read from the kernel/distro banner and updated on
  the host (on-box enumeration overrides an earlier nmap guess). That kernel and
  distro then **narrow** the leads:
    - SUID exploit hints are filtered to the CVEs whose kernel range and distro
      actually fit (e.g. on a 5.15 kernel, pkexec keeps PwnKit but drops the
      4.10–5.1.17 CVE). A hint that fires only below a package version LinPEAS
      can't read (`snap-confine`'s `snapd<2.37`) is split into a low "verify the
      installed version" finding instead of ranked as a confirmed root — that
      binary is SUID on every box.
    - linux-exploit-suggester candidates are demoted when tagged for another
      distro/version, **or** when the host runs a newer build of the same kernel
      line than the one the exploit was written against (`-52` vs a `-27` tag):
      on Ubuntu/Debian the upstream number is frozen per release and security
      fixes only bump the `-NN`, so a higher ABI almost always means patched.
  It also flags an **exposed JDWP debug port** — a `java` process running with
  `-Xrunjdwp`/`-agentlib:jdwp=transport=dt_socket` on a socket, which LinPEAS
  only buries in the `ps` dump. Attaching `jdb` runs code as the process owner,
  so a root-owned one is a critical direct local root (the finding carries the
  `jdb -attach` → `Runtime.exec` recipe).
  The survivors — the JDWP port, kernel LPE candidates, SUID binaries with a
  known exploit, dangerous file capabilities, and any `sudo -l` rights — become
  ranked findings on the host. Findings use a fixed title each, so re-importing a
  later scan refreshes them in place.
- **winPEAS** output (`winPEASx64.exe | tee out.txt`, or a PowerShell `>`
  redirect — the ANSI colour codes and UTF-16 are both handled): the Windows
  counterpart to LinPEAS. The host's OS/build, hostname and AD domain are read
  from the system banner and updated on the host (on-box enumeration overrides an
  earlier nmap guess), then the leads become ranked, per-host findings:
    - **dangerous token privileges** — `SeImpersonate`/`SeAssignPrimaryToken`
      (Potato → SYSTEM), `SeDebug`, `SeBackup`, `SeRestore`, `SeLoadDriver` and
      the token-forging rights. A disabled one still counts (the holding process
      enables it itself); the one-step-to-SYSTEM privileges are ranked critical.
    - **AlwaysInstallElevated** when set in both hives (MSI runs as SYSTEM),
      **services whose config you can rewrite** (binPath → SYSTEM — the harmless
      per-user `Start/Stop` entries winPEAS lists on every box are dropped), and
      **writable executables** in non-default folders (the Recycle Bin copies and
      winPEAS' own binary are filtered out).
    - **AutoLogon credentials** from the registry — a stored `DefaultPassword` is
      also saved as a usable credential; **WDigest** keeping plaintext in LSASS;
      and any **NetNTLMv1/v2** challenge/response winPEAS captures (with its
      `hashcat -m 5500/5600` mode for offline cracking).
  Each finding carries the exploitation recipe, and (like LinPEAS) fixed titles
  mean a re-import refreshes in place instead of duplicating.

## Where your data lives

On Linux (respects `XDG_DATA_HOME`):

```
~/.local/share/engagement-manager/
├── engagement.db     SQLite database (all engagements)
└── secret.key        Fernet encryption key, created at 0600
```

On Windows:

```
C:\Users\<you>\.local\share\engagement-manager\
├── engagement.db     SQLite database (all engagements)
└── secret.key        Fernet encryption key
```

Override the location with the `EM_DATA_DIR` environment variable —
`EM_DATA_DIR=/path engagement-manager` on Linux, or
`$env:EM_DATA_DIR = "D:\path"` in PowerShell before launching. Back up both
files together: the database is useless without the key, and losing the key
makes stored secrets unrecoverable. To move an engagement to another machine
(including Linux ↔ Windows), copy both files.

`engagement-manager where` prints the paths in use on either platform.

## Progress, findings, and exploits

Each host page has a **Progress** panel for the four things the OSCP scores:
foothold (a shell), the `local.txt` user flag, privilege escalation, and the
`proof.txt` root flag. The flag fields hold the actual captured values. The
Hosts list shows a compact `F L R P` indicator per host, and the dashboard
tallies how many boxes are rooted.

The OSCP also requires each flag to be shown in a **screenshot** that includes
the target's IP (`ipconfig` / `ip addr`) in the same frame — the flag string
alone isn't accepted. Attach those screenshots to the host from the Progress
panel. They're stored inside the database (so they travel with the two portable
files, not a separate folder) and can be downloaded again at any time. An empty
file, a non-image, or a file over 8 MB is rejected on the host page instead of
being treated as a successful upload.

Each host also has an **Exploits** section that documents what you ran to the
OSCP's standard: for an unmodified exploit it records just the source URL, and
for a modified one it captures the modified code, the original URL, the command
used to generate any shellcode, the highlighted changes, and why you made them.

The rest of the host page holds:

- **Notes:** free-form enumeration notes, things tried, privesc ideas.
- **Reachability:** how the host is reached (directly or through a pivot);
  this is what the Topology map is drawn from.
- **Findings:** vulnerabilities on this host, added and edited in place.
- **Open ports / services:** filled in by imports, editable by hand.
- **Web paths:** directories and files found by imported gobuster scans, with
  status, size, and redirect target, grouped by target URL.
- **Credentials proven here:** which credentials worked and at what access level.
- **Scripts:** scripts or snippets tied to the host (a tunnel or pivot script,
  for example), written in place or uploaded, and downloadable again.

The **Findings** page lists every vulnerability in the engagement (title,
severity, optional host, impact, and reproduction steps). All of this — per-host
progress, open ports, proof screenshots, exploits, recovered credentials, and
findings — is kept in one place so you can pull it into your own report template.

## Credentials and coverage gaps

The **Credentials** page lists every username and secret captured in the
engagement. A hash can also store the plaintext it cracked to, so one entry
holds both. Mark a credential as validated once you've confirmed it works, and
merge duplicates: the duplicate's per-host results move onto the credential you
keep, keeping the stronger access level where both have one, and the duplicate
is deleted.

Download buttons at the foot of the page export the engagement's credentials as
plain, de-duplicated, one-per-line wordlists ready for NetExec: **usernames**
(bare account names, for `-u`), **passwords** (plaintext secrets plus any
cracked plaintext, for `-p`), and **NT hashes** (NT/NTLM/LM, lowercased, for
`-H` pass-the-hash). Kerberos tickets and SSH keys are left out — neither is a
spray input (tickets download individually). Point nxc straight at them:

```bash
nxc smb 10.0.0.0/24 -u users.txt -p passwords.txt          # spray every combo
nxc smb 10.0.0.0/24 -u users.txt -H nt_hashes.txt          # pass-the-hash
nxc smb 10.0.0.0/24 -u users.txt -p passwords.txt --no-bruteforce  # pair line-by-line
```

The **Coverage & Gaps** page answers "where haven't I tried this credential
yet?" It infers which login protocols each host offers from its open ports
(SMB, WinRM, SSH, RDP, MSSQL, LDAP, FTP, WMI) and checks them against what each
credential can actually be used for: a password works anywhere, an NT hash
only over pass-the-hash protocols (not SSH or FTP), and an SSH key only over
SSH. The result is a list of gaps to close (credential and host pairs never
tried, or tried on only some of the host's protocols) with a suggested command
for each, plus a full credential-by-host matrix. Hosts where you already have
admin are left out of the gap list.

## BloodHound

The **BloodHound** page answers one question an engagement keeps asking: *who
can control what?* Enumerated accounts and their secrets already live on the
Credentials page, so this page is not another inventory — it reads a
SharpHound / BloodHound CE collection and surfaces the **Active Directory ACL
misconfigurations**: principals that can add themselves to a group, or edit,
reset, take over, or DCSync another object.

Collect with SharpHound (or `bloodhound-python`) and upload the zip it produces
with **Import collection** — a single exported `.json` works too:

```bash
SharpHound.exe -c All
bloodhound-python -c All -u user -p pass -d corp.local -ns 10.0.0.10
```

A SharpHound collection stores, on each object, the ACEs that apply *to* it. The
page inverts that: for every dangerous ACE it emits one "`<principal>` can
`<right>` `<object>`" edge — and because control is nearly always granted to a
**group**, not a user, it expands each holder through (nested) group membership
to the real user accounts it ultimately reaches. That turns "this group has
GenericAll on IT Admins" into "these users can add themselves to IT Admins",
which is the finding you actually report. **Every edge names the target object.**

Findings split into the two questions at the top of the page:

- **Add to a group** — a principal with GenericAll, GenericWrite, WriteDacl,
  WriteOwner, Owns, or AddMember/AddSelf over a **group** can add an arbitrary
  member to it, themselves included.
- **Edit other objects** — control over any other object (user, computer, GPO,
  OU, domain, container): rewrite it, force-reset its password, add a shadow
  credential (Key Credential), take it over, or — on the domain head — DCSync.

Each row shows the right, its plain-English consequence (e.g. *WriteDacl →
rewrite the ACL, then grant itself full control*), whether the ACE is inherited,
the effective users it reaches, and the target object's name and type.

Built-in tier-0 principals — Domain Admins, Enterprise Admins, Administrators,
Account Operators, and the like — hold sweeping control *by design*, and showing
every one of their edges drowns out the real misconfigurations. So the default
view hides them and the page reports only **notable** edges (held by
non-privileged principals), with a count of how many were hidden. Switch to
**All edges** to see the full tier-0 structure too. A collection is a
point-in-time snapshot, so each import **replaces** the engagement's findings
rather than accumulating; **Clear** drops them.

## Data model

```
Engagement                   one assessment; scopes everything below
  Host                       a target computer (IP, hostname, nickname, OS, domain, tags)
    Service                  an open port / service on that host
    WebPath                  a web path found on it by gobuster (status, size, redirect)
    Evidence                 a proof screenshot (image bytes stored in the db)
    Exploit                  an exploit used (source URL; modified code + changes)
    Script                   a script or snippet attached to the host (e.g. a tunnel script)
                             + notes and OSCP progress: foothold, local_flag, rooted, proof_flag
  Credential                 username + secret, and cracked plaintext (Fernet-encrypted at rest)
  Finding                    a vulnerability (severity, impact, steps), optionally per-host
  Reachability               how a host is reached: directly, or via a pivot host and method
  ScanImport                 raw scan upload (nmap/nxc/gobuster/…) + parsed summary + where it was run from
  AclFinding                 one "<principal> can <right> <object>" edge inverted from a
                             BloodHound collection, with the users it reaches and whether
                             the holder is a built-in tier-0 admin
HostCredential               a credential proven against a host, with access level and protocol
```

## Security notes

- Designed to run on your own machine, bound to localhost. There is no login,
  because the tool assumes the local user is you. Do not expose the port to a
  network; put it behind SSH or a reverse proxy with auth if you must reach it
  remotely.
- Captured secrets are encrypted at rest with Fernet (AES-128-CBC + HMAC). They
  are decrypted only when rendered in the UI, on your local machine.
- The key file is written with owner-only permissions (0600) on Linux. On
  Windows it relies on the NTFS ACLs of your user profile directory, which
  already restrict access to your account.

## Releasing

Publishing a GitHub release builds the binaries and attaches them to it:

1. Bump `version` in `pyproject.toml` and push to `main`.
2. Publish a release with a new tag, from the GitHub **Releases** page or with
   `gh release create v0.3.0 --generate-notes`.

The `Release binaries` workflow (`.github/workflows/release.yml`) then runs
PyInstaller on Windows and Linux runners, smoke-tests each build, and uploads
both files to the release a few minutes later. A draft release doesn't trigger
it; the build starts when the release is published.

To build one locally for the platform you're on:

```bash
pip install . pyinstaller
pyinstaller --onefile --name engagement-manager \
  --collect-submodules engagement_manager --collect-data engagement_manager \
  packaging/launcher.py
# result: dist/engagement-manager (or dist\engagement-manager.exe)
```

## Extending it

The parsers in `engagement_manager/parsers/` are plain functions independent of
the web layer, so adding a format (Nessus `.nessus`, masscan, BloodHound) is a
new parser plus a few lines in `ingest.py`. Natural next features the schema
already supports: screenshot attachments on findings (hosts already have them),
and parsing of nmap NSE script output.
