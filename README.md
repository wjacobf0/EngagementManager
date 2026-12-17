# Engagement Manager

![Topology page showing the operator box, a pivot, and hosts reached through ligolo, chisel, and ssh tunnels](docs/topology.png)

A local, **Python-only** tool for keeping track of a penetration test: hosts,
services, users, credentials (passwords and hashes), per-host progress
(foothold / local.txt / privesc / proof.txt), proof screenshots, exploits,
findings, and the output of `nmap`, NetExec (`nxc`), and `gobuster` scans. No Node, no
Docker, no database server. It runs on
Kali or Windows with a single `pipx install` and one command, stores everything
in a local SQLite file, and opens a web UI in your browser.

> For authorized assessments only. This is record-keeping for tests you already
> have permission to run.

## Why it stays out of your way

- **One install, one command.** `pipx install .` then `engagement-manager`.
- **Runs on localhost.** Binds to `127.0.0.1` by default; nothing is exposed.
- **Zero config.** The SQLite database and a per-user encryption key are created
  automatically on first run under `~/.local/share/engagement-manager/`.
- **Terminal-first import.** Pipe your scans straight in without opening the UI.
- **Secrets encrypted at rest.** Captured passwords and hashes are Fernet-
  encrypted before they touch the database.

## Install

Runs on Python 3.11 through 3.14. Either path gives you two commands:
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
engagement is remembered across pages and shown in the top selector.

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

# gobuster dir: capture the console output (or use -o), then import it
gobuster dir -u http://10.0.0.7 -w /usr/share/dirb/wordlists/big.txt -k -r | tee acme-gb.txt
engagement-manager import gobuster acme-gb.txt -e "ACME Internal"
# a -o results file has no "[+] Url:" banner, so name the target yourself:
engagement-manager import gobuster acme-gb-o.txt -e "ACME Internal" --url http://10.0.0.7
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
- **gobuster dir** output (console capture or a `-o` results file): the target
  host and web port, plus each discovered path with its status code, response
  size, and redirect target. Paths are listed on the host page and de-duplicate
  per URL, so re-running with a bigger wordlist only adds what's new.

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
files, not a separate folder) and can be downloaded again at any time.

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

## Domain users

The **Domain Users** page is an inventory of the accounts you've enumerated in
scope — separate from Credentials, which holds the secrets you've actually
captured. Import a NetExec user listing straight from the browser with
**Upload nxc list**:

```bash
nxc ldap dc01 -u user -p pass --users     | tee users.txt
nxc ldap dc01 -u user -p pass --users-export users.txt   # writes the file directly
nxc ldap dc01 -u user -p pass -M get-desc-users | tee descs.txt
nxc smb  dc01 -u user -p pass --rid-brute | tee rids.txt
```

Save the output to a file and upload it. The parser is tolerant and understands
several shapes:

- the `--users` table (`Username / Last PW Set / BadPW / Description`), over
  either the `ldap` or `smb` protocol,
- the plain username list written by `--users-export`,
- the `-M get-desc-users` module output (`User: <name> description: <text>`),
  which fills each account's description — useful for passwords left there,
- `--rid-brute` output (SMB; only `SidTypeUser` rows are kept, with their RID),
- older CrackMapExec `DOMAIN\user  badpwdcount: N  desc: ...` lines, and
- a plain one-username-per-line list (e.g. a grepped export).

The domain comes from a `DOMAIN\` prefix when present, otherwise from the host's
`(domain:...)` banner. When the export names no domain at all (a plain list, or
a table with no banner), type one in the **Domain** box on the upload dialog and
it is applied to those accounts; an explicit `DOMAIN\` prefix in the file still
wins. Accounts merge by domain and username, so re-importing is safe and later
runs fill in fields earlier ones left blank.

You can also add, edit, and delete users by hand, clear the whole list, or — if
an import came in before you set a domain — **Delete N without domain** to drop
just the domain-less rows and re-upload them with the domain entered. Each row
shows whether you already hold a credential for that account (matched on domain
and username, so a local `Administrator` is not mistaken for the domain one), so
the gap between "accounts that exist" and "accounts we own" is visible at a
glance.

### Group membership

**Upload groups** attaches LDAP group membership to the matching accounts, so
each row shows the groups it belongs to (privileged groups highlighted):

```bash
nxc ldap dc01 -u user -p pass -M groupmembership -o USER=j.doe | tee groups.txt
nxc ldap dc01 -u user -p pass --groups "Domain Admins"        | tee da.txt
```

The `-M groupmembership` output names the user and lists their groups, so it
imports directly. `--groups "<group>"` prints only member names (the group name
isn't in the output), so type it into the **Group name** field on upload. Edges
de-duplicate on domain, group, and member, so re-importing is safe.

### LDAP queries: groups and write permissions

**Upload query** imports raw `--query` output and ties it to the matching
accounts. Returned `memberOf` values feed the Groups column, and the
DC-computed effective-rights attributes show as the account's **write
permissions** — the attributes the account you authenticated as may write on
the queried object, without decoding any binary ACL.

```bash
# groups a user belongs to
nxc ldap dc01 -u user -p pass --query "(sAMAccountName=jdoe)" "sAMAccountName memberOf"

# write permissions a user has on a target (run as that user)
nxc ldap dc01 -u jdoe -p pass --query "(sAMAccountName=victim)" \
    "sAMAccountName allowedAttributesEffective sDRightsEffective allowedChildClassesEffective"
```

Note that `memberOf` lists only an account's **direct** groups: it omits the
primary group (usually Domain Users, held in `primaryGroupID`) and nested
memberships, so a plain user can come back with no groups at all. For a user's
complete membership, use `-M groupmembership` (see **Group membership** above)
rather than a `memberOf` query.

Each object is matched to an account by `sAMAccountName` (include it in the
attribute list) or the DN's CN, and the domain is read from the DN's `DC=`
parts. These effective-rights attributes are **per target**: they report what
the authenticating account can write on the one object you query (empty where it
has no rights), not a domain-wide list of everything that account controls — for
that, use BloodHound's outbound object control or NetExec's `daclread` module.
`allowedAttributesEffective` lists exactly which attributes you can write
on the target — for a group that includes `member` (you can add yourself), and
for a user it may include keys enabling targeted Kerberoast or RBCD. Any other
attributes returned are kept on the account too. Because these rights are
computed by the DC for the authenticating account, run the query with the creds
of the user whose write access you're checking. `nTSecurityDescriptor` comes
back as a raw blob (NetExec doesn't decode it); for a readable "who can write
what" map use BloodHound or the `daclread` module instead.

### Kerberoast and AS-REP roast results

**Upload roast** attaches NetExec roasting output to the matching accounts:

```bash
nxc ldap dc01 -u user -p pass --kerberoasting kerb.txt
nxc ldap dc01 -u user -p pass --asreproast  asrep.txt
```

Each hash carries the account and realm, so they attach to the enumerated users
(an account not yet listed is added). A **Roast** badge then marks the account
as Kerberoastable (with its SPN) or AS-REP-roastable, and the crackable hash is
stored encrypted and expandable on the row. Use the **Download Kerberoast
(m13100)** / **Download AS-REP (m18200)** links to pull every hash as a
hashcat-ready file. Crack it, add the recovered password on the Credentials
page, and the account's "Credential" badge lights up.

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
  DomainUser                 an enumerated account (domain, username, RID, description),
                             any Kerberoast/AS-REP hash matched to it (encrypted), and
                             LDAP --query attributes incl. effective write permissions
  GroupMembership            a "<member> is in <group>" edge from LDAP, shown on the user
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

## Extending it

The parsers in `engagement_manager/parsers/` are plain functions independent of
the web layer, so adding a format (Nessus `.nessus`, masscan, BloodHound) is a
new parser plus a few lines in `ingest.py`. Natural next features the schema
already supports: screenshot attachments on findings (hosts already have them),
and parsing of nmap NSE script output.
