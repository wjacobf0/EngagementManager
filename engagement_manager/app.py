"""Server-rendered FastAPI app. No build step, no JavaScript framework.

Runs as a single local process backed by SQLite. The active engagement is
remembered in a cookie so links and forms stay clean.
"""
import base64
import binascii
import io
import json
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import quote, unquote

from fastapi import Depends, FastAPI, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlmodel import Session, select

from .crypto import decrypt_secret, encrypt_secret
from .known_exploits import exploit_checks, known_exploits
from .known_ports import known_apps
from .parsers.ftp_anon import parse_ftp_anon
from .parsers.kirbi import read_kirbi
from .parsers.ntds import EMPTY_NT
from .database import get_session, init_db
from .ingest import (
    import_bloodhound,
    decode_text,
    import_gobuster,
    import_linpeas,
    import_mimikatz,
    import_netstat,
    import_nmap,
    import_ntds,
    import_nxc,
    import_nxc_secrets,
    import_winpeas,
)
from .models import (
    _utcnow,
    OPEN_PORT_STATES,
    AccessLevel,
    AclFinding,
    CheckResult,
    Credential,
    CredentialSource,
    Engagement,
    Evidence,
    EvidenceKind,
    Exploit,
    Finding,
    Host,
    HostCredential,
    Reachability,
    ReachMethod,
    ScanImport,
    Script,
    SecretType,
    Service,
    Severity,
    WebPath,
)

BASE_DIR = Path(__file__).parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
templates.env.globals["known_apps"] = known_apps
templates.env.globals["known_exploits"] = known_exploits
templates.env.globals["exploit_checks"] = exploit_checks
templates.env.globals["open_port_states"] = OPEN_PORT_STATES

app = FastAPI(title="Engagement Manager")
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")

COOKIE = "em_eng"

# Proof screenshots are stored as BLOBs in SQLite. 8 MiB is large enough for a
# full-screen capture and small enough that one huge file cannot silently bloat
# the database.
MAX_EVIDENCE_BYTES = 8 * 1024 * 1024
MAX_EVIDENCE_LABEL = "8 MB"


@app.on_event("startup")
def _startup() -> None:
    init_db()


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _engagements(session: Session) -> list[Engagement]:
    return session.exec(select(Engagement).order_by(Engagement.created_at.desc())).all()


def _active_engagement(request: Request, session: Session) -> Optional[Engagement]:
    """Resolve the active engagement from the cookie, else the newest one."""
    raw = request.cookies.get(COOKIE)
    if raw and raw.isdigit():
        eng = session.get(Engagement, int(raw))
        if eng:
            return eng
    return next(iter(_engagements(session)), None)


def _ctx(request: Request, session: Session, **extra):
    engagements = _engagements(session)
    active = _active_engagement(request, session)
    return {
        "request": request,
        "engagements": engagements,
        "active": active,
        **extra,
    }


def _blank_to_none(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def _host_by_ip(
    session: Session, engagement_id: int, ip: str, exclude_id: int | None = None
) -> Host | None:
    stmt = select(Host).where(Host.engagement_id == engagement_id, Host.ip == ip)
    if exclude_id is not None:
        stmt = stmt.where(Host.id != exclude_id)
    return session.exec(stmt).first()


def _looks_like_image(data: bytes) -> bool:
    """True when the bytes start with a common image signature."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return True
    if data.startswith(b"\xff\xd8\xff"):
        return True
    if data.startswith((b"GIF87a", b"GIF89a")):
        return True
    if data.startswith(b"BM"):
        return True
    if len(data) >= 12 and data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return True
    if data.startswith((b"II*\x00", b"MM\x00*")):
        return True
    return False


def _safe_download_name(name: str, fallback: str = "download") -> str:
    """A Content-Disposition filename with path bits and header-breaking chars removed."""
    cleaned = unquote(name)
    cleaned = Path(cleaned.replace("\\", "/")).name
    cleaned = re.sub(r'[\r\n"]+', "_", cleaned).strip(" .")
    return cleaned or fallback


def _attachment_headers(filename: str) -> dict[str, str]:
    safe = _safe_download_name(filename)
    return {
        "Content-Disposition": (
            f'attachment; filename="{safe}"; filename*=UTF-8\'\'{quote(safe)}'
        )
    }


# --------------------------------------------------------------------------- #
# Engagements
# --------------------------------------------------------------------------- #
@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, session: Session = Depends(get_session)):
    active = _active_engagement(request, session)
    stats = None
    if active:
        hosts = session.exec(select(Host).where(Host.engagement_id == active.id)).all()
        creds = session.exec(
            select(Credential).where(Credential.engagement_id == active.id)
        ).all()
        acl_findings = session.exec(
            select(AclFinding).where(AclFinding.engagement_id == active.id)
        ).all()
        open_ports = sum(1 for h in hosts for s in h.services if s.state in OPEN_PORT_STATES)
        stats = {
            "hosts": len(hosts),
            "alive": sum(1 for h in hosts if h.status.value == "alive"),
            "open_ports": open_ports,
            "creds": len(creds),
            "validated": sum(1 for c in creds if c.validated),
            "rooted": sum(1 for h in hosts if h.proof_flag or h.rooted),
            "acl_notable": sum(1 for f in acl_findings if not f.default_privileged),
        }
    return templates.TemplateResponse(
        request, "dashboard.html", _ctx(request, session, stats=stats)
    )


@app.post("/engagements")
def create_engagement(
    name: str = Form(...),
    client: str = Form(""),
    scope: str = Form(""),
    session: Session = Depends(get_session),
):
    eng = Engagement(name=name.strip(), client=client or None, scope=scope or None)
    session.add(eng)
    session.commit()
    session.refresh(eng)
    resp = RedirectResponse("/", status_code=303)
    resp.set_cookie(COOKIE, str(eng.id), httponly=True, samesite="lax")
    return resp


@app.get("/select/{engagement_id}")
def select_engagement(engagement_id: int, request: Request):
    resp = RedirectResponse(request.headers.get("referer", "/"), status_code=303)
    resp.set_cookie(COOKIE, str(engagement_id), httponly=True, samesite="lax")
    return resp


@app.post("/engagements/{engagement_id}/delete")
def delete_engagement(
    engagement_id: int, request: Request, session: Session = Depends(get_session)
):
    eng = session.get(Engagement, engagement_id)
    if eng:
        session.delete(eng)  # cascades to hosts, services, creds, scans, scripts
        session.commit()
    resp = RedirectResponse("/", status_code=303)
    # Drop the cookie if it pointed at the engagement we just removed.
    if request.cookies.get(COOKIE) == str(engagement_id):
        resp.delete_cookie(COOKIE)
    return resp


# --------------------------------------------------------------------------- #
# Hosts
# --------------------------------------------------------------------------- #
def _hosts_page(
    request: Request,
    session: Session,
    error: str | None = None,
    status_code: int = 200,
):
    active = _active_engagement(request, session)
    hosts = []
    if active:
        hosts = session.exec(
            select(Host).where(Host.engagement_id == active.id).order_by(Host.ip)
        ).all()
    return templates.TemplateResponse(
        request,
        "hosts.html",
        _ctx(request, session, hosts=hosts, error=error),
        status_code=status_code,
    )


@app.get("/hosts", response_class=HTMLResponse)
def hosts_page(request: Request, session: Session = Depends(get_session)):
    return _hosts_page(request, session)


@app.post("/hosts")
def add_host(
    request: Request,
    ip: str = Form(...),
    hostname: str = Form(""),
    domain: str = Form(""),
    session: Session = Depends(get_session),
):
    active = _active_engagement(request, session)
    ip = ip.strip()
    if not active or not ip:
        return RedirectResponse("/hosts", status_code=303)
    existing = _host_by_ip(session, active.id, ip)
    if existing:
        return _hosts_page(
            request,
            session,
            error=f"A host with IP {ip} already exists in this engagement.",
            status_code=409,
        )
    session.add(
        Host(
            engagement_id=active.id,
            ip=ip,
            hostname=_blank_to_none(hostname),
            domain=_blank_to_none(domain),
        )
    )
    session.commit()
    return RedirectResponse("/hosts", status_code=303)


@app.post("/hosts/{host_id}/delete")
def delete_host(host_id: int, session: Session = Depends(get_session)):
    host = session.get(Host, host_id)
    if host:
        # Reach edges have two FKs to host and no ORM cascade, so clear any edge
        # that points at this host as target or pivot before deleting it.
        edges = session.exec(
            select(Reachability).where(
                (Reachability.host_id == host_id)
                | (Reachability.via_host_id == host_id)
            )
        ).all()
        for e in edges:
            session.delete(e)
        session.delete(host)
        session.commit()
    return RedirectResponse("/hosts", status_code=303)


def _host_detail_page(
    request: Request,
    session: Session,
    host: Host,
    error: str | None = None,
    status_code: int = 200,
):
    cred_rows = []
    for link in host.host_credentials:
        cred = link.credential
        try:
            secret = decrypt_secret(cred.secret_encrypted) if cred else ""
        except ValueError:
            secret = "<decrypt error>"
        cred_rows.append({"link": link, "cred": cred, "secret": secret})

    reach_edges = session.exec(
        select(Reachability).where(Reachability.host_id == host.id)
    ).all()
    host_findings = sorted(
        session.exec(select(Finding).where(Finding.host_id == host.id)).all(),
        key=lambda f: (_SEVERITY_ORDER.get(f.severity, 9), f.created_at),
    )
    pivot_names = {
        h.id: (h.hostname or h.ip)
        for h in session.exec(
            select(Host).where(Host.engagement_id == host.engagement_id)
        ).all()
    }
    pivot_choices = [
        {"id": hid, "label": name}
        for hid, name in sorted(pivot_names.items(), key=lambda kv: kv[1])
        if hid != host.id
    ]
    # Known credentials in this engagement, offered for linking to this host.
    # Ticket credentials are excluded: their host applicability is computed
    # from the SPN/realm, never recorded as HostCredential links.
    known_creds = sorted(
        (
            c
            for c in session.exec(
                select(Credential).where(
                    Credential.engagement_id == host.engagement_id
                )
            ).all()
            if not c.ticket_filename
        ),
        key=lambda c: ((c.domain or "").lower(), c.username.lower()),
    )
    return templates.TemplateResponse(
        request,
        "host_detail.html",
        _ctx(
            request,
            session,
            host=host,
            cred_rows=cred_rows,
            resolved_checks={cr.check_key: cr for cr in host.check_results},
            host_tickets=_tickets_for_host(session, host),
            secret_types=list(SecretType),
            access_levels=list(AccessLevel),
            known_creds=known_creds,
            host_findings=host_findings,
            severities=list(Severity),
            reach_edges=reach_edges,
            pivot_names=pivot_names,
            pivot_choices=pivot_choices,
            reach_methods=list(ReachMethod),
            error=error,
            max_evidence_label=MAX_EVIDENCE_LABEL,
        ),
        status_code=status_code,
    )


@app.get("/hosts/{host_id}", response_class=HTMLResponse)
def host_detail(host_id: int, request: Request, session: Session = Depends(get_session)):
    host = session.get(Host, host_id)
    if not host:
        return RedirectResponse("/hosts", status_code=303)
    return _host_detail_page(request, session, host)


@app.post("/hosts/{host_id}/identity")
def update_host_identity(
    host_id: int,
    request: Request,
    ip: str = Form(...),
    hostname: str = Form(""),
    os: str = Form(""),
    domain: str = Form(""),
    tags: str = Form(""),
    session: Session = Depends(get_session),
):
    host = session.get(Host, host_id)
    if not host:
        return RedirectResponse("/hosts", status_code=303)
    ip = ip.strip()
    if not ip:
        return _host_detail_page(
            request, session, host, error="IP is required.", status_code=400
        )
    clash = _host_by_ip(session, host.engagement_id, ip, exclude_id=host.id)
    if clash:
        return _host_detail_page(
            request,
            session,
            host,
            error=f"A host with IP {ip} already exists in this engagement.",
            status_code=409,
        )
    host.ip = ip
    host.hostname = _blank_to_none(hostname)
    host.os = _blank_to_none(os)
    host.domain = _blank_to_none(domain)
    host.tags = _blank_to_none(tags)
    session.add(host)
    session.commit()
    session.refresh(host)
    return RedirectResponse(f"/hosts/{host_id}", status_code=303)


@app.post("/hosts/{host_id}/notes")
def update_host_notes(
    host_id: int,
    notes: str = Form(""),
    session: Session = Depends(get_session),
):
    host = session.get(Host, host_id)
    if host:
        host.notes = notes.strip() or None
        session.add(host)
        session.commit()
    return RedirectResponse(f"/hosts/{host_id}", status_code=303)


@app.post("/hosts/{host_id}/nickname")
def update_host_nickname(
    host_id: int,
    nickname: str = Form(""),
    session: Session = Depends(get_session),
):
    host = session.get(Host, host_id)
    if host:
        # Storing the hostname itself is redundant: the label already falls
        # back to it, and leaving it unset keeps tracking hostname changes.
        nickname = nickname.strip()
        host.nickname = nickname if nickname and nickname != host.hostname else None
        session.add(host)
        session.commit()
    return RedirectResponse(f"/hosts/{host_id}", status_code=303)


@app.post("/hosts/{host_id}/progress")
def update_progress(
    host_id: int,
    foothold: str = Form(""),
    local_flag: str = Form(""),
    rooted: str = Form(""),
    proof_flag: str = Form(""),
    session: Session = Depends(get_session),
):
    host = session.get(Host, host_id)
    if host:
        host.foothold = bool(foothold)
        host.rooted = bool(rooted)
        host.local_flag = local_flag.strip() or None
        host.proof_flag = proof_flag.strip() or None
        session.add(host)
        session.commit()
    return RedirectResponse(f"/hosts/{host_id}", status_code=303)


@app.post("/hosts/{host_id}/evidence")
async def upload_evidence(
    host_id: int,
    request: Request,
    kind: str = Form("other"),
    caption: str = Form(""),
    file: UploadFile = File(...),
    session: Session = Depends(get_session),
):
    host = session.get(Host, host_id)
    if not host:
        return RedirectResponse("/hosts", status_code=303)
    data = await file.read()
    ctype = (file.content_type or "").strip().lower()
    if not data:
        return _host_detail_page(
            request,
            session,
            host,
            error="The screenshot upload was empty. Choose an image and try again.",
            status_code=400,
        )
    if len(data) > MAX_EVIDENCE_BYTES:
        return _host_detail_page(
            request,
            session,
            host,
            error=(
                f"The screenshot is larger than the {MAX_EVIDENCE_LABEL} limit. "
                "Resize or crop it, then upload again."
            ),
            status_code=400,
        )
    if not ctype.startswith("image/") or not _looks_like_image(data):
        return _host_detail_page(
            request,
            session,
            host,
            error="The upload is not an image. Attach a PNG, JPEG, GIF, WebP, BMP, or TIFF screenshot.",
            status_code=400,
        )
    try:
        k = EvidenceKind(kind)
    except ValueError:
        k = EvidenceKind.other
    session.add(
        Evidence(
            host_id=host_id,
            kind=k,
            filename=_safe_download_name(file.filename or "", fallback="") or None,
            content_type=ctype,
            data=data,
            caption=caption or None,
        )
    )
    session.commit()
    return RedirectResponse(f"/hosts/{host_id}", status_code=303)


@app.get("/evidence/{evidence_id}")
def get_evidence(evidence_id: int, session: Session = Depends(get_session)):
    ev = session.get(Evidence, evidence_id)
    if not ev:
        return RedirectResponse("/hosts", status_code=303)
    return Response(content=ev.data, media_type=ev.content_type)


_IMG_EXT = {
    "image/png": "png", "image/jpeg": "jpg", "image/jpg": "jpg",
    "image/gif": "gif", "image/webp": "webp", "image/bmp": "bmp",
    "image/svg+xml": "svg", "image/tiff": "tif",
}


def _evidence_filename(ev: Evidence) -> str:
    """A sensible download name: the uploaded name, else <ip>_<kind>.<ext>."""
    if ev.filename and ev.filename.strip():
        return _safe_download_name(ev.filename)
    ip = (ev.host.ip if ev.host else "host").replace("/", "_").replace(":", "_")
    ext = _IMG_EXT.get(ev.content_type, "img")
    return _safe_download_name(f"{ip}_{ev.kind.value}_{ev.id}.{ext}")


@app.get("/evidence/{evidence_id}/download")
def download_evidence(evidence_id: int, session: Session = Depends(get_session)):
    ev = session.get(Evidence, evidence_id)
    if not ev:
        return RedirectResponse("/hosts", status_code=303)
    return Response(
        content=ev.data,
        media_type=ev.content_type or "application/octet-stream",
        headers=_attachment_headers(_evidence_filename(ev)),
    )


@app.post("/evidence/{evidence_id}/delete")
def delete_evidence(evidence_id: int, session: Session = Depends(get_session)):
    ev = session.get(Evidence, evidence_id)
    host_id = ev.host_id if ev else None
    if ev:
        session.delete(ev)
        session.commit()
    return RedirectResponse(f"/hosts/{host_id}" if host_id else "/hosts", status_code=303)


@app.post("/hosts/{host_id}/exploits")
def add_exploit(
    host_id: int,
    title: str = Form(...),
    url: str = Form(""),
    modified: str = Form(""),
    code: str = Form(""),
    shellcode_cmd: str = Form(""),
    changes: str = Form(""),
    explanation: str = Form(""),
    session: Session = Depends(get_session),
):
    host = session.get(Host, host_id)
    if host and title.strip():
        session.add(
            Exploit(
                host_id=host_id,
                title=title.strip(),
                url=url.strip() or None,
                modified=bool(modified),
                code=code or None,
                shellcode_cmd=shellcode_cmd or None,
                changes=changes or None,
                explanation=explanation or None,
            )
        )
        session.commit()
    return RedirectResponse(f"/hosts/{host_id}", status_code=303)


@app.post("/exploits/{exploit_id}/edit")
def edit_exploit(
    exploit_id: int,
    title: str = Form(...),
    url: str = Form(""),
    modified: str = Form(""),
    code: str = Form(""),
    shellcode_cmd: str = Form(""),
    changes: str = Form(""),
    explanation: str = Form(""),
    session: Session = Depends(get_session),
):
    exp = session.get(Exploit, exploit_id)
    if not exp:
        return RedirectResponse("/hosts", status_code=303)
    if title.strip():
        exp.title = title.strip()
    exp.url = url.strip() or None
    exp.modified = bool(modified)
    exp.code = code or None
    exp.shellcode_cmd = shellcode_cmd or None
    exp.changes = changes or None
    exp.explanation = explanation or None
    session.add(exp)
    session.commit()
    return RedirectResponse(f"/hosts/{exp.host_id}", status_code=303)


@app.post("/exploits/{exploit_id}/delete")
def delete_exploit(exploit_id: int, session: Session = Depends(get_session)):
    exp = session.get(Exploit, exploit_id)
    host_id = exp.host_id if exp else None
    if exp:
        session.delete(exp)
        session.commit()
    return RedirectResponse(f"/hosts/{host_id}" if host_id else "/hosts", status_code=303)


@app.post("/hosts/{host_id}/reach")
def add_reach(
    request: Request,
    host_id: int,
    via: str = Form(""),
    method: str = Form("direct"),
    port: str = Form(""),
    notes: str = Form(""),
    session: Session = Depends(get_session),
):
    host = session.get(Host, host_id)
    if host:
        via_id = int(via) if via.strip().isdigit() else None
        try:
            m = ReachMethod(method)
        except ValueError:
            m = ReachMethod.other
        session.add(
            Reachability(
                engagement_id=host.engagement_id,
                host_id=host_id,
                via_host_id=via_id,
                method=m,
                port=int(port) if port.strip().isdigit() else None,
                notes=notes or None,
            )
        )
        session.commit()
    return RedirectResponse(f"/hosts/{host_id}", status_code=303)


@app.post("/reach/{edge_id}/delete")
def delete_reach(edge_id: int, session: Session = Depends(get_session)):
    edge = session.get(Reachability, edge_id)
    host_id = edge.host_id if edge else None
    if edge:
        session.delete(edge)
        session.commit()
    target = f"/hosts/{host_id}" if host_id else "/topology"
    return RedirectResponse(target, status_code=303)


# --------------------------------------------------------------------------- #
# Findings attached to a host (add / edit / delete, redirecting back to host)
# --------------------------------------------------------------------------- #
@app.post("/hosts/{host_id}/findings")
def add_host_finding(
    host_id: int,
    title: str = Form(...),
    severity: str = Form("medium"),
    description: str = Form(""),
    steps: str = Form(""),
    session: Session = Depends(get_session),
):
    host = session.get(Host, host_id)
    if host and title.strip():
        try:
            sev = Severity(severity)
        except ValueError:
            sev = Severity.medium
        session.add(
            Finding(
                engagement_id=host.engagement_id,
                host_id=host_id,
                title=title.strip(),
                severity=sev,
                description=description or None,
                steps=steps or None,
            )
        )
        session.commit()
    return RedirectResponse(f"/hosts/{host_id}", status_code=303)


@app.post("/hosts/{host_id}/findings/{finding_id}/edit")
def edit_host_finding(
    host_id: int,
    finding_id: int,
    title: str = Form(...),
    severity: str = Form("medium"),
    description: str = Form(""),
    steps: str = Form(""),
    session: Session = Depends(get_session),
):
    finding = session.get(Finding, finding_id)
    if finding and title.strip():
        try:
            finding.severity = Severity(severity)
        except ValueError:
            pass
        finding.title = title.strip()
        finding.description = description or None
        finding.steps = steps or None
        session.add(finding)
        session.commit()
    return RedirectResponse(f"/hosts/{host_id}", status_code=303)


@app.post("/hosts/{host_id}/findings/{finding_id}/delete")
def delete_host_finding(
    host_id: int, finding_id: int, session: Session = Depends(get_session)
):
    finding = session.get(Finding, finding_id)
    if finding:
        session.delete(finding)
        session.commit()
    return RedirectResponse(f"/hosts/{host_id}", status_code=303)


# --------------------------------------------------------------------------- #
# Scripts (attached per host)
# --------------------------------------------------------------------------- #
def _slug_filename(name: str, given: str | None) -> str:
    if given and given.strip():
        return given.strip()
    slug = "".join(c if c.isalnum() or c in "-_." else "-" for c in name.strip().lower())
    slug = slug.strip("-") or "script"
    return slug if "." in slug else f"{slug}.sh"


@app.post("/hosts/{host_id}/scripts")
def create_script(
    host_id: int,
    name: str = Form(...),
    description: str = Form(""),
    filename: str = Form(""),
    content: str = Form(""),
    session: Session = Depends(get_session),
):
    host = session.get(Host, host_id)
    if host and name.strip():
        session.add(
            Script(
                host_id=host_id,
                name=name.strip(),
                description=description or None,
                filename=_slug_filename(name, filename),
                content=content,
            )
        )
        session.commit()
    return RedirectResponse(f"/hosts/{host_id}", status_code=303)


@app.post("/hosts/{host_id}/scripts/upload")
async def upload_script(
    host_id: int,
    file: UploadFile = File(...),
    name: str = Form(""),
    description: str = Form(""),
    session: Session = Depends(get_session),
):
    host = session.get(Host, host_id)
    if host:
        content = (await file.read()).decode("utf-8", errors="replace")
        display = name.strip() or (file.filename or "uploaded script")
        session.add(
            Script(
                host_id=host_id,
                name=display,
                description=description or None,
                filename=file.filename or _slug_filename(display, None),
                content=content,
            )
        )
        session.commit()
    return RedirectResponse(f"/hosts/{host_id}", status_code=303)


@app.get("/scripts/{script_id}/download")
def download_script(script_id: int, session: Session = Depends(get_session)):
    script = session.get(Script, script_id)
    if not script:
        return RedirectResponse("/hosts", status_code=303)
    fname = script.filename or _slug_filename(script.name, None)
    return Response(
        content=script.content,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@app.post("/scripts/{script_id}/delete")
def delete_script(script_id: int, session: Session = Depends(get_session)):
    script = session.get(Script, script_id)
    host_id = script.host_id if script else None
    if script:
        session.delete(script)
        session.commit()
    return RedirectResponse(f"/hosts/{host_id}" if host_id else "/hosts", status_code=303)


# --------------------------------------------------------------------------- #
# Open ports / services (manual add / edit / delete)
# --------------------------------------------------------------------------- #
@app.post("/hosts/{host_id}/services")
def add_service(
    host_id: int,
    port: int = Form(...),
    protocol: str = Form("tcp"),
    state: str = Form("open"),
    service_name: str = Form(""),
    product: str = Form(""),
    version: str = Form(""),
    session: Session = Depends(get_session),
):
    host = session.get(Host, host_id)
    if host:
        session.add(
            Service(
                host_id=host_id,
                port=port,
                protocol=protocol or "tcp",
                state=state or "open",
                service_name=service_name or None,
                product=product or None,
                version=version or None,
            )
        )
        session.commit()
    return RedirectResponse(f"/hosts/{host_id}", status_code=303)


@app.post("/hosts/{host_id}/services/prune")
def prune_closed_services(host_id: int, session: Session = Depends(get_session)):
    """Delete this host's closed / filtered port rows (e.g. a proxied nmap's noise)."""
    host = session.get(Host, host_id)
    if host:
        for s in list(host.services):
            if s.state not in OPEN_PORT_STATES:
                session.delete(s)
        session.commit()
    return RedirectResponse(f"/hosts/{host_id}", status_code=303)


@app.post("/services/{service_id}/edit")
def edit_service(
    service_id: int,
    port: int = Form(...),
    protocol: str = Form("tcp"),
    state: str = Form("open"),
    service_name: str = Form(""),
    product: str = Form(""),
    version: str = Form(""),
    session: Session = Depends(get_session),
):
    svc = session.get(Service, service_id)
    if not svc:
        return RedirectResponse("/hosts", status_code=303)
    svc.port = port
    svc.protocol = protocol or "tcp"
    svc.state = state or "open"
    svc.service_name = service_name or None
    svc.product = product or None
    svc.version = version or None
    session.add(svc)
    session.commit()
    return RedirectResponse(f"/hosts/{svc.host_id}", status_code=303)


@app.post("/services/{service_id}/delete")
def delete_service(service_id: int, session: Session = Depends(get_session)):
    svc = session.get(Service, service_id)
    host_id = svc.host_id if svc else None
    if svc:
        session.delete(svc)
        session.commit()
    return RedirectResponse(f"/hosts/{host_id}" if host_id else "/hosts", status_code=303)


@app.post("/webpaths/{path_id}/delete")
def delete_web_path(path_id: int, session: Session = Depends(get_session)):
    wp = session.get(WebPath, path_id)
    host_id = wp.host_id if wp else None
    if wp:
        session.delete(wp)
        session.commit()
    return RedirectResponse(f"/hosts/{host_id}" if host_id else "/hosts", status_code=303)


# --------------------------------------------------------------------------- #
# Service-check results: record the outcome of a check (e.g. FTP anon login)
# so a negative result retires its "to check" flag on the host page.
# --------------------------------------------------------------------------- #
# A check_key -> parser for the output of that check's command. Only keys here
# accept an uploaded result; unknown keys are ignored.
CHECK_PARSERS = {"ftp": parse_ftp_anon}


@app.post("/hosts/{host_id}/checks/{check_key}")
async def upload_check_result(
    host_id: int,
    check_key: str,
    output: str = Form(""),
    file: Optional[UploadFile] = File(None),
    session: Session = Depends(get_session),
):
    """Store the parsed outcome of a service check from its command output.

    Accepts pasted text, an attached file, or both. A 'negative' verdict hides
    the check's flag; 'confirmed' keeps it as a highlighted lead; 'unknown'
    leaves it in place with a note. One result is kept per (host, check_key).
    """
    host = session.get(Host, host_id)
    if not host:
        return RedirectResponse("/hosts", status_code=303)
    parser = CHECK_PARSERS.get(check_key)
    text = (output or "").strip()
    if file is not None and file.filename:
        try:
            uploaded = decode_text(await file.read())
            text = (text + "\n" + uploaded).strip() if text else uploaded.strip()
        except Exception:  # noqa: BLE001 - a bad upload shouldn't 500 the page
            pass
    if parser and text:
        verdict = parser(text)
        existing = session.exec(
            select(CheckResult).where(
                CheckResult.host_id == host_id,
                CheckResult.check_key == check_key,
            )
        ).first()
        cr = existing or CheckResult(host_id=host_id, check_key=check_key)
        cr.outcome = verdict["outcome"]
        cr.detail = verdict.get("detail")
        cr.raw = text[:20000]  # cap the stored copy; the verdict is what matters
        cr.created_at = _utcnow()
        session.add(cr)
        session.commit()
    return RedirectResponse(f"/hosts/{host_id}#ports", status_code=303)


@app.post("/hosts/{host_id}/checks/{check_key}/clear")
def clear_check_result(
    host_id: int, check_key: str, session: Session = Depends(get_session)
):
    """Drop a stored check result, bringing the live "to check" flag back."""
    for cr in session.exec(
        select(CheckResult).where(
            CheckResult.host_id == host_id,
            CheckResult.check_key == check_key,
        )
    ).all():
        session.delete(cr)
    session.commit()
    return RedirectResponse(f"/hosts/{host_id}#ports", status_code=303)


# --------------------------------------------------------------------------- #
# Credentials attached to a host (add / edit / unlink)
# --------------------------------------------------------------------------- #
@app.post("/hosts/{host_id}/host-credentials")
def add_host_credential(
    host_id: int,
    username: str = Form(...),
    secret: str = Form(""),
    domain: str = Form(""),
    secret_type: str = Form("password"),
    access_level: str = Form("user"),
    proto: str = Form(""),
    session: Session = Depends(get_session),
):
    host = session.get(Host, host_id)
    if host and username.strip():
        cred = Credential(
            engagement_id=host.engagement_id,
            domain=domain or None,
            username=username.strip(),
            secret_encrypted=encrypt_secret(secret),
            secret_type=SecretType(secret_type),
            source=CredentialSource.manual,
            validated=True,
        )
        session.add(cred)
        session.flush()
        session.add(
            HostCredential(
                host_id=host_id,
                credential_id=cred.id,
                access_level=AccessLevel(access_level),
                proven=True,
                proto=proto or None,
            )
        )
        session.commit()
    return RedirectResponse(f"/hosts/{host_id}", status_code=303)


@app.post("/hosts/{host_id}/host-credentials/link")
def link_host_credentials(
    host_id: int,
    credential_ids: list[int] = Form(...),
    access_level: str = Form("user"),
    proto: str = Form(""),
    session: Session = Depends(get_session),
):
    """Link existing engagement credentials to this host (no new Credential rows)."""
    host = session.get(Host, host_id)
    if host:
        proto_val = proto.strip() or None
        linked = {(link.credential_id, link.proto) for link in host.host_credentials}
        added = False
        for cred_id in credential_ids:
            cred = session.get(Credential, cred_id)
            if (
                cred
                and cred.engagement_id == host.engagement_id
                and (cred.id, proto_val) not in linked
            ):
                session.add(
                    HostCredential(
                        host_id=host_id,
                        credential_id=cred.id,
                        access_level=AccessLevel(access_level),
                        proven=True,
                        proto=proto_val,
                    )
                )
                linked.add((cred.id, proto_val))
                added = True
        if added:
            session.commit()
    return RedirectResponse(f"/hosts/{host_id}", status_code=303)


@app.post("/host-credentials/{link_id}/edit")
def edit_host_credential(
    link_id: int,
    username: str = Form(...),
    secret: str = Form(""),
    domain: str = Form(""),
    secret_type: str = Form("password"),
    access_level: str = Form("user"),
    proto: str = Form(""),
    session: Session = Depends(get_session),
):
    link = session.get(HostCredential, link_id)
    if not link:
        return RedirectResponse("/hosts", status_code=303)
    cred = link.credential
    if cred:
        cred.domain = domain or None
        cred.username = username.strip()
        cred.secret_type = SecretType(secret_type)
        if secret:  # leave the stored secret untouched when left blank
            cred.secret_encrypted = encrypt_secret(secret)
        session.add(cred)
    link.access_level = AccessLevel(access_level)
    link.proto = proto or None
    session.add(link)
    session.commit()
    return RedirectResponse(f"/hosts/{link.host_id}", status_code=303)


@app.post("/host-credentials/{link_id}/delete")
def delete_host_credential(link_id: int, session: Session = Depends(get_session)):
    link = session.get(HostCredential, link_id)
    host_id = link.host_id if link else None
    if link:
        session.delete(link)  # unlink; the credential stays in the engagement
        session.commit()
    return RedirectResponse(f"/hosts/{host_id}" if host_id else "/hosts", status_code=303)


# --------------------------------------------------------------------------- #
# Credentials
# --------------------------------------------------------------------------- #

# mimikatz `sekurlsa::tickets /export` names each ticket
#   [<LUID>]-<group>-<index>-<flags>-<user>@<service>.kirbi
# writing the service's SPN with '-' where a '/' would go (since '/' is not a
# legal filename character). Pull the operator-useful fields back out of that.
_KIRBI_NAME_RE = re.compile(
    r"^\[(?P<luid>[^\]]*)\]"       # [0;208688]
    r"-(?P<group>\d+)"            # -0
    r"-(?P<index>\d+)"            # -0
    r"-(?P<flags>[0-9a-fA-F]+)"   # -40a50000
    r"(?:-(?P<rest>.+))?$"         # -eric.wallows@LDAP-DC01.oscp.exam (optional)
)

# Well-known Windows logon-session LUIDs (the low 32 bits of the [hi;lo] pair).
# A ticket captured from one of these sessions tells you the context it came
# from — e.g. a machine-account ticket under the SYSTEM session.
_WELL_KNOWN_LUID = {
    0x3e7: "SYSTEM logon session",
    0x3e6: "anonymous logon session",
    0x3e5: "LOCAL SERVICE logon session",
    0x3e4: "NETWORK SERVICE logon session",
}

# Kerberos ticket flags, most-significant bit first (RFC 4120 / MS-KILE). The
# hex field in the filename is the TicketFlags bitstring.
_TICKET_FLAGS = (
    (0x40000000, "forwardable"),
    (0x20000000, "forwarded"),
    (0x10000000, "proxiable"),
    (0x08000000, "proxy"),
    (0x04000000, "may-postdate"),
    (0x02000000, "postdated"),
    (0x01000000, "invalid"),
    (0x00800000, "renewable"),
    (0x00400000, "initial"),      # set on a TGT from AS-REQ
    (0x00200000, "pre-authent"),
    (0x00100000, "hw-authent"),
    (0x00080000, "transited-policy-checked"),
    (0x00040000, "ok-as-delegate"),
    (0x00010000, "name-canonicalize"),
)

# What each SPN service class is, and what a service ticket for it is good for.
# Keyed by the lowercased class (the part before '/' in the SPN). `label` is the
# short phrase used in the access line; `use` is the plain-language "what to do
# with it" shown on the ticket.
_SERVICE_CLASS_INFO = {
    "cifs": {
        "label": "SMB file-share / remote access",
        "use": "File shares and SMB-based remote execution: browse/read/write shares "
               "and run commands over SMB (nxc smb --use-kcache, impacket psexec / smbexec).",
    },
    "host": {
        "label": "host services (umbrella SPN)",
        "use": "The HOST class is an alias covering many built-in services (service "
               "control, scheduled tasks, remote registry). Typically used to create a "
               "service or scheduled task for execution on the host.",
    },
    "ldap": {
        "label": "LDAP directory access",
        "use": "Query and modify the directory on a DC: enumerate users/groups/ACLs "
               "(e.g. BloodHound), and LDAP writes behind RBCD or shadow-credential "
               "setups. DCSync additionally needs replication rights on the account.",
    },
    "gc": {
        "label": "Global Catalog (LDAP, port 3268)",
        "use": "Forest-wide directory lookups — the Global Catalog form of LDAP.",
    },
    "http": {
        "label": "HTTP services (WinRM / web)",
        "use": "HTTP-based services: WinRM / PowerShell Remoting over HTTP, ADCS web "
               "enrollment, and web apps that accept Kerberos.",
    },
    "wsman": {
        "label": "WinRM remote management",
        "use": "WinRM / PowerShell Remoting (evil-winrm -k, nxc winrm --use-kcache).",
    },
    "mssqlsvc": {
        "label": "MSSQL service access",
        "use": "Authenticate to SQL Server (impacket mssqlclient -k): query data, pivot "
               "over linked servers, or xp_cmdshell where it is enabled.",
    },
    "dns": {
        "label": "DNS service",
        "use": "DNS server access and record management.",
    },
    "rpcss": {
        "label": "RPC / DCOM",
        "use": "RPC endpoint mapper and DCOM — used by WMI execution (impacket wmiexec) "
               "and DCOM-based lateral movement.",
    },
    "termsrv": {
        "label": "RDP / Terminal Services",
        "use": "Remote Desktop access to the host.",
    },
}


def _decode_ticket_flags(flags_hex: str | None) -> list[str]:
    """Turn the filename's hex TicketFlags into a list of flag names."""
    try:
        val = int(flags_hex, 16)
    except (TypeError, ValueError):
        return []
    return [name for bit, name in _TICKET_FLAGS if val & bit]


_ETYPE_NAMES = {1: "DES-CBC-CRC", 3: "DES-CBC-MD5", 17: "AES128", 18: "AES256", 23: "RC4-HMAC"}


def _parse_kirbi_name(filename: str, data: bytes | None = None) -> dict:
    """Fields of a mimikatz `.kirbi` ticket.

    The ticket's own KRB-CRED content is authoritative when `data` is given and
    readable (see parsers/kirbi.py); the filename fills in the logon-session LUID
    and anything the content lacks. SYSTEM-session exports such as
    `[0;3e7]-0-1-40a10000.kirbi` have no user@service in the name, so without the
    content they come back with a blank username.
    """
    info = _parse_kirbi_filename(filename)
    k = read_kirbi(data) if data else None
    if k is None:
        return info
    if k.client:
        info["username"] = k.client
    if k.client_realm:
        info["domain"] = k.client_realm
    if k.service:
        info["service"] = k.service
        info["service_class"] = k.service.split("/", 1)[0] if "/" in k.service else None
        info["is_tgt"] = k.is_tgt
    if k.flags is not None:
        info["flags"] = f"{k.flags:08x}"
    info.update(start=k.start, end=k.end, renew_till=k.renew_till,
                etype=_ETYPE_NAMES.get(k.ticket_etype, k.ticket_etype), from_content=True)
    return info


def _parse_kirbi_filename(filename: str) -> dict:
    """Best-effort fields from a mimikatz `.kirbi` filename alone."""
    stem = filename
    if stem.lower().endswith(".kirbi"):
        stem = stem[: -len(".kirbi")]
    info = {
        "luid": None, "flags": None, "username": "", "domain": None,
        "service": None, "service_class": None, "is_tgt": False,
        "start": None, "end": None, "renew_till": None, "etype": None, "from_content": False,
    }
    m = _KIRBI_NAME_RE.match(stem)
    if not m:
        return info
    info["luid"] = m.group("luid")
    info["flags"] = m.group("flags")
    rest = m.group("rest")
    if rest and "@" in rest:
        user_part, svc_part = rest.split("@", 1)
        info["username"] = user_part.strip()
        # The SPN's class/instance separator is the first '-'; restore it to '/'.
        info["service"] = svc_part.replace("-", "/", 1)
        head, _, tail = svc_part.partition("-")
        info["service_class"] = head
        if head.lower() == "krbtgt":
            info["is_tgt"] = True
            # krbtgt/<REALM> — the realm doubles as the ticket's domain.
            info["domain"] = tail or None
    return info


# The tool used to drive each service class once a ticket is loaded (Kerberos
# auth), keyed by lowercased SPN class. `{h}` is filled with the target host.
_SERVICE_USAGE_CMD = {
    "cifs": "nxc smb {h} --use-kcache\nimpacket-psexec -k -no-pass {h}",
    "host": "nxc smb {h} --use-kcache",
    "ldap": "nxc ldap {h} --use-kcache",
    "gc": "nxc ldap {h} --use-kcache",
    "http": "nxc winrm {h} --use-kcache",
    "wsman": "nxc winrm {h} --use-kcache\nevil-winrm -i {h} -r <realm>",
    "mssqlsvc": "impacket-mssqlclient -k -no-pass {h}",
    "rpcss": "impacket-wmiexec -k -no-pass {h}",
    "termsrv": "# load the cache, then use an RDP client that supports Kerberos",
}


def _ticket_usage(ttype: str, service_class: str | None, target: str | None,
                  principal: str, filename: str) -> list[dict]:
    """Concrete, copy-pasteable steps to load and use this ticket.

    Returns ordered {"label", "cmd"} blocks: how to load the .kirbi on Windows
    (Rubeus) and on Linux (impacket ccache), then the command appropriate to this
    ticket's type and service. Placeholders in <angle brackets> are filled in by
    the operator. These are standard authentication invocations; nothing runs here.
    """
    steps = [
        {
            "label": "Windows (Rubeus): load the ticket into your current logon session",
            "cmd": f'Rubeus.exe ptt /ticket:"{filename}"\nklist',
        },
        {
            "label": "Linux (impacket): convert to a ccache and point KRB5CCNAME at it",
            "cmd": f"impacket-ticketConverter '{filename}' ticket.ccache\n"
                   "export KRB5CCNAME=$PWD/ticket.ccache",
        },
    ]
    if ttype == "TGT":
        realm = target or "<realm>"
        who = principal if principal and principal != "(unknown)" else "<user>"
        steps.append({
            "label": "Then authenticate as this user, or request a service ticket for a target",
            "cmd": ("nxc smb <target-fqdn> -k\n"
                    f"impacket-getST -k -no-pass -spn cifs/<target-fqdn> {who}@{realm}"),
        })
    elif ttype == "TGS":
        host = target or "<target>"
        tmpl = _SERVICE_USAGE_CMD.get((service_class or "").lower(),
                                      "nxc smb {h} --use-kcache")
        steps.append({
            "label": f"Then use the ticket against {host} (Kerberos auth, no password)",
            "cmd": tmpl.format(h=host),
        })
    return steps


def _ticket_bytes(cred: Credential) -> bytes | None:
    """The stored .kirbi bytes of a ticket credential, or None if unreadable."""
    try:
        return base64.b64decode(decrypt_secret(cred.secret_encrypted))
    except (ValueError, binascii.Error):
        return None


def _analyze_ticket(filename: str, data: bytes | None = None) -> dict:
    """Read a .kirbi ticket into display facts: ticket type, what it reaches,
    the session it came from, decoded flags, validity, the techniques it is
    relevant to, and concrete usage steps. Purely descriptive — it reads the
    ticket's content (when `data` is given) and filename; nothing is run.
    """
    p = _parse_kirbi_name(filename, data)
    user = p["username"] or "(unknown)"
    is_machine = user.endswith("$")
    flags = _decode_ticket_flags(p["flags"])
    svc_class = (p["service_class"] or "").lower()
    target = p["service"].split("/", 1)[1] if p["service"] and "/" in p["service"] else None
    # A service name with no '/' is an account, not an SPN: e.g. "MS01$", a
    # ticket from the computer to its own account. It only reaches that computer.
    self_account = bool(p["service"]) and "/" not in p["service"]
    if self_account and p["service"].endswith("$"):
        target = p["service"][:-1]

    if p["is_tgt"]:
        ttype = "TGT"
    elif p["service"]:
        ttype = "TGS"
    else:
        ttype = "unknown"

    if ttype == "TGT":
        role = "machine-account" if is_machine else "user"
        service_use = None
        type_name = "Ticket-Granting Ticket (TGT)"
        type_desc = (
            "A TGT is the KDC's proof of who the principal is. It is not tied to one "
            "host: present it to the domain controller to request a service ticket for "
            "any service the principal may use. Hold a user's TGT and you act as that "
            "user across the whole domain."
        )
        access = (f"Ticket-granting ticket: {role} logon context for {user}. "
                  "Authenticates as this principal and can request service tickets for it.")
    elif ttype == "TGS":
        info = _SERVICE_CLASS_INFO.get(svc_class)
        reaches = info["label"] if info else f"the {p['service_class'] or 'target'} service"
        service_use = info["use"] if info else "Authenticates to this service as the principal."
        type_name = "Service Ticket (TGS)"
        type_desc = (
            "A TGS (service ticket) grants access to one specific service on one host — "
            f"here, {p['service'] or 'the named service'}. It is presented straight to "
            "that service and does not work anywhere else."
        )
        access = f"Service ticket: authenticates to {reaches} on {target or 'the target'} as {user}."
        if self_account:
            service_use = None
            type_desc = (
                f"A service ticket issued to the account {p['service']} rather than to an SPN. "
                + ("Windows computers request these for their own account (local Kerberos use). "
                   if p["service"] == user else "")
                + f"It is only accepted by {target or p['service']} itself."
            )
            access = (f"Service ticket to the {p['service']} account: works only against "
                      f"{target or p['service']}, as {user}.")
            if is_machine and p["service"] == user:
                access += " You already hold SYSTEM there if you exported it, so it adds little."
    else:
        service_use = None
        type_name = "Unknown ticket"
        type_desc = "The ticket type could not be read from its content or filename."
        access = "Ticket type could not be read from its content or filename."

    # Which logon session the ticket was exported from.
    session_label = "user logon session"
    if p["luid"]:
        try:
            session_label = _WELL_KNOWN_LUID.get(
                int(p["luid"].split(";")[-1], 16), "user logon session"
            )
        except ValueError:
            pass

    # Techniques this ticket is relevant to — prerequisites only, as engagement
    # notes. Nothing here is performed by the app.
    techniques = [{
        "name": "Pass-the-ticket",
        "note": "usable directly: convert .kirbi to .ccache, export KRB5CCNAME, then nxc/impacket --use-kcache.",
    }]
    if ttype == "TGS":
        techniques.append({
            "name": "Silver ticket",
            "note": f"forgeable offline for this SPN only if the {svc_class or 'service'} account key is separately recovered.",
        })
    if ttype == "TGT" and not is_machine:
        techniques.append({
            "name": "Golden ticket",
            "note": "not derivable from this ticket — requires the krbtgt account key (e.g. DCSync as Domain Admin).",
        })
    if "ok-as-delegate" in flags or "forwarded" in flags:
        techniques.append({
            "name": "Delegation",
            "note": "a delegation-related flag is set; check constrained/unconstrained delegation on this account.",
        })

    usage = _ticket_usage(ttype, p["service_class"], target, user, filename)

    now = datetime.now(timezone.utc)
    return {
        "type": ttype, "type_name": type_name, "type_desc": type_desc,
        "service": p["service"], "service_class": p["service_class"],
        "service_use": service_use, "target": target,
        "principal": user, "realm": p["domain"], "is_machine": is_machine, "session": session_label,
        "flags": flags, "access": access, "techniques": techniques,
        "usage": usage,
        "start": p["start"], "end": p["end"], "renew_till": p["renew_till"], "etype": p["etype"],
        "expired": bool(p["end"] and p["end"] < now),
        "renewable": bool(p["renew_till"] and p["renew_till"] > now and "renewable" in flags),
        "from_content": p["from_content"],
    }


def _host_name_set(host: Host) -> set[str]:
    """Names this host answers to, lowercased: hostname, its short form, and IP."""
    names: set[str] = set()
    if host.hostname:
        hn = host.hostname.lower()
        names.add(hn)
        names.add(hn.split(".", 1)[0])
    if host.ip:
        names.add(host.ip.lower())
    return names


def _ticket_valid_for_host(analysis: dict, host: Host) -> bool:
    """Is this ticket valid against this host?

    A service ticket (TGS) is valid for its one target host, matched on the SPN's
    host part. A TGT is valid across its whole realm, so it attaches to every host
    recorded in that domain.
    """
    ttype = analysis["type"]
    target = (analysis.get("target") or "").lower()
    if ttype == "TGS" and target:
        names = _host_name_set(host)
        return target in names or target.split(".", 1)[0] in names
    if ttype == "TGT" and target and host.domain:
        dom = host.domain.lower()
        return dom == target or target.startswith(dom + ".") or target.split(".", 1)[0] == dom
    return False


def _tickets_for_host(session: Session, host: Host) -> list[dict]:
    """Ticket credentials in the engagement that are valid against `host`.

    Computed from the ticket's SPN/realm — no HostCredential links are created,
    so the spray-coverage view is never told these were 'tried'.
    """
    tickets = session.exec(
        select(Credential).where(
            Credential.engagement_id == host.engagement_id,
            Credential.ticket_filename.is_not(None),
        )
    ).all()
    rows = [
        {"c": c, "analysis": a}
        for c in tickets
        if _ticket_valid_for_host((a := _analyze_ticket(c.ticket_filename, _ticket_bytes(c))), host)
    ]
    # Broadest first (TGT), then by principal.
    rows.sort(key=lambda r: (r["analysis"]["type"] != "TGT", r["analysis"]["principal"]))
    return rows


# Secret types whose value is an NT/NTLM/LM hash usable with `nxc -H` (pass-the-hash).
_HASH_SECRET_TYPES = {SecretType.ntlm, SecretType.nt_hash, SecretType.lm_hash}
# Secret types whose value is a plaintext password usable with `nxc -p`.
_PASSWORD_SECRET_TYPES = {SecretType.password, SecretType.other}

# kind -> (download filename, short "what it feeds" label used in the UI).
_NXC_LISTS = {
    "usernames": ("users.txt", "usernames (-u)"),
    "passwords": ("passwords.txt", "passwords (-p)"),
    "hashes": ("nt_hashes.txt", "NT hashes (-H)"),
}


def _decrypt_or_none(ciphertext: Optional[str]) -> Optional[str]:
    if not ciphertext:
        return None
    try:
        return decrypt_secret(ciphertext)
    except ValueError:
        return None


def _looks_like_hex_blob(value: str | None) -> bool:
    """True for a secret stored as raw password bytes in hex.

    A machine / gMSA account's Kerberos password is random binary that mimikatz
    (and this importer) keep as hex — it is not a plaintext you can log in with.
    It is long and all-hex, which sets it apart from a 32-char NT/LM hash (the
    thing you actually paste into nxc -H) or a DCC2 string (has $/# separators).
    """
    return bool(value) and len(value) > 32 and all(c in "0123456789abcdefABCDEF" for c in value)


def _decoded_hex_password(value: str) -> Optional[str]:
    """Decode a raw-hex Kerberos password to plaintext, but only when the result
    is genuinely usable as a -p wordlist entry.

    The hex is the password's raw UTF-16LE bytes. It is worth writing as a real
    password only if it decodes to valid text with no control, newline or NUL
    characters — so it survives a UTF-8 text file (the wordlist format) and nxc
    re-encoding it to UTF-16LE to compute the NT key. A machine / gMSA account's
    random binary password is (almost) never valid text — mimikatz prints it as
    hex for exactly that reason — so this returns None, and the account is left
    to be used by its NT hash with -H instead.
    """
    if len(value) % 4:  # UTF-16 needs an even number of 16-bit units
        return None
    try:
        text = bytes.fromhex(value).decode("utf-16-le")
    except (ValueError, UnicodeDecodeError):
        return None
    if not text or any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in text):
        return None
    try:
        text.encode("utf-8")  # must be writable as a normal text-file line
    except UnicodeEncodeError:
        return None
    return text


def _sprayable_password(value: Optional[str]) -> Optional[str]:
    """The -p plaintext for a stored secret value: the value itself, or the
    decoded plaintext when it is a raw-hex password that decodes to clean text.
    None when nothing is sprayable (an undecodable binary machine-account
    password — that account is used by its NT hash with -H instead)."""
    if value is None:
        return None
    return _decoded_hex_password(value) if _looks_like_hex_blob(value) else value


def _nxc_pairs(creds: list[Credential]) -> dict[str, list[tuple[str, str]]]:
    """Build aligned (username, secret) pairs for NetExec's --no-bruteforce.

    Unlike the sprayable wordlists, these keep each known credential's username
    and secret together so `nxc -u users.txt -p passwords.txt --no-bruteforce`
    (or `-H nt_hashes.txt`) tests line i of one file against line i of the
    other: the real pairs only, not every combination.

      passwords -> (username, plaintext) for every account with a plaintext
                   secret or a cracked plaintext
      hashes    -> (username, NT/NTLM/LM hash) for every account with a hash

    A cracked plaintext becomes a password pair whatever the stored secret's
    type, so a cracked NT hash yields both a hash pair and a password pair.
    Each list is de-duplicated on the whole (username, secret) pair, so the
    same account can appear more than once with different secrets.

    A Kerberos password kept as raw hex is decoded to a -p pair only when it is
    clean text (see _decoded_hex_password). A machine / gMSA account's random
    binary password cannot be — so it is not sprayed as -p (which would only burn
    failed logons) and instead appears in the hash pairs via its NT hash, which
    is its usable -H secret.
    """
    passwords: list[tuple[str, str]] = []
    hashes: list[tuple[str, str]] = []
    seen_pw: set[tuple[str, str]] = set()
    seen_hash: set[tuple[str, str]] = set()

    def _add(bucket: list, seen: set, user: str, value: Optional[str]) -> None:
        if not value:
            return
        pair = (user, value)
        if pair not in seen:
            seen.add(pair)
            bucket.append(pair)

    def _add_pw(user: str, value: Optional[str]) -> None:
        # Raw-hex Kerberos passwords are decoded to plaintext when they are clean
        # text, else dropped from -p (the account is used by its NT hash).
        _add(passwords, seen_pw, user, _sprayable_password(value))

    for c in creds:
        uname = (c.username or "").strip()
        if not uname or uname == "(unknown)":
            continue
        secret = _decrypt_or_none(c.secret_encrypted)
        if secret and c.secret_type in _HASH_SECRET_TYPES:
            h = secret.strip().lower()
            _add(hashes, seen_hash, uname, h)
            # An all-31d6 NT hash is a blank password: also emit a user:'' pair so
            # --no-bruteforce tests the empty password, not just pass-the-hash.
            if h == EMPTY_NT and (uname, "") not in seen_pw:
                seen_pw.add((uname, ""))
                passwords.append((uname, ""))
        elif c.secret_type in _PASSWORD_SECRET_TYPES:
            _add_pw(uname, secret)
        _add_pw(uname, _decrypt_or_none(c.cracked_encrypted))

    passwords.sort(key=lambda p: (p[0].lower(), p[1].lower()))
    hashes.sort(key=lambda p: (p[0].lower(), p[1]))
    return {"passwords": passwords, "hashes": hashes}


def _nxc_wordlists(creds: list[Credential]) -> dict[str, list[str]]:
    """Build de-duplicated NetExec wordlists from an engagement's credentials.

    Returns three one-value-per-line lists, each ready to feed straight into nxc:

      usernames -> every distinct account (bare sAMAccountName, no domain), for -u
      passwords -> plaintext secrets plus any cracked plaintext, for -p
      hashes    -> NT / NTLM / LM hashes (lowercased), for -H pass-the-hash

    Kerberos tickets and SSH keys are left out: neither is sprayable with -p/-H
    (tickets download separately, SSH keys aren't a NetExec input). A cracked
    plaintext is treated as a password whatever the stored secret's type, so a
    cracked NT hash contributes both its hash and the recovered password.

    A Kerberos password kept as raw hex is decoded to a -p plaintext only when
    it is clean text (see _decoded_hex_password). A machine / gMSA account's
    random binary password cannot be, so it is left out of the -p list; its NT
    hash still goes to the -H list, which is its usable secret.
    """
    users: dict[str, str] = {}      # lowercased name -> first-seen casing
    passwords: list[str] = []
    hashes: list[str] = []
    seen_pw: set[str] = set()
    seen_hash: set[str] = set()

    def _add_password(value: Optional[str]) -> None:
        if value and value not in seen_pw:
            seen_pw.add(value)
            passwords.append(value)

    for c in creds:
        uname = (c.username or "").strip()
        if uname and uname != "(unknown)":
            users.setdefault(uname.lower(), uname)
        secret = _decrypt_or_none(c.secret_encrypted)
        if secret and c.secret_type in _HASH_SECRET_TYPES:
            h = secret.strip().lower()
            if h and h not in seen_hash:
                seen_hash.add(h)
                hashes.append(h)
            # An all-31d6 NT hash is a blank password: also spray it with -p ''
            # (the empty line). _add_password skips "" as falsy, so add it here.
            if h == EMPTY_NT and "" not in seen_pw:
                seen_pw.add("")
                passwords.append("")
        elif c.secret_type in _PASSWORD_SECRET_TYPES:
            _add_password(_sprayable_password(secret))
        _add_password(_sprayable_password(_decrypt_or_none(c.cracked_encrypted)))

    return {
        "usernames": sorted(users.values(), key=str.lower),
        "passwords": sorted(passwords, key=str.lower),
        "hashes": sorted(hashes),
    }


@app.get("/credentials/download/{kind}")
def download_credential_list(
    kind: str, request: Request, session: Session = Depends(get_session)
):
    """Download the engagement's credentials as an nxc-ready wordlist.

    kind = usernames | passwords | hashes. Each is a plain, de-duplicated,
    one-per-line text file to point nxc's -u / -p / -H straight at.
    """
    active = _active_engagement(request, session)
    if not active or kind not in _NXC_LISTS:
        return RedirectResponse("/credentials", status_code=303)
    creds = session.exec(
        select(Credential).where(Credential.engagement_id == active.id)
    ).all()
    lines = _nxc_wordlists(creds)[kind]
    body = "\n".join(lines) + ("\n" if lines else "")
    filename = _NXC_LISTS[kind][0]
    return Response(
        content=body,
        media_type="text/plain",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# kind -> (zip filename, secret filename, "what it feeds" label for the UI).
# The username file is always users.txt so the two line up for --no-bruteforce.
_NXC_PAIRS = {
    "passwords": ("matching_passwords.zip", "passwords.txt", "user:password pairs"),
    "hashes": ("matching_nt_hashes.zip", "nt_hashes.txt", "user:hash pairs"),
}


@app.get("/credentials/download/pairs/{kind}")
def download_credential_pairs(
    kind: str, request: Request, session: Session = Depends(get_session)
):
    """Download aligned user + secret lists as a zip, for nxc --no-bruteforce.

    kind = passwords | hashes. The zip holds users.txt plus passwords.txt (or
    nt_hashes.txt), one entry per line and lined up row-for-row, so
    `nxc smb <target> -u users.txt -p passwords.txt --no-bruteforce` tests each
    known pair instead of spraying every combination.
    """
    active = _active_engagement(request, session)
    if not active or kind not in _NXC_PAIRS:
        return RedirectResponse("/credentials", status_code=303)
    creds = session.exec(
        select(Credential).where(Credential.engagement_id == active.id)
    ).all()
    pairs = _nxc_pairs(creds)[kind]
    zip_name, secret_name, _ = _NXC_PAIRS[kind]
    users_body = "".join(f"{u}\n" for u, _ in pairs)
    secret_body = "".join(f"{s}\n" for _, s in pairs)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("users.txt", users_body)
        zf.writestr(secret_name, secret_body)
    return Response(
        content=buf.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{zip_name}"'},
    )


@app.get("/credentials", response_class=HTMLResponse)
def credentials_page(request: Request, session: Session = Depends(get_session)):
    active = _active_engagement(request, session)
    rows = []
    nxc_counts = {"usernames": 0, "passwords": 0, "hashes": 0}
    pair_counts = {"passwords": 0, "hashes": 0}
    if active:
        creds = session.exec(
            select(Credential).where(Credential.engagement_id == active.id)
        ).all()
        nxc_counts = {k: len(v) for k, v in _nxc_wordlists(creds).items()}
        pair_counts = {k: len(v) for k, v in _nxc_pairs(creds).items()}
        for c in creds:
            try:
                secret = decrypt_secret(c.secret_encrypted)
            except ValueError:
                secret = "<decrypt error>"
            cracked = ""
            if c.cracked_encrypted:
                try:
                    cracked = decrypt_secret(c.cracked_encrypted)
                except ValueError:
                    cracked = "<decrypt error>"
            # Protocols this credential has been used over, from its host links.
            protos = sorted({hc.proto for hc in c.host_credentials if hc.proto})
            blank_pw = (
                (secret or "").lower() == EMPTY_NT
                and c.secret_type in _HASH_SECRET_TYPES
            )
            rows.append(
                {"c": c, "secret": secret, "cracked": cracked,
                 "protos": ", ".join(protos) or "—",
                 "blank_pw": blank_pw,
                 "secret_is_hex": _looks_like_hex_blob(secret),
                 "cracked_is_hex": _looks_like_hex_blob(cracked),
                 "is_ticket": bool(c.ticket_filename),
                 "analysis": _analyze_ticket(c.ticket_filename, _ticket_bytes(c)) if c.ticket_filename else None}
            )
    return templates.TemplateResponse(
        request,
        "credentials.html",
        _ctx(request, session, rows=rows, secret_types=list(SecretType),
             nxc_counts=nxc_counts, pair_counts=pair_counts),
    )


@app.post("/credentials")
def add_credential(
    request: Request,
    username: str = Form(...),
    secret: str = Form(...),
    cracked: str = Form(""),
    domain: str = Form(""),
    secret_type: str = Form("password"),
    notes: str = Form(""),
    session: Session = Depends(get_session),
):
    active = _active_engagement(request, session)
    if active and username.strip() and secret:
        session.add(
            Credential(
                engagement_id=active.id,
                domain=domain or None,
                username=username.strip(),
                secret_encrypted=encrypt_secret(secret),
                cracked_encrypted=encrypt_secret(cracked) if cracked else None,
                secret_type=SecretType(secret_type),
                notes=notes or None,
            )
        )
        session.commit()
    return RedirectResponse("/credentials", status_code=303)


@app.post("/credentials/tickets")
async def upload_tickets(
    request: Request,
    files: list[UploadFile] = File(...),
    session: Session = Depends(get_session),
):
    """Store mimikatz `.kirbi` ticket exports as Kerberos credentials.

    Each ticket's raw bytes are base64-encoded and encrypted into the usual
    secret field, so it re-downloads byte-for-byte for use with Rubeus /
    impacket. The client, realm and service are read from the ticket itself,
    falling back to the filename. Re-uploading the same filename doesn't add a
    second row, so pointing this at a whole export folder twice is harmless; it
    does fill in a row an older version stored as "(unknown)".
    """
    active = _active_engagement(request, session)
    if active:
        existing = {
            c.ticket_filename: c
            for c in session.exec(
                select(Credential).where(
                    Credential.engagement_id == active.id,
                    Credential.ticket_filename.is_not(None),
                )
            ).all()
        }
        for f in files:
            name = (f.filename or "").strip()
            if not name or not name.lower().endswith(".kirbi"):
                continue
            known = existing.get(name)
            if known is not None and known.username != "(unknown)":
                continue
            data = await f.read()
            if not data:
                continue
            info = _parse_kirbi_name(name, data)
            kind = "TGT" if info["is_tgt"] else ("service ticket" if info["service"] else "ticket")
            svc = info["service"]
            note = f"mimikatz {kind}" + (f" · {svc}" if svc else "")
            if known is not None:
                # Stored before tickets were read by content; fill in what it is.
                if info["username"]:
                    known.username = info["username"]
                    known.domain = known.domain or info["domain"]
                    if not known.notes or known.notes.startswith("mimikatz "):
                        known.notes = note
                    session.add(known)
                continue
            cred = Credential(
                engagement_id=active.id,
                domain=info["domain"],
                username=info["username"] or "(unknown)",
                secret_encrypted=encrypt_secret(base64.b64encode(data).decode()),
                secret_type=SecretType.kerberos,
                source=CredentialSource.dump,
                ticket_filename=name,
                notes=note,
            )
            session.add(cred)
            existing[name] = cred
        session.commit()
    return RedirectResponse("/credentials", status_code=303)


@app.get("/credentials/{cred_id}/ticket")
def download_ticket(cred_id: int, session: Session = Depends(get_session)):
    """Return the stored `.kirbi` ticket, decoded back to its original bytes."""
    cred = session.get(Credential, cred_id)
    if not cred or not cred.ticket_filename:
        return RedirectResponse("/credentials", status_code=303)
    try:
        # decrypt_secret raises ValueError on a bad key; b64decode raises
        # binascii.Error (a ValueError subclass) on a non-base64 payload.
        data = base64.b64decode(decrypt_secret(cred.secret_encrypted), validate=True)
    except ValueError:
        return RedirectResponse("/credentials", status_code=303)
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{cred.ticket_filename}"'
        },
    )


@app.post("/credentials/{cred_id}/edit")
def edit_credential(
    cred_id: int,
    username: str = Form(...),
    secret: str = Form(""),
    cracked: str = Form(""),
    domain: str = Form(""),
    secret_type: str = Form("password"),
    notes: str = Form(""),
    session: Session = Depends(get_session),
):
    cred = session.get(Credential, cred_id)
    if cred:
        cred.domain = domain or None
        cred.username = username.strip()
        cred.secret_type = SecretType(secret_type)
        cred.notes = notes or None
        if secret:  # blank leaves the stored secret unchanged
            cred.secret_encrypted = encrypt_secret(secret)
        # The cracked field is shown in full in the edit form, so take it as
        # given: a value sets it, blank clears it.
        cred.cracked_encrypted = encrypt_secret(cracked) if cracked else None
        session.add(cred)
        session.commit()
    return RedirectResponse("/credentials", status_code=303)


@app.post("/credentials/{cred_id}/delete")
def delete_credential(cred_id: int, session: Session = Depends(get_session)):
    cred = session.get(Credential, cred_id)
    if cred:
        session.delete(cred)
        session.commit()
    return RedirectResponse("/credentials", status_code=303)


# Rank access levels so a merge keeps the strongest result on each host.
_ACCESS_RANK = {
    AccessLevel.none: 0,
    AccessLevel.user: 1,
    AccessLevel.admin: 2,
    AccessLevel.domain_admin: 3,
}


@app.post("/credentials/{cred_id}/merge")
def merge_credential(
    cred_id: int, target: str = Form(""), session: Session = Depends(get_session)
):
    """Fold `cred_id` (the duplicate) into `target`, then delete it.

    Each of the source's host results moves onto the target. Where the target
    already has a result for the same host+protocol, the two are combined,
    keeping the stronger access level and any proven flag, so nothing is lost.
    """
    source = session.get(Credential, cred_id)
    tgt_id = int(target) if target.strip().isdigit() else None
    if source and tgt_id and tgt_id != cred_id:
        dest = session.get(Credential, tgt_id)
        if dest and dest.engagement_id == source.engagement_id:
            dest_links = {(l.host_id, l.proto): l for l in dest.host_credentials}
            for link in list(source.host_credentials):
                key = (link.host_id, link.proto)
                existing = dest_links.get(key)
                if existing is None:
                    # Move the link across the ORM relationship (not just the FK)
                    # so deleting the source doesn't cascade-delete it.
                    source.host_credentials.remove(link)
                    dest.host_credentials.append(link)
                    dest_links[key] = link
                else:
                    if _ACCESS_RANK.get(link.access_level, 0) > _ACCESS_RANK.get(
                        existing.access_level, 0
                    ):
                        existing.access_level = link.access_level
                    existing.proven = existing.proven or link.proven
                    session.add(existing)
                    # duplicate link stays on the source and is removed with it
            # Keep a cracked password from the source if the kept one lacks it.
            if not dest.cracked_encrypted and source.cracked_encrypted:
                dest.cracked_encrypted = source.cracked_encrypted
                session.add(dest)
            session.delete(source)
            session.commit()
    return RedirectResponse("/credentials", status_code=303)


@app.get("/coverage", response_class=HTMLResponse)
def coverage_page(request: Request, session: Session = Depends(get_session)):
    from .coverage import build_coverage

    active = _active_engagement(request, session)
    cov = build_coverage(session, active.id) if active else None
    return templates.TemplateResponse(
        request, "coverage.html", _ctx(request, session, cov=cov)
    )


@app.get("/topology", response_class=HTMLResponse)
def topology_page(request: Request, session: Session = Depends(get_session)):
    from .topology import build_topology

    active = _active_engagement(request, session)
    topo = build_topology(session, active.id) if active else None
    return templates.TemplateResponse(
        request, "topology.html", _ctx(request, session, topo=topo)
    )


@app.get("/topology/data")
def topology_data(request: Request, session: Session = Depends(get_session)):
    from fastapi.responses import JSONResponse

    from .topology import build_topology, graph_payload

    active = _active_engagement(request, session)
    if not active:
        return JSONResponse({"elements": [], "max_depth": 0})
    topo = build_topology(session, active.id)
    # Count the Kerberos tickets valid against each mapped host (analysed once).
    tickets = session.exec(
        select(Credential).where(
            Credential.engagement_id == active.id,
            Credential.ticket_filename.is_not(None),
        )
    ).all()
    analyses = [_analyze_ticket(t.ticket_filename, _ticket_bytes(t)) for t in tickets]
    ticket_counts = {
        hid: sum(1 for a in analyses if _ticket_valid_for_host(a, node.host))
        for hid, node in topo.nodes.items()
    }
    return JSONResponse(graph_payload(topo, ticket_counts))


@app.post("/credentials/{cred_id}/validate")
def toggle_validated(cred_id: int, session: Session = Depends(get_session)):
    cred = session.get(Credential, cred_id)
    if cred:
        cred.validated = not cred.validated
        session.add(cred)
        session.commit()
    return RedirectResponse("/credentials", status_code=303)


# --------------------------------------------------------------------------- #
# BloodHound — object-control findings inverted from a SharpHound collection
# --------------------------------------------------------------------------- #
# Rights that, held over a group, let the holder add a member (themselves too).
# Kept in sync with parsers/bloodhound.py; duplicated here only for the hint
# text, not for classification (the stored `category` already decides that).
def _acl_split(session: Session, engagement_id: int, scope: str):
    """Return (add_to_group, edit_object) AclFinding view-rows for an engagement.

    ``scope == "all"`` includes findings whose holder is a built-in tier-0 admin
    group (Domain Admins, Administrators, …); any other scope returns only the
    notable findings — the ones a non-privileged principal holds, which are the
    actual misconfigurations.
    """
    stmt = select(AclFinding).where(AclFinding.engagement_id == engagement_id)
    if scope != "all":
        stmt = stmt.where(AclFinding.default_privileged.is_(False))
    findings = session.exec(
        stmt.order_by(
            AclFinding.target_name,
            AclFinding.principal_name,
            AclFinding.right,
        )
    ).all()

    def shape(f: AclFinding) -> dict:
        return {
            "f": f,
            "users": [u for u in (f.effective_users or "").split("\n") if u],
        }

    add_to_group = [shape(f) for f in findings if f.category == "add_to_group"]
    edit_object = [shape(f) for f in findings if f.category == "edit_object"]
    return add_to_group, edit_object


def _acl_users(session: Session, engagement_id: int, category: str) -> list[str]:
    """Distinct non-privileged user accounts that a notable finding in
    ``category`` ultimately empowers — the direct answer to "which users can
    add themselves to a group / edit other objects"."""
    rows = session.exec(
        select(AclFinding).where(
            AclFinding.engagement_id == engagement_id,
            AclFinding.category == category,
            AclFinding.default_privileged.is_(False),
        )
    ).all()
    users: set[str] = set()
    for f in rows:
        users.update(u for u in (f.effective_users or "").split("\n") if u)
    return sorted(users)


def _render_bloodhound(
    request: Request, session: Session, status_code: int = 200, **extra
):
    active = _active_engagement(request, session)
    scope = request.query_params.get("scope", "notable")
    show_all = scope == "all"

    add_to_group: list[dict] = []
    edit_object: list[dict] = []
    users_add: list[str] = []
    users_edit: list[str] = []
    total = notable = 0
    meta = None

    if active:
        add_to_group, edit_object = _acl_split(session, active.id, scope)
        users_add = _acl_users(session, active.id, "add_to_group")
        users_edit = _acl_users(session, active.id, "edit_object")
        all_findings = session.exec(
            select(AclFinding).where(AclFinding.engagement_id == active.id)
        ).all()
        total = len(all_findings)
        notable = sum(1 for f in all_findings if not f.default_privileged)
        if all_findings:
            meta = {
                "domain": all_findings[0].domain,
                "source_file": all_findings[0].source_file,
            }

    return templates.TemplateResponse(
        request,
        "bloodhound.html",
        _ctx(
            request,
            session,
            add_to_group=add_to_group,
            edit_object=edit_object,
            users_add=users_add,
            users_edit=users_edit,
            total=total,
            notable=notable,
            hidden=total - notable,
            show_all=show_all,
            meta=meta,
            **extra,
        ),
        status_code=status_code,
        headers={"Cache-Control": "no-store"},
    )


@app.get("/bloodhound", response_class=HTMLResponse)
def bloodhound_page(request: Request, session: Session = Depends(get_session)):
    notice = None
    q = request.query_params
    if "imported" in q:
        notice = (
            f"Imported {q.get('imported', '0')} control edge(s) from the "
            f"collection — {q.get('notable', '0')} held by non-privileged "
            f"principals."
        )
    elif "cleared" in q:
        notice = "Cleared the engagement's BloodHound findings."
    return _render_bloodhound(request, session, notice=notice)


@app.post("/bloodhound/upload")
async def upload_bloodhound(
    request: Request,
    files: list[UploadFile] = File(...),
    session: Session = Depends(get_session),
):
    """Import one or more SharpHound collection zips (or a single JSON export).

    The collection is a point-in-time snapshot, so each import replaces the
    engagement's existing findings rather than accumulating.
    """
    active = _active_engagement(request, session)
    imported = notable = 0
    domain = None
    errors: list[str] = []
    if active:
        for f in files:
            if not f.filename:
                continue
            try:
                data = await f.read()
                t, n, dom = import_bloodhound(session, active.id, data, f.filename)
                imported += t
                notable += n
                domain = dom or domain
            except Exception as exc:  # noqa: BLE001 - surface parse errors in the UI
                session.rollback()
                errors.append(f"{f.filename}: {exc}")

    if errors:
        return _render_bloodhound(
            request,
            session,
            error="Some files failed to import — " + "; ".join(errors),
            status_code=422,
        )
    return RedirectResponse(
        f"/bloodhound?imported={imported}&notable={notable}",
        status_code=303,
    )


@app.post("/bloodhound/clear")
def clear_bloodhound(request: Request, session: Session = Depends(get_session)):
    """Drop every ACL finding in the active engagement (e.g. a bad import)."""
    active = _active_engagement(request, session)
    if active:
        for f in session.exec(
            select(AclFinding).where(AclFinding.engagement_id == active.id)
        ).all():
            session.delete(f)
        session.commit()
    return RedirectResponse("/bloodhound?cleared=1", status_code=303)


# --------------------------------------------------------------------------- #
# Findings
# --------------------------------------------------------------------------- #
_SEVERITY_ORDER = {
    Severity.critical: 0,
    Severity.high: 1,
    Severity.medium: 2,
    Severity.low: 3,
    Severity.info: 4,
}


def _findings_for(session: Session, engagement_id: int) -> list[Finding]:
    rows = session.exec(
        select(Finding).where(Finding.engagement_id == engagement_id)
    ).all()
    return sorted(rows, key=lambda f: (_SEVERITY_ORDER.get(f.severity, 9), f.created_at))


@app.get("/findings", response_class=HTMLResponse)
def findings_page(request: Request, session: Session = Depends(get_session)):
    active = _active_engagement(request, session)
    findings, hosts = [], []
    if active:
        findings = _findings_for(session, active.id)
        hosts = session.exec(
            select(Host).where(Host.engagement_id == active.id).order_by(Host.ip)
        ).all()
    host_names = {h.id: (h.hostname or h.ip) for h in hosts}
    return templates.TemplateResponse(
        request,
        "findings.html",
        _ctx(
            request,
            session,
            findings=findings,
            hosts=hosts,
            host_names=host_names,
            severities=list(Severity),
        ),
    )


@app.post("/findings")
def add_finding(
    request: Request,
    title: str = Form(...),
    severity: str = Form("medium"),
    host_id: str = Form(""),
    description: str = Form(""),
    steps: str = Form(""),
    session: Session = Depends(get_session),
):
    active = _active_engagement(request, session)
    if active and title.strip():
        try:
            sev = Severity(severity)
        except ValueError:
            sev = Severity.medium
        session.add(
            Finding(
                engagement_id=active.id,
                host_id=int(host_id) if host_id.strip().isdigit() else None,
                title=title.strip(),
                severity=sev,
                description=description or None,
                steps=steps or None,
            )
        )
        session.commit()
    return RedirectResponse("/findings", status_code=303)


@app.post("/findings/{finding_id}/edit")
def edit_finding(
    finding_id: int,
    title: str = Form(...),
    severity: str = Form("medium"),
    host_id: str = Form(""),
    description: str = Form(""),
    steps: str = Form(""),
    session: Session = Depends(get_session),
):
    finding = session.get(Finding, finding_id)
    if finding and title.strip():
        try:
            finding.severity = Severity(severity)
        except ValueError:
            pass
        finding.title = title.strip()
        finding.host_id = int(host_id) if host_id.strip().isdigit() else None
        finding.description = description or None
        finding.steps = steps or None
        session.add(finding)
        session.commit()
    return RedirectResponse("/findings", status_code=303)


@app.post("/findings/{finding_id}/delete")
def delete_finding(finding_id: int, session: Session = Depends(get_session)):
    finding = session.get(Finding, finding_id)
    if finding:
        session.delete(finding)
        session.commit()
    return RedirectResponse("/findings", status_code=303)


# --------------------------------------------------------------------------- #
# Scan imports
# --------------------------------------------------------------------------- #
@app.get("/scans", response_class=HTMLResponse)
def scans_page(request: Request, session: Session = Depends(get_session)):
    active = _active_engagement(request, session)
    scans = []
    hosts = []
    if active:
        scans = session.exec(
            select(ScanImport)
            .where(ScanImport.engagement_id == active.id)
            .order_by(ScanImport.imported_at.desc())
        ).all()
        hosts = session.exec(
            select(Host).where(Host.engagement_id == active.id).order_by(Host.ip)
        ).all()
    host_names = {h.id: (h.hostname or h.ip) for h in hosts}
    return templates.TemplateResponse(
        request,
        "scans.html",
        _ctx(request, session, scans=scans, hosts=hosts, host_names=host_names),
    )


@app.post("/scans/{tool}")
async def upload_scan(
    tool: str,
    request: Request,
    files: list[UploadFile] = File(...),
    vantage: str = Form(""),
    add_peers: str = Form(""),
    target_url: str = Form(""),
    domain: str = Form(""),
    session: Session = Depends(get_session),
):
    active = _active_engagement(request, session)
    errors: list[str] = []
    importers = {
        "nmap": import_nmap,
        "nxc": import_nxc,
        "mimikatz": import_mimikatz,
        # NTDS: the vantage is the DC dumped from; its domain (or the typed one)
        # is stamped on the bare account names the dump carries.
        "ntds": lambda s, e, raw, name, host_id: import_ntds(s, e, raw, name, host_id, domain),
        # NetExec SAM/LSA secret dumps: the vantage is the box they were taken on.
        "nxc_secrets": import_nxc_secrets,
        "linpeas": import_linpeas,
        "winpeas": import_winpeas,
        "netstat": lambda s, e, raw, name, host_id: import_netstat(s, e, raw, name, host_id, bool(add_peers)),
        "gobuster": lambda s, e, raw, name, host_id: import_gobuster(s, e, raw, name, host_id, target_url),
    }
    if active and tool in importers:
        eng_id = active.id
        # For mimikatz / ntds / netstat this is the host the output was taken on, not a pivot.
        vantage_id = int(vantage) if vantage.strip().isdigit() else None
        importer = importers[tool]
        # Import each file on its own so one bad scan doesn't abort the batch.
        for f in files:
            if not f.filename:
                continue
            try:
                raw = decode_text(await f.read())  # UTF-16 from PowerShell redirects too
                importer(session, eng_id, raw, f.filename, vantage_id)
            except Exception as exc:  # noqa: BLE001 - show parse errors in the UI
                session.rollback()
                errors.append(f"{f.filename}: {exc}")

    if errors:
        scans, hosts = [], []
        if active:
            scans = session.exec(
                select(ScanImport)
                .where(ScanImport.engagement_id == active.id)
                .order_by(ScanImport.imported_at.desc())
            ).all()
            hosts = session.exec(
                select(Host).where(Host.engagement_id == active.id).order_by(Host.ip)
            ).all()
        return templates.TemplateResponse(
            request,
            "scans.html",
            _ctx(
                request, session, scans=scans, hosts=hosts,
                host_names={h.id: (h.hostname or h.ip) for h in hosts},
                error="Some files failed to import — " + "; ".join(errors),
            ),
            status_code=422,
        )
    return RedirectResponse("/scans", status_code=303)


@app.post("/scans/{scan_id}/vantage")
def update_scan_vantage(
    scan_id: int, vantage: str = Form(""), session: Session = Depends(get_session)
):
    """Correct the 'scanned from' host of an already-imported scan.

    Re-points the reach edges this scan created at the new vantage, so the
    topology stays consistent without re-importing.
    """
    scan = session.get(ScanImport, scan_id)
    if not scan:
        return RedirectResponse("/scans", status_code=303)
    new_vantage = int(vantage) if vantage.strip().isdigit() else None
    scan.vantage_host_id = new_vantage
    session.add(scan)

    edges = session.exec(
        select(Reachability).where(Reachability.discovered_by_scan_id == scan_id)
    ).all()
    for e in edges:
        if e.host_id == new_vantage:
            session.delete(e)  # a host can't be reached via itself
            continue
        dup = session.exec(
            select(Reachability).where(
                Reachability.engagement_id == e.engagement_id,
                Reachability.host_id == e.host_id,
                Reachability.via_host_id == new_vantage,
                Reachability.id != e.id,
            )
        ).first()
        if dup:
            session.delete(e)  # an equivalent path already exists
            continue
        if new_vantage is None:
            e.method = ReachMethod.direct
        elif e.method == ReachMethod.direct:
            e.method = ReachMethod.other
        e.via_host_id = new_vantage
        session.add(e)
    session.commit()
    return RedirectResponse("/scans", status_code=303)


@app.post("/scans/{scan_id}/delete")
def delete_scan(scan_id: int, session: Session = Depends(get_session)):
    """Remove an import record: the raw upload, its summary, and its vantage.

    Hosts, ports, and credentials the scan merged in are shared with every other
    import that touched the same IPs, so they are kept. The reach edges it
    recorded are kept too (the hosts still exist, and the edges may have been
    edited by hand since); they just lose their link to this import. Unwanted
    paths can be removed one at a time from the host page.
    """
    scan = session.get(ScanImport, scan_id)
    if scan:
        edges = session.exec(
            select(Reachability).where(Reachability.discovered_by_scan_id == scan_id)
        ).all()
        for e in edges:
            e.discovered_by_scan_id = None
            session.add(e)
        session.delete(scan)
        session.commit()
    return RedirectResponse("/scans", status_code=303)


# --------------------------------------------------------------------------- #
# Info
# --------------------------------------------------------------------------- #
@app.get("/info", response_class=HTMLResponse)
def info_page(request: Request, session: Session = Depends(get_session)):
    from importlib.metadata import PackageNotFoundError
    from importlib.metadata import version as pkg_version

    from .config import get_config
    from .known_exploits import _SEV_ORDER, EXPLOITS

    try:
        version = pkg_version("engagement-manager")
    except PackageNotFoundError:
        version = "dev"
    cfg = get_config()
    # Apache httpd path-traversal / RCE exploits, straight from the same catalog
    # the host pages match detected versions against, so this stays in step.
    traversal_or_rce = {"RCE", "Command injection", "File inclusion", "Directory traversal"}
    apache_exploits = sorted(
        (e for e in EXPLOITS if e.product == "Apache httpd" and e.kind in traversal_or_rce),
        key=lambda e: (_SEV_ORDER.get(e.severity, 9), e.affects),
    )
    openssh_exploits = sorted(
        (e for e in EXPLOITS if e.product == "OpenSSH"),
        key=lambda e: (_SEV_ORDER.get(e.severity, 9), e.affects),
    )
    return templates.TemplateResponse(
        request,
        "info.html",
        _ctx(
            request,
            session,
            version=version,
            data_dir=cfg.data_dir,
            db_path=cfg.db_path,
            key_path=cfg.key_path,
            apache_exploits=apache_exploits,
            openssh_exploits=openssh_exploits,
        ),
    )
