"""Command-line entry point.

    engagement-manager                 start the web UI and open a browser
    engagement-manager serve           start the web UI (no browser)
    engagement-manager engagements     list engagements
    engagement-manager import nmap FILE  --engagement NAME
    engagement-manager import nxc  FILE  --engagement NAME
    engagement-manager import mimikatz FILE --engagement NAME [--from HOST]   (HOST = box it was dumped on)
    engagement-manager import ntds     FILE --engagement NAME [--from HOST] [--domain DOMAIN]   (HOST = DC it was dumped on)
    engagement-manager import nxc_secrets FILE --engagement NAME [--from HOST]   (HOST = box the --sam/--lsa dump was taken on)
    engagement-manager import linpeas  FILE --engagement NAME [--from HOST]   (HOST = box it ran on)
    engagement-manager import winpeas  FILE --engagement NAME [--from HOST]   (HOST = box it ran on)
    engagement-manager import netstat  FILE --engagement NAME [--from HOST] [--add-peers]   (HOST = box it ran on)
    engagement-manager import gobuster FILE --engagement NAME [--url URL]   (URL needed for a -o results file)
    engagement-manager where           print data directory and db path

All data lives in a local SQLite file; nothing is sent anywhere.
"""
import argparse
import sys
import threading
import webbrowser

from sqlmodel import Session, select

from .config import get_config
from .database import engine, init_db
from .ingest import (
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
from .models import Engagement, Host


def _get_or_create_engagement(session: Session, name: str) -> Engagement:
    eng = session.exec(select(Engagement).where(Engagement.name == name)).first()
    if eng:
        return eng
    eng = Engagement(name=name)
    session.add(eng)
    session.commit()
    session.refresh(eng)
    return eng


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    url = f"http://{args.host}:{args.port}"
    print(f"Engagement Manager → {url}")
    print(f"Data directory: {get_config().data_dir}")
    if args.open:
        # Open the browser shortly after the server starts.
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    uvicorn.run("engagement_manager.app:app", host=args.host, port=args.port, log_level="info")
    return 0


def cmd_import(args: argparse.Namespace) -> int:
    init_db()
    try:
        with open(args.file, "rb") as fh:
            raw = decode_text(fh.read())  # UTF-16 from PowerShell redirects too
    except OSError as exc:
        print(f"error: cannot read {args.file}: {exc}", file=sys.stderr)
        return 1
    with Session(engine) as session:
        eng = _get_or_create_engagement(session, args.engagement)
        vantage_id = _resolve_vantage(session, eng.id, args.via)
        if args.via and vantage_id is None:
            print(
                f"error: no host '{args.via}' in engagement '{eng.name}' to pivot through",
                file=sys.stderr,
            )
            return 1
        if args.tool == "netstat":
            record = import_netstat(session, eng.id, raw, args.file, vantage_id, args.add_peers)
        elif args.tool == "gobuster":
            record = import_gobuster(session, eng.id, raw, args.file, vantage_id, args.url)
        elif args.tool == "ntds":
            record = import_ntds(session, eng.id, raw, args.file, vantage_id, args.domain)
        else:
            importer = {
                "nmap": import_nmap, "nxc": import_nxc,
                "mimikatz": import_mimikatz, "ntds": import_ntds,
                "nxc_secrets": import_nxc_secrets,
                "linpeas": import_linpeas, "winpeas": import_winpeas,
            }[args.tool]
            record = importer(session, eng.id, raw, args.file, vantage_id)
        via = f" (via host {vantage_id})" if vantage_id else ""
        print(f"[{args.tool}] engagement '{eng.name}'{via}: {record.summary}")
    return 0


def _resolve_vantage(session: Session, engagement_id: int, via: str | None) -> int | None:
    """Turn a --from value (host id or IP) into a host id within the engagement."""
    if not via:
        return None
    stmt = select(Host).where(Host.engagement_id == engagement_id)
    if via.isdigit():
        host = session.exec(stmt.where(Host.id == int(via))).first()
        if host:
            return host.id
    host = session.exec(stmt.where(Host.ip == via)).first()
    return host.id if host else None


def cmd_engagements(_: argparse.Namespace) -> int:
    init_db()
    with Session(engine) as session:
        rows = session.exec(select(Engagement).order_by(Engagement.created_at)).all()
        if not rows:
            print("(no engagements yet)")
            return 0
        for e in rows:
            client = f" — {e.client}" if e.client else ""
            print(f"  [{e.id}] {e.name}{client}  ({e.status.value})")
    return 0


def cmd_where(_: argparse.Namespace) -> int:
    cfg = get_config()
    print(f"data directory : {cfg.data_dir}")
    print(f"database       : {cfg.db_path}")
    print(f"encryption key : {cfg.key_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="engagement-manager", description=__doc__)
    sub = p.add_subparsers(dest="command")

    serve = sub.add_parser("serve", help="start the web UI")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--no-open", dest="open", action="store_false", help="do not open a browser")
    serve.set_defaults(func=cmd_serve, open=True)

    imp = sub.add_parser("import", help="import an nmap XML, nxc, mimikatz, ntds, nxc_secrets, linpeas, winpeas, netstat or gobuster output file")
    imp.add_argument("tool", choices=["nmap", "nxc", "mimikatz", "ntds", "nxc_secrets", "linpeas", "winpeas", "netstat", "gobuster"])
    imp.add_argument("--add-peers", action="store_true",
                     help="netstat: also add hosts it has connections with, as reachable through it")
    imp.add_argument("--url", default=None,
                     help="gobuster: the target URL, for a -o results file with no '[+] Url:' banner")
    imp.add_argument("--domain", default=None,
                     help="ntds: AD domain to stamp on the accounts (defaults to the --from DC's domain)")
    imp.add_argument("file")
    imp.add_argument("-e", "--engagement", required=True, help="engagement name (created if new)")
    imp.add_argument(
        "--from", dest="via", default=None,
        help="pivot host (IP or host id) this scan was run through; omit for the operator box",
    )
    imp.set_defaults(func=cmd_import)

    sub.add_parser("engagements", help="list engagements").set_defaults(func=cmd_engagements)
    sub.add_parser("where", help="show local data paths").set_defaults(func=cmd_where)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        # Bare `engagement-manager` → serve and open a browser.
        return cmd_serve(argparse.Namespace(host="127.0.0.1", port=8000, open=True))
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
