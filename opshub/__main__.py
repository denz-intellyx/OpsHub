"""Commands: check, scan, preview, run, dismiss, web, admin-link, reset-2fa."""
import argparse
import logging
import os
import smtplib
import sys
import time
from pathlib import Path

from . import engine, notify
from .config import ConfigError, load, with_settings
from .google import Google, GoogleError
from .store import Store

log = logging.getLogger("opshub")


def cycle(cfg, store, google, clock=time.time):
    failed = engine.scan(cfg, store, google, clock())
    now = clock()  # the first scan can take a while
    engine.evaluate(cfg, store, google, now, failed)
    for error in notify.warn(cfg, store, now):
        log.error(error)
    if notify.report_due(cfg, store, now):
        try:
            notify.send_report(cfg, store, now)
            log.info("daily report sent")
        except (OSError, smtplib.SMTPException) as e:
            log.error("daily report not sent, will retry: %s", e)


def run(cfg, store, google):
    heartbeat = Path(cfg.db_path).with_name("heartbeat")
    while True:
        started = time.time()
        try:
            cycle(with_settings(cfg, store.settings()), store, google)
            # Docker calls the app unhealthy when three scans in a row are missing.
            heartbeat.write_text(str(int(time.time() + cfg.scan_minutes * 180)))
        except Exception:
            log.exception("scan failed, will retry")
        time.sleep(max(5, cfg.scan_minutes * 60 - (time.time() - started)))


def check(cfg, google):
    """Test every connection. Sends nothing and stores nothing."""
    good = True

    def result(ok, text):
        nonlocal good
        good = good and ok
        print(("OK    " if ok else "FAIL  ") + text)

    for c in cfg.companies:
        try:
            users = [u for u in google.users(c) if u[0] not in c.exclude]
        except GoogleError as e:
            result(False, f"{c.name} staff list: {e}")
            continue
        result(bool(users), f"{c.name} staff list: {len(users)} mailboxes to check")
        for u in users:
            try:
                next(iter(google.mailbox(u[0]).pages()), None)
                result(True, f"  {u[0]}")
            except GoogleError as e:
                result(False, f"  {u[0]}: {e}")
        if not c.chat_webhook:
            print(f"NOTE  {c.name}: no Google Chat link set, so no Chat warnings")
    try:
        notify.smtp_login(cfg).quit()
        result(True, f"report email login: {cfg.report_from}")
    except (OSError, smtplib.SMTPException) as e:
        result(False, f"report email login: {e}")
    return good


def main(argv=None):
    p = argparse.ArgumentParser(prog="opshub")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("check", help="test every connection, send nothing")
    sub.add_parser("scan", help="read the mailboxes once, send nothing")
    sub.add_parser("preview", help="print the report as it stands, send nothing")
    sub.add_parser("run", help="scan on schedule, warn and report")
    sub.add_parser("web", help="serve the web app")
    sub.add_parser("admin-link", help="print a new one-hour setup link for the login")
    sub.add_parser("reset-2fa", help="turn 2FA off after a lost phone, so the next sign-in sets it up again")
    d = sub.add_parser("dismiss", help="remove a missed email that needed no reply")
    d.add_argument("id", type=int)
    args = p.parse_args(argv)
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(message)s")
    try:
        cfg = load()
        if args.command == "check":
            return 0 if check(cfg, Google(cfg.key_file)) else 1
        store = Store(cfg.db_path)
        if args.command in ("web", "admin-link", "reset-2fa"):
            from . import web  # only the web service loads these libraries
            return {"web": web.serve, "admin-link": web.admin_link, "reset-2fa": web.reset_2fa}[args.command](cfg, store)
        if args.command != "run":  # run reads them again before every scan
            cfg = with_settings(cfg, store.settings())
        if args.command == "dismiss":
            n = engine.dismiss(store, args.id, time.time())
            print("Dismissed." if n else "No missed email has that ID.")
            return 0 if n else 1
        if args.command == "preview":
            data = notify.report_data(cfg, store, time.time())
            print(notify.build_report(cfg, data).get_body(("plain",)).get_content())
            return 0
        google = Google(cfg.key_file)
        if args.command == "scan":
            failed = engine.scan(cfg, store, google, time.time())
            engine.evaluate(cfg, store, google, time.time(), failed)
            return 1 if failed else 0
        run(cfg, store, google)
    except (ConfigError, GoogleError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
