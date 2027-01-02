"""The web app: pages, forms and their security rules."""
import hmac
import json
import logging
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from functools import wraps
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit

import segno
from flask import (Flask, Response, abort, g, make_response, redirect, render_template, request,
                   send_file, url_for)
from werkzeug.middleware.proxy_fix import ProxyFix

from . import export, items, notify
from .accounts import FRESH_SECONDS, Accounts
from .classify import FREE_MAIL, domain, matches
from .config import DAYS, ConfigError, with_settings
from .mailer import Mailer

log = logging.getLogger("opshub")
SESSION, FORM = "__Host-opshub", "__Host-opshub-form"
EMAIL = re.compile(r"[^@\s<>,;\"']+@[a-z0-9.-]+\.[a-z]{2,}", re.I)
REMIND_AGAIN = 10 * 60
MESSAGES = {  # shown once after a redirect; the address holds only the short name
    "reminded": "Reminder posted in Google Chat.",
    "remind-wait": "A reminder was already posted in the last 10 minutes.",
    "remind-failed": "Google Chat did not accept the reminder. Please try again later.",
    "removed": "Removed. It no longer counts. You can find it under Removed.",
    "answered": "Marked as answered.",
    "gone": "That email was already closed.",
    "supplier": "Moved to Suppliers and partners, with every email from that sender.",
    "client": "Moved to Clients, with every email from that sender.",
    "saved": "Saved.",
    "too-many": "That is too many emails for one file. Please choose fewer days, one company or one staff member.",
    "busy": "Another report is being made. Please try again in a moment.",
    "password": "Your password was changed.",
    "ended": "Your session ended for security. Please sign in again.",
    "signed-out": "You are signed out.",
    "reset": "Your new password is saved. Please sign in.",
}


@dataclass(frozen=True)
class WebConfig:
    url: str
    secret: str
    admin_email: str
    session_minutes: int = 45
    host: str = "0.0.0.0"
    port: int = 8080
    brand_dir: str = "brand"
    app_name: str = "Ops Hub"
    origin: str = field(default="", init=False)

    def __post_init__(self):
        u = urlsplit(self.url)
        if u.scheme != "https" and u.hostname != "localhost":
            raise ConfigError("OPSHUB_URL must start with https://")
        if len(self.secret) < 32:
            raise ConfigError("OPSHUB_SECRET is missing or too short. Make one with: openssl rand -hex 32")
        if not EMAIL.fullmatch(self.admin_email):
            raise ConfigError("ADMIN_EMAIL is missing")
        if not 5 <= self.session_minutes <= 24 * 60:
            raise ConfigError("SESSION_TIMEOUT_MINUTES must be between 5 and 1440")
        object.__setattr__(self, "origin", f"{u.scheme}://{u.netloc}")


def web_config(env=None):
    env = os.environ if env is None else env
    try:
        minutes = int(env.get("SESSION_TIMEOUT_MINUTES") or 45)
    except ValueError:
        raise ConfigError("SESSION_TIMEOUT_MINUTES must be a number") from None
    return WebConfig(url=env.get("OPSHUB_URL", "").rstrip("/"), secret=env.get("OPSHUB_SECRET", ""),
                     admin_email=env.get("ADMIN_EMAIL", "").strip().lower(), session_minutes=minutes,
                     brand_dir=env.get("OPSHUB_BRAND", "brand"))


def create_app(base_cfg, store, wc, clock=time.time, post=None, connect=notify.smtp_login, breached=None):
    app = Flask(__name__)
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=0, x_host=0)
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
    app.jinja_env.filters["hours_text"] = lambda s: f"{s / 3600:g} office hours"
    app.jinja_env.trim_blocks = app.jinja_env.lstrip_blocks = True
    accounts = Accounts(store, wc.secret, wc.session_minutes * 60, breached)
    logos = sorted(p for p in Path(wc.brand_dir).glob("logo*.png")) if Path(wc.brand_dir).is_dir() else []
    mailer = Mailer(base_cfg, store, connect, wc.app_name, logos[0] if logos else None)
    app.accounts, app.mailer = accounts, mailer
    cache = {"version": None, "waits": None}
    cache_lock = threading.Lock()

    def settings():
        if "cfg" not in g:
            g.cfg = with_settings(base_cfg, store.settings())
        return g.cfg

    def waits():
        """Matching replies to emails is the heavy step, so do it once after each scan."""
        with cache_lock:
            version = store.query("PRAGMA data_version")[0][0]
            if cache["waits"] is None or cache["version"] != version:
                cache["waits"], cache["version"] = items.engine.conversations(store), version
            return cache["waits"]

    def forget_waits():
        with cache_lock:
            cache["waits"] = None

    def link(endpoint, **values):
        return wc.url + url_for(endpoint, **values)

    def go(endpoint, m=None, **values):
        return redirect(url_for(endpoint, m=m, **values), 303)

    # Request rules

    def form_mark(value):
        return accounts.mac("form " + value)

    @app.before_request
    def protect():
        g.now, g.session, g.user = clock(), None, None
        if request.endpoint in ("static", "health", "brand"):
            return None
        g.form_cookie = request.cookies.get(FORM) or secrets.token_urlsafe(24)
        if request.method == "POST":
            origin = request.headers.get("Origin")
            sent = request.form.get("form_mark", "")
            if (origin and origin != wc.origin) or FORM not in request.cookies \
                    or not hmac.compare_digest(sent.encode(), form_mark(g.form_cookie).encode()):
                return render_template("message.html", title="Please try again",
                                       text="This page was open for too long. Please go back, "
                                            "refresh it and try again."), 400
        value = request.cookies.get(SESSION)
        if value:
            g.session, g.user = accounts.session(value, g.now)
        return None

    @app.after_request
    def headers(r):
        r.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; "
            "font-src 'self'; connect-src 'self'; manifest-src 'self'; form-action 'self'; "
            "base-uri 'none'; frame-ancestors 'none'")
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["Referrer-Policy"] = "same-origin"
        r.headers["Strict-Transport-Security"] = "max-age=31536000"
        r.headers["X-Robots-Tag"] = "noindex"
        if request.endpoint in ("static", "brand"):
            r.headers["Cache-Control"] = "public, max-age=86400"
            return r
        r.headers["Cache-Control"] = "no-store"
        if "form_cookie" in g and FORM not in request.cookies:
            r.set_cookie(FORM, g.form_cookie, secure=True, httponly=True, samesite="Lax", path="/")
        return r

    def signed_in(stage="full", fresh=False):
        def wrap(view):
            @wraps(view)
            def inner(*args, **kw):
                if not g.session or g.session["stage"] != stage:
                    if g.session:
                        return go({"code": "code", "enroll": "enroll", "full": "dashboard"}[g.session["stage"]])
                    return go("sign_in", m="ended" if request.cookies.get(SESSION) else None)
                if fresh and g.now - g.session["mfa_at"] > FRESH_SECONDS:
                    return go("confirm")
                return view(*args, **kw)
            return inner
        return wrap

    def with_session(response, user_id, stage):
        old = request.cookies.get(SESSION)
        if old:
            accounts.end_session(old)
        value = accounts.start_session(user_id, stage, g.now, request.remote_addr or "",
                                       request.headers.get("User-Agent", ""))
        r = make_response(response)
        r.set_cookie(SESSION, value, secure=True, httponly=True, samesite="Lax", path="/")
        return r

    def without_session(response):
        r = make_response(response)
        r.set_cookie(SESSION, "", max_age=0, secure=True, httponly=True, samesite="Lax", path="/")
        return r

    def audit(action, target=""):
        accounts.audit(g.now, g.user["email"] if g.user else "", action, target, request.remote_addr or "")

    def note_failure(user):
        if accounts.failed(user, g.now, request.remote_addr or ""):
            mailer.send(user["email"], "Sign-in paused for 15 minutes",
                        "Someone entered a wrong password or code 5 times, so we paused sign-in to your "
                        "account for 15 minutes.\n\nIf this was not you, please change your password after that.",
                        g.now)

    # What templates can use

    def when(ts, day_only=False, short=False):
        if not ts:
            return "never"
        t, now = datetime.fromtimestamp(ts, settings().clock.tz), datetime.fromtimestamp(g.now, settings().clock.tz)
        if short:
            return f"{t:%b} {t.day}"
        days = (t.date() - now.date()).days
        day = {0: "Today", 1: "Tomorrow", -1: "Yesterday"}.get(days) or \
            f"{t:%a %b} {t.day}" + (f", {t.year}" if t.year != now.year else "")
        return day if day_only else f"{day}, {t:%I:%M %p}".replace(", 0", ", ")

    def hours(seconds):
        n = int(abs(seconds) / 360) / 10  # rounded down to one decimal
        return "less than 0.1 hours" if not n else f"{n:g} hour" + ("" if n == 1 else "s")

    def person(address):
        if "names" not in g:
            g.names = store.people()
        return g.names.get(address, address)

    @app.context_processor
    def common():
        return {
            "app_name": wc.app_name, "logos": [p.name for p in logos], "me": g.get("user"),
            "form_mark": form_mark(g.form_cookie) if "form_cookie" in g else "",
            "flash": MESSAGES.get(request.args.get("m", "")), "when": when, "hours": hours,
            "person": person, "states": items.STATES,
            "expires": g.session["expires_at"] if g.get("session") else None,
            "now": g.get("now"), "company_no": {c.name: i for i, c in enumerate(base_cfg.companies)},
            "icon": (Path(wc.brand_dir) / "icon.png").is_file(),
        }

    def reading(cfg):
        """Whether the mailbox reader is working, so the pages never show false good news."""
        rows = [r for r in store.query("SELECT * FROM status ORDER BY company, name")]
        old = g.now - cfg.scan_minutes * 60 * 4
        boxes = [r for r in rows if "@" in r["name"]]
        bad = [r for r in rows if r["error"] or not r["last_ok"] or r["last_ok"] < old]
        last = max((r["last_ok"] or 0 for r in boxes), default=0)
        return {"boxes": boxes, "bad": bad, "last": last, "next": last + cfg.scan_minutes * 60,
                "stale": last < old, "old": old}

    # Splash and sign-in

    @app.get("/")
    def splash():
        return render_template("splash.html")

    @app.get("/session")
    def session_state():
        full = bool(g.session) and g.session["stage"] == "full"
        return {"to": url_for("dashboard" if full else "sign_in")}

    @app.route("/sign-in", methods=["GET", "POST"])
    def sign_in():
        if request.method == "GET":
            if g.session and g.session["stage"] == "full":
                return go("dashboard")
            return render_template("sign_in.html")
        login, password = request.form.get("username", ""), request.form.get("password", "")
        ip = request.remote_addr or ""
        wrong = ("Incorrect username or password. After 5 wrong tries, sign-in is paused for 15 minutes.")
        if not accounts.allow("sign-in", ip, 30, 15 * 60, g.now):
            return render_template("sign_in.html", error="Too many tries from your network. "
                                   "Please wait 15 minutes."), 429
        user = accounts.find(login[:200])
        ok = accounts.password_ok(user, password)
        if accounts.locked(user, g.now) or not ok:
            if user and not accounts.locked(user, g.now):
                note_failure(user)
            return render_template("sign_in.html", error=wrong, username=login[:200]), 401
        return with_session(go("code" if user["status"] == "active" else "enroll"), user["id"],
                            "code" if user["status"] == "active" else "enroll")

    def finish_sign_in(user, response):
        store.run("UPDATE user SET failed_attempts=0 WHERE id=?", (user["id"],))
        accounts.audit(g.now, user["email"], "signed in", ip=request.remote_addr or "")
        return with_session(response, user["id"], "full")

    @app.route("/code", methods=["GET", "POST"])
    @signed_in("code")
    def code():
        recovery = request.values.get("recovery") == "1"
        if request.method == "GET":
            return render_template("code.html", recovery=recovery)
        typed = request.form.get("code", "")[:40]
        if (accounts.recovery_ok if recovery else accounts.code_ok)(g.user, typed, g.now):
            if recovery:
                audit("used a recovery code")
                mailer.send(g.user["email"], "A recovery code was used",
                            "Someone signed in to your account with a recovery code.\n\n"
                            "If this was not you, please change your password now.", g.now)
            return finish_sign_in(g.user, go("dashboard"))
        note_failure(g.user)
        if accounts.locked(accounts.user(g.user["id"]), g.now):
            return without_session(render_template("sign_in.html", error="Too many wrong codes. "
                                                   "Please wait 15 minutes, then sign in again.")), 401
        return render_template("code.html", recovery=recovery,
                               error="That code did not work. Please enter the newest code."), 401

    @app.route("/enroll", methods=["GET", "POST"])
    @signed_in("enroll")
    def enroll():
        secret = accounts.enroll_secret(g.user)
        error, status = None, 200
        if request.method == "POST":
            fresh = accounts.user(g.user["id"])
            if accounts.code_ok(fresh, request.form.get("code", "")[:40], g.now):
                store.run("UPDATE user SET status='active', totp_enabled_at=? WHERE id=?", (g.now, fresh["id"]))
                audit("turned on 2FA")
                codes = accounts.new_recovery_codes(fresh["id"])
                g.user = accounts.user(fresh["id"])
                return finish_sign_in(fresh, render_template("recovery.html", codes=codes))
            note_failure(g.user)
            if accounts.locked(accounts.user(g.user["id"]), g.now):
                return without_session(go("sign_in"))
            error, status = "That code did not work. Please enter the newest code.", 401
        label = quote(f"{wc.app_name}:{g.user['email']}")
        uri = f"otpauth://totp/{label}?secret={secret}&issuer={quote(wc.app_name)}"
        return render_template("enroll.html", qr=segno.make(uri, micro=False).svg_data_uri(border=3, scale=6),
                               key=" ".join(re.findall("....", secret)), error=error), status

    expired = {"title": "This link no longer works",
               "text": "It may be too old or already used. Please ask for a new one."}

    @app.route("/forgot", methods=["GET", "POST"])
    def forgot():
        if request.method == "GET":
            return render_template("forgot.html")
        email = request.form.get("email", "").strip().lower()[:200]
        if accounts.allow("forgot", request.remote_addr or "", 10, 3600, g.now):
            user = accounts.one("SELECT * FROM user WHERE email=?", (email,))
            if user and user["password_hash"] and accounts.allow("reset", email, 3, 3600, g.now):
                token = accounts.new_token(user["id"], "reset", g.now)
                mailer.send(email, "Reset your password",
                            "Use this link to choose a new password. It works once, for 30 minutes.\n\n"
                            "If you did not ask for it, you can ignore this email.", g.now,
                            link("reset", token=token), "Choose a new password", 1800)
        return render_template("message.html", title="Check your inbox",
                               text="If that email has an account, we sent a link. It works once, for 30 minutes.")

    @app.route("/reset/<token>", methods=["GET", "POST"])
    def reset(token):
        user, kind = accounts.token_user(token, {"reset", "setup"}, g.now)
        if not user:
            return render_template("message.html", **expired), 410
        setup = kind == "setup"
        if request.method == "GET":
            return render_template("reset.html", setup=setup, username="")
        password, username = request.form.get("password", ""), request.form.get("username", "").strip()
        error = None
        if setup and not re.fullmatch(r"[A-Za-z0-9._-]{3,40}", username):
            error = "Your username needs 3 to 40 letters, numbers, dots or dashes."
        elif setup and store.query("SELECT 1 FROM user WHERE username=? AND id<>?", (username, user["id"])):
            error = "That username is taken. Please choose another one."
        elif password != request.form.get("confirm", ""):
            error = "The two passwords are not the same."
        else:
            error = accounts.password_problem(password, user["full_name"], user["email"], username or user["username"])
        if error:
            return render_template("reset.html", setup=setup, username=username, error=error), 400
        if not accounts.use_token(token, g.now):
            return render_template("message.html", **expired), 410
        accounts.set_password(user["id"], password)
        accounts.end_all(user["id"])
        if setup:
            store.run("UPDATE user SET username=?, status='needs_2fa' WHERE id=?", (username, user["id"]))
        accounts.audit(g.now, user["email"], "changed the password", ip=request.remote_addr or "")
        return without_session(go("sign_in", m="reset"))

    @app.post("/sign-out")
    def sign_out():
        if g.user:
            audit("signed out")
        if request.cookies.get(SESSION):
            accounts.end_session(request.cookies[SESSION])
        return without_session(go("sign_in", m="signed-out"))

    @app.route("/confirm", methods=["GET", "POST"])
    @signed_in()
    def confirm():
        if request.method == "GET":
            return render_template("confirm.html")
        if accounts.code_ok(g.user, request.form.get("code", "")[:40], g.now):
            accounts.confirm_again(g.session, g.now)
            return go("settings_page")
        note_failure(g.user)
        if accounts.locked(accounts.user(g.user["id"]), g.now):
            accounts.end_session(request.cookies[SESSION])
            return without_session(go("sign_in", m="ended"))
        return render_template("confirm.html", error="That code did not work. Please enter the newest code."), 401

    @app.route("/account", methods=["GET", "POST"])
    @signed_in()
    def account():
        if request.method == "GET":
            return render_template("account.html")
        if accounts.locked(g.user, g.now) or not accounts.password_ok(g.user, request.form.get("password", "")):
            if not accounts.locked(g.user, g.now):
                note_failure(g.user)
            return render_template("account.html", error="Your current password is not correct."), 401
        new = request.form.get("new", "")
        error = "The two new passwords are not the same." if new != request.form.get("confirm", "") else \
            accounts.password_problem(new, g.user["full_name"], g.user["email"], g.user["username"])
        if error:
            return render_template("account.html", error=error), 400
        accounts.set_password(g.user["id"], new)
        accounts.end_all(g.user["id"], keep=request.cookies[SESSION])
        audit("changed the password")
        return go("account", m="password")

    @app.post("/account/codes")
    @signed_in()
    def account_codes():
        if not accounts.code_ok(g.user, request.form.get("code", "")[:40], g.now):
            note_failure(g.user)
            return render_template("account.html", code_error="That code did not work. "
                                   "Please enter the newest code."), 401
        audit("made new recovery codes")
        return render_template("recovery.html", codes=accounts.new_recovery_codes(g.user["id"]))

    @app.post("/account/sign-out-everywhere")
    @signed_in()
    def sign_out_everywhere():
        accounts.end_all(g.user["id"])
        audit("signed out everywhere")
        return without_session(go("sign_in", m="signed-out"))

    # Client emails

    def view_args():
        """The choices that follow you from page to page."""
        v = request.values
        today = datetime.fromtimestamp(g.now, settings().clock.tz)
        month = v.get("month", "")
        return {
            "co": v.get("co") if v.get("co") in {c.name for c in base_cfg.companies} else None,
            "kind": "supplier" if v.get("kind") == "supplier" else None,
            "month": month if re.fullmatch(r"20\d\d-(0[1-9]|1[0-2])", month) and month <= f"{today:%Y-%m}" else None,
            "staff": v.get("staff", "")[:200] or None,
        }

    def month_name(month):
        return f"{datetime.strptime(month, '%Y-%m'):%B %Y}"

    def staff_list(found=()):
        """Every mailbox, and the shared addresses that received something."""
        seen = {r["owner"] for r in store.query(
            "SELECT owner FROM missed UNION SELECT owner FROM ontime UNION "
            "SELECT name FROM status WHERE name LIKE '%@%'")}
        return sorted(((a, person(a)) for a in seen | {i["owner"] for i in found}), key=lambda x: x[1].lower())

    @app.get("/dashboard")
    @signed_in()
    def dashboard():
        cfg, keep = settings(), view_args()
        this = f"{datetime.fromtimestamp(g.now, cfg.clock.tz):%Y-%m}"
        month = items.month_before(this) if keep["month"] == items.month_before(this) else this
        keep |= {"month": None if month == this else month, "staff": None}
        d = items.dashboard(cfg, store, g.now, waits(), month, keep["kind"] or "client", keep["co"])
        top = max((w["missed"] + w["late"] for w in d["weeks"]), default=0)
        return render_template(
            "dashboard.html", d=d, keep=keep, month=month, title=month_name(month), this=this,
            last=items.month_before(this), reading=reading(cfg), companies=[c.name for c in base_cfg.companies],
            scale=min(34, 200 / top) if top else 0, limit=cfg.limit_seconds)

    @app.get("/emails")
    @signed_in()
    def emails():
        cfg, keep = settings(), view_args()
        since, until = items.month_bounds(cfg, keep["month"]) if keep["month"] else (None, None)
        every = items.load(cfg, store, g.now, waits(), since, until)
        found = items.choose(every, keep["co"], keep["kind"] or "client", keep["staff"], since, until)
        groups = {t: [i for i in found if i["state"] == t] for t in (*items.STATES, "removed")}
        tab = request.args.get("tab") if request.args.get("tab") in groups else "missed"
        chosen = request.args.get("item", "")
        sel = next((i for i in groups[tab] if i["key"] == chosen), None)
        opened = sel is not None
        sel = sel or (groups[tab][0] if groups[tab] else None)
        extra = {}
        if sel:
            own = sel["owner"] == g.user["email"]
            subject = re.sub(r"^\s*((re|fwd?)\s*:\s*)+", "", sel["subject"] or "", flags=re.I)
            extra = {
                "log": items.history(store, sel, person, g.user["email"]), "due": items.due(cfg, sel), "own": own,
                "write": "https://mail.google.com/mail/?" + urlencode(
                    {"authuser": g.user["email"], "view": "cm", "fs": "1", "to": sel["client"],
                     "cc": "" if own else sel["owner"], "su": f"Re: {subject}"}),
                "chat": any(c.name == sel["company"] and c.chat_webhook for c in cfg.companies),
            }
        now = datetime.fromtimestamp(g.now, cfg.clock.tz)
        months = [f"{now:%Y-%m}"]
        while len(months) < 12:
            months.append(items.month_before(months[-1]))
        if keep["month"] and keep["month"] not in months:
            months.append(keep["month"])
        return render_template(
            "emails.html", groups=groups, tab=tab, keep=keep, sel=sel, opened=opened, limit=cfg.limit_seconds,
            companies=[c.name for c in base_cfg.companies], reading=reading(cfg), total=items.tally(found),
            staff=staff_list(every), months=[(m, month_name(m)) for m in months], **extra)

    def item_action(view):
        @wraps(view)
        @signed_in()
        def inner(key):
            back = view_args() | {"tab": request.form.get("tab")}
            item = next((i for i in items.load(settings(), store, g.now, waits()) if i["key"] == key), None)
            if not item or item["ended"]:
                return go("emails", m="gone", **back)
            done = view(item)
            # Stay on the same email, so the next button never acts on another one.
            return go("emails", m=done, item=key if done.startswith("remind") else None, **back)
        return inner

    def close(item, answered):
        try:
            shown = min(g.now, float(request.form.get("shown", "")))
        except ValueError:
            shown = g.now
        items.engine.close(store, item, g.now, shown, answered, item["over"] >= 0)
        forget_waits()

    @app.post("/item/<key>/remind")
    @item_action
    def remind(item):
        company = next((c for c in base_cfg.companies if c.name == item["company"]), None)
        if not company or not company.chat_webhook:
            return "remind-failed"
        if not accounts.allow("remind", item["key"], 1, REMIND_AGAIN, g.now):
            return "remind-wait"
        error = notify.remind(settings(), company, person(item["owner"]),
                              item["client_name"] or item["client"], item["subject"], item["received"],
                              **({"post": post} if post else {}))
        if error:
            log.error("Google Chat reminder for %s: %s", company.name, error)
            store.run("DELETE FROM attempt WHERE kind='remind' AND who=?", (item["key"],))
            return "remind-failed"
        items.event(store, item, g.now, "remind", "You sent a reminder in Google Chat")
        return "reminded"

    @app.post("/item/<key>/remove")
    @item_action
    def remove(item):
        close(item, answered=False)
        audit("removed an email, no reply needed", f"{item['client']} to {item['owner']}")
        return "removed"

    @app.post("/item/<key>/answered")
    @item_action
    def answered(item):
        close(item, answered=True)
        audit("marked an email as answered", f"{item['client']} to {item['owner']}")
        return "answered"

    @app.post("/item/<key>/move")
    @item_action
    def move(item):
        """Sorts the sender under clients or suppliers, for every email from them."""
        rules, sender = set(settings().suppliers), item["client"]
        to = "client" if item["kind"] == "supplier" else "supplier"
        if to == "supplier":
            rules.add(sender if domain(sender) in FREE_MAIL else domain(sender))
        else:
            rules = {r for r in rules if not matches(sender, {r})}
        store.save_settings({"suppliers": sorted(rules)})
        audit(f"moved a sender to {to}s", sender)
        return to

    # Reports and mailboxes

    def report_args(cfg):
        """What to extract. The same choices make the page, the Excel file and the PDF."""
        v, today = request.args, datetime.fromtimestamp(g.now, cfg.clock.tz).date()

        def day(name, other):
            try:
                return min(max(date.fromisoformat(v.get(name, "")), date(2000, 1, 1)), today)
            except ValueError:
                return other

        keep = view_args()
        first = date.fromisoformat(f"{keep['month']}-01") if keep["month"] else today.replace(day=1)
        last = (first + timedelta(days=32)).replace(day=1) - timedelta(days=1)
        start, end = day("from", first), day("to", min(last, today))
        start, end = min(start, end), max(start, end)
        states = [s for s in items.STATES if s in v.getlist("state")] or list(items.STATES)
        return {"from": start, "to": end, "states": states, **keep}

    def report_items(cfg, a):
        """The emails, or None when they are too many for the memory limit."""
        def stamp(d):
            return datetime.combine(d, datetime.min.time(), cfg.clock.tz).timestamp()

        since, until = stamp(a["from"]), stamp(a["to"] + timedelta(days=1))
        size = sum(store.query(f"SELECT COUNT(*) n FROM {t} WHERE received>=? AND received<?", (since, until))[0]["n"]
                   for t in ("missed", "ontime"))
        if size > export.MAX_EMAILS:
            return None
        return items.report(cfg, store, g.now, waits(), since, until, a["kind"] or "client", a["co"], a["staff"])

    def report_query(a, **other):
        q = {"from": a["from"], "to": a["to"], "co": a["co"], "kind": a["kind"], "staff": a["staff"],
             "state": a["states"], **other}
        return {k: v for k, v in q.items() if v}

    def report_words(a):
        def nice(d):
            return f"{d:%B} {d.day}, {d.year}"

        scope = a["co"] or " and ".join(c.name for c in base_cfg.companies)
        return {"title": "Supplier and partner email report" if a["kind"] else "Missed email report",
                "period": f"{nice(a['from'])} to {nice(a['to'])}",
                "scope": scope + (f", {person(a['staff'])}" if a["staff"] else "")}

    @app.get("/reports")
    @signed_in()
    def reports():
        cfg = settings()
        a = report_args(cfg)
        found = report_items(cfg, a)
        local = datetime.fromtimestamp(g.now, cfg.clock.tz)
        days = [{"day": r["day"], "sent": r["sent"], "data": json.loads(r["data"])} for r in store.query(
            "SELECT * FROM report_copy ORDER BY day DESC LIMIT 31")]
        if not days or days[0]["day"] != local.date().isoformat():
            days.insert(0, {"day": local.date().isoformat(), "sent": None,
                            "data": notify.report_data(cfg, store, g.now)})
        chosen = next((d for d in days if d["day"] == request.args.get("day")), days[0])
        for d in days:
            t = date.fromisoformat(d["day"])
            d["label"] = "Today" if t == local.date() else f"{t:%a %b} {t.day}"
        listed = [i for i in found or () if i["state"] in a["states"]]
        this = local.date().replace(day=1)
        last = (this - timedelta(days=1)).replace(day=1)
        return render_template(
            "reports.html", a=a, words=report_words(a), q=report_query, pdf=request.args.get("show") == "pdf",
            too_many=found is None, count=len(listed), rows=[dict(i, due=items.due(cfg, i)) for i in listed[:10]],
            alerts=[i for i in listed if i["state"] in ("missed", "late")][:7],
            people=items.by_staff(found or ()), summary=export.summary(items.tally(found or ())),
            companies=[c.name for c in base_cfg.companies], staff=staff_list(found or ()),
            months=[("This month", this, local.date()), ("Last month", last, this - timedelta(days=1))],
            days=days, d=chosen, opened="day" in request.args, office_day=cfg.clock.is_workday(local.date()),
            at=f"{cfg.report_time:%I:%M %p}".lstrip("0"), sender=cfg.report_from, to=", ".join(cfg.report_to))

    exporting = threading.Semaphore(1)  # one file at a time, to stay inside the memory limit

    @app.get("/reports/missed-emails.<any(xlsx, pdf):kind_of_file>")
    @signed_in()
    def download(kind_of_file):
        cfg = settings()
        a = report_args(cfg)
        if not exporting.acquire(timeout=20):
            return go("reports", m="busy", **report_query(a))
        try:
            found = report_items(cfg, a)
            if found is None:
                return go("reports", m="too-many", **report_query(a))
            if kind_of_file == "xlsx":
                folder = None if cfg.db_path == ":memory:" else str(Path(cfg.db_path).parent)
                data = export.excel(cfg, found, a["states"], person, folder)
            else:
                data = export.pdf(cfg, found, a["states"], person, **report_words(a), app_name=wc.app_name,
                                  now=g.now, logo=logos[0] if logos else None)
        finally:
            exporting.release()
        audit(f"extracted a report ({'Excel' if kind_of_file == 'xlsx' else 'PDF'})", f"{a['from']} to {a['to']}")
        what = "supplier" if a["kind"] else "missed"
        return Response(data, mimetype={
            "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "pdf": "application/pdf"}[kind_of_file], headers={
            "Content-Disposition": f'attachment; filename="{what}-emails-{a["from"]}-to-{a["to"]}.{kind_of_file}"'})

    @app.get("/mailboxes")
    @signed_in()
    def mailboxes():
        cfg = settings()
        state = reading(cfg)
        known = {r["name"] for r in state["boxes"]}
        shared = [r for r in store.query("SELECT DISTINCT owner, company FROM message WHERE kind='in' AND ts>? "
                                         "ORDER BY company, owner", (g.now - 60 * 86400,)) if r["owner"] not in known]
        return render_template("mailboxes.html", s=state, shared=shared,
                               lists=[r for r in state["bad"] if "@" not in r["name"]],
                               excluded=[(a, c.name) for c in base_cfg.companies for a in sorted(c.exclude)])

    # Settings

    def settings_form(cfg):
        return {"start": f"{cfg.clock.start:%H:%M}", "end": f"{cfg.clock.end:%H:%M}",
                "limit_hours": f"{cfg.limit_seconds / 3600:g}", "weekdays": sorted(cfg.clock.weekdays),
                "holidays": "\n".join(d.isoformat() for d in sorted(cfg.clock.holidays)),
                "report_time": f"{cfg.report_time:%H:%M}", "report_to": "\n".join(cfg.report_to),
                "ignore_senders": "\n".join(sorted(cfg.ignore_senders)),
                "suppliers": "\n".join(sorted(cfg.suppliers))}

    def show_settings(f, error=None):
        return render_template("settings.html", f=f, error=error, days=[d.title() for d in DAYS],
                               log=store.query("SELECT * FROM audit_log ORDER BY id DESC LIMIT 20"),
                               chats=[(c.name, bool(c.chat_webhook)) for c in base_cfg.companies])

    @app.get("/settings")
    @signed_in(fresh=True)
    def settings_page():
        return show_settings(settings_form(settings()))

    @app.post("/settings")
    @signed_in(fresh=True)
    def save_settings():
        f = {k: request.form.get(k, "") for k in ("start", "end", "limit_hours", "holidays", "report_time",
                                                  "report_to", "ignore_senders", "suppliers")}
        f["weekdays"] = sorted({int(d) for d in request.form.getlist("weekdays") if d in "0123456" and d})

        def lines(name):
            return [x for x in re.split(r"[\s,;]+", f[name].strip().lower()) if x]

        allowed = set(base_cfg.report_to)
        problem = None
        for a in lines("report_to"):
            if not EMAIL.fullmatch(a) or not (a in allowed or matches(a, base_cfg.own_domains)):
                problem = f"{a} is not a company email."
        for a in lines("ignore_senders") + lines("suppliers"):
            if not re.fullmatch(r"([^@\s]+@)?[a-z0-9-]+(\.[a-z0-9-]+)+", a):
                problem = f"{a} is not an email address or a domain."
            elif matches("x@" + a.rpartition("@")[2], base_cfg.own_domains):
                problem = f"{a} is one of your own companies."
        if not lines("report_to"):
            problem = "Please enter at least one email for the report."
        try:
            values = {"start": f["start"], "end": f["end"], "limit_hours": float(f["limit_hours"]),
                      "weekdays": f["weekdays"], "holidays": lines("holidays"), "report_time": f["report_time"],
                      "report_to": lines("report_to"), "ignore_senders": lines("ignore_senders"),
                      "suppliers": lines("suppliers")}
            if not 0 < values["limit_hours"] <= 200:
                problem = "The reply limit must be between 1 and 200 office hours."
            for d in values["holidays"]:
                try:
                    date.fromisoformat(d)
                except ValueError:
                    problem = f"{d} is not a date. Please write it like 2027-12-25."
            if not problem:
                with_settings(base_cfg, values)
        except (ValueError, ConfigError):
            problem = problem or "Please check the hours: closing time must be after opening time, " \
                                 "with at least one office day."
        if problem:
            return show_settings(f, problem), 400
        store.save_settings(values)
        audit("changed the settings")
        return go("settings_page", m="saved")

    @app.get("/more")
    @signed_in()
    def more():
        return render_template("more.html")

    # Files and errors

    @app.get("/brand/<name>")
    def brand(name):
        allowed = {p.name: p for p in logos} | {"icon.png": Path(wc.brand_dir) / "icon.png"}
        if name not in allowed or not allowed[name].is_file():
            abort(404)
        return send_file(allowed[name].resolve())

    @app.get("/manifest.webmanifest")
    def manifest():
        icons = [{"src": "/brand/icon.png", "sizes": "512x512", "type": "image/png"}] \
            if (Path(wc.brand_dir) / "icon.png").is_file() else []
        return {"name": wc.app_name, "short_name": wc.app_name, "start_url": "/", "display": "standalone",
                "background_color": "#061E47", "theme_color": "#061E47", "icons": icons}

    @app.get("/health")
    def health():
        store.query("SELECT 1")
        return "ok"

    @app.errorhandler(404)
    @app.errorhandler(405)
    @app.errorhandler(413)
    def not_found(e):
        return render_template("message.html", title="We could not open that page",
                               text="Please check the address."), e.code

    @app.errorhandler(500)
    def broken(e):
        return render_template("message.html", title="Something went wrong",
                               text="Please try again. If it keeps happening, check the log of the web app."), 500

    return app


def invite_owner(app, wc, now):
    """Emails the one-hour setup link when the login has no password yet."""
    user = app.accounts.ensure_owner(wc.admin_email, now)
    if not user:
        return None
    url = f"{wc.url}/reset/{app.accounts.new_token(user['id'], 'setup', now)}"
    app.mailer.send(user["email"], f"Set up your {wc.app_name} account",
                    "This is the only login of the app. Choose your username and password with this link. "
                    "It works once, for 1 hour.", now, url, "Set up my account", 3600)
    return url


def admin_link(cfg, store):
    wc = web_config()
    app = create_app(cfg, store, wc)
    url = invite_owner(app, wc, time.time())
    if not url:
        print("There is a password already. Use \"Forgot password?\" on the sign-in page.")
        return 1
    print(f"Open this link within 1 hour, and do not share it:\n{url}")
    return 0


def reset_2fa(cfg, store):
    """For a lost phone and lost recovery codes. Only someone on the server can run it."""
    wc = web_config()
    accounts = Accounts(store, wc.secret, 60)
    user = accounts.find(wc.admin_email)
    if not user or user["status"] != "active":
        print("2FA is not on yet. Sign in to set it up.")
        return 1
    accounts.reset_2fa(user["id"])
    accounts.audit(time.time(), "system", "reset 2FA", user["email"])
    print("2FA is off. Sign in with your password to set it up again.")
    return 0


def serve(cfg, store):
    import waitress

    wc = web_config()
    app = create_app(cfg, store, wc)
    if app.accounts.ensure_owner(wc.admin_email, time.time()) and not store.query(
            "SELECT 1 FROM token WHERE kind='setup' AND expires_at>?", (time.time(),)):
        invite_owner(app, wc, time.time())
        log.info("sent the owner a setup link that works for 1 hour")
    threading.Thread(target=app.mailer.loop, args=(time.time,), daemon=True).start()
    log.info("web app ready on port %d", wc.port)
    waitress.serve(app, host=wc.host, port=wc.port, threads=4, ident=None, max_request_body_size=64 * 1024,
                   connection_limit=100)
    return 0


