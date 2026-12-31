"""The web app: pages, forms and their security rules."""
import csv
import hmac
import io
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

from . import items, notify
from .accounts import FRESH_SECONDS, Accounts
from .classify import matches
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
    "removed": "Removed. You can find it under Closed.",
    "answered": "Marked as answered. You can find it under Closed.",
    "asked": "Request sent to your administrator.",
    "kept": "Kept. The clock is still running.",
    "gone": "That email was already closed.",
    "saved": "Saved. It applies from the next read.",
    "approved": "Approved. We sent them an email.",
    "rejected": "Rejected. We sent them a polite notice.",
    "suspended": "Suspended and signed out.",
    "reactivated": "The account can sign in again.",
    "2fa-reset": "2FA was reset. They set it up again on their next sign-in.",
    "sent": "Email sent.",
    "confirmed": "Thank you, code confirmed. Please press the button again.",
    "password": "Your password was changed.",
    "ended": "Your session ended for security. Please sign in again.",
    "signed-out": "You are signed out.",
    "reset": "Your new password is saved. Please sign in.",
    "changed": "This changed while you were looking at it. Please check again.",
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

    def signed_in(stage="full", admin=False, fresh=False):
        def wrap(view):
            @wraps(view)
            def inner(*args, **kw):
                if not g.session or g.session["stage"] != stage:
                    if g.session:
                        return go({"code": "code", "enroll": "enroll", "full": "today"}[g.session["stage"]])
                    return go("sign_in", m="ended" if request.cookies.get(SESSION) else None)
                if admin and g.user["role"] != "admin":
                    abort(403)
                if fresh and g.now - g.session["mfa_at"] > FRESH_SECONDS:
                    return go("confirm", next=request.endpoint)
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
                        "account for 15 minutes.\n\nIf this was not you, please tell your administrator.", g.now)

    # What templates can use

    def when(ts, day_only=False):
        if not ts:
            return "never"
        t, now = datetime.fromtimestamp(ts, settings().clock.tz), datetime.fromtimestamp(g.now, settings().clock.tz)
        days = (t.date() - now.date()).days
        day = {0: "Today", 1: "Tomorrow", -1: "Yesterday"}.get(days) or \
            f"{t:%a %b} {t.day}" + (f", {t.year}" if t.year != now.year else "")
        return day if day_only else f"{day}, {t:%I:%M %p}".replace(", 0", ", ")

    def hours(seconds):
        n = int(abs(seconds) / 360) / 10  # rounded down to one decimal
        return "less than 0.1 hours" if not n else f"{n:g} hour" + ("" if n == 1 else "s")

    def names():
        if "names" not in g:
            g.names = {r["email"].lower(): r["full_name"] for r in store.query(
                "SELECT email, full_name FROM user WHERE email_verified_at IS NOT NULL")}
        return g.names

    @app.context_processor
    def common():
        return {
            "app_name": wc.app_name, "logos": [p.name for p in logos], "me": g.get("user"),
            "form_mark": form_mark(g.form_cookie) if "form_cookie" in g else "",
            "flash": MESSAGES.get(request.args.get("m", "")), "when": when, "hours": hours,
            "person": lambda a: names().get(a, a), "expires": g.session["expires_at"] if g.get("session") else None,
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

    # Splash, sign-in and registration

    @app.get("/")
    def splash():
        return render_template("splash.html")

    @app.get("/session")
    def session_state():
        full = bool(g.session) and g.session["stage"] == "full"
        return {"to": url_for("today" if full else "sign_in")}

    @app.route("/sign-in", methods=["GET", "POST"])
    def sign_in():
        if request.method == "GET":
            if g.session and g.session["stage"] == "full":
                return go("today")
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
        if user["status"] == "pending_email":
            if accounts.allow("verify", user["email"], 1, 120, g.now):
                send_verify(user)
            return render_template("message.html", title="Please confirm your email first",
                                   text="We sent the link to your email again. It works for 24 hours.")
        if user["status"] == "pending_approval":
            return render_template("message.html", title="Thanks for registering!",
                                   text="Your account is waiting for admin approval. "
                                        "We will email you once it is ready.")
        if user["status"] == "approved_needs_2fa":
            return with_session(go("enroll"), user["id"], "enroll")
        if user["status"] == "active":
            return with_session(go("code"), user["id"], "code")
        return render_template("message.html", title="Your account is not active",
                               text="Please contact the administrator.")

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
                            "If this was not you, please tell your administrator now.", g.now)
            return finish_sign_in(g.user, go("today"))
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

    def send_verify(user):
        token = accounts.new_token(user["id"], "verify", g.now)
        mailer.send(user["email"], "Please confirm your email",
                    f"Someone registered for {wc.app_name} with this email address.\n\nIf this was you, please "
                    "confirm it and enter the password you chose. The link works for 24 hours. "
                    "If not, you can ignore this email.",
                    g.now, link("verify", token=token), "Confirm my email")

    @app.route("/register", methods=["GET", "POST"])
    def register():
        f = {k: " ".join(request.form.get(k, "").split())[:120] for k in ("full_name", "email", "username")}
        f["email"] = f["email"].lower()
        if request.method == "GET":
            return render_template("register.html", f=f)
        password = request.form.get("password", "")
        error = None
        if not f["full_name"]:
            error = "Please enter your full name."
        elif not EMAIL.fullmatch(f["email"]) or not matches(f["email"], base_cfg.own_domains):
            error = "Please use your company email."
        elif not re.fullmatch(r"[A-Za-z0-9._-]{3,40}", f["username"]):
            error = "Your username needs 3 to 40 letters, numbers, dots or dashes."
        elif password != request.form.get("confirm", ""):
            error = "The two passwords are not the same."
        else:
            error = accounts.password_problem(password, f["full_name"], f["email"], f["username"])
        if not error and not accounts.allow("register", request.remote_addr or "", 10, 3600, g.now):
            error = "Too many tries from your network. Please wait one hour."
        old = accounts.find(f["email"]) if not error else None
        if not error:
            same = store.query("SELECT id FROM user WHERE username=? AND email<>?", (f["username"], f["email"]))
            if same:
                error = "That username is taken. Please choose another one."
        if error:
            return render_template("register.html", f=f, error=error), 400
        # The page says the same thing whether or not the account exists.
        digest = accounts.hash(password)
        may_send = accounts.allow("verify", f["email"], 3, 3600, g.now)
        if old and (old["email_verified_at"] or old["role"] == "admin"):
            if may_send:
                mailer.send(f["email"], "You already have an account",
                            f"Someone tried to register for {wc.app_name} with this email, but you already have "
                            "an account.\n\nIf you forgot your password, you can reset it.",
                            g.now, link("forgot"), "Reset my password")
        elif may_send:
            # An unconfirmed registration proves nothing, so the newest one replaces it.
            store.run("DELETE FROM user WHERE email=? AND email_verified_at IS NULL AND role<>'admin'", (f["email"],))
            store.run("INSERT OR IGNORE INTO user (full_name, email, username, password_hash, status, created_at) "
                      "VALUES (?,?,?,?,'pending_email',?)",
                      (f["full_name"], f["email"], f["username"], digest, g.now))
            new = accounts.find(f["email"])
            if new and not new["email_verified_at"]:
                send_verify(new)
                accounts.audit(g.now, f["email"], "registered", ip=request.remote_addr or "")
        return render_template("message.html", title="Check your inbox",
                               text="We sent you a link to confirm your email. It works for 24 hours.")

    expired = {"title": "This link no longer works",
               "text": "It may be too old or already used. Please ask for a new one."}

    @app.route("/verify/<token>", methods=["GET", "POST"])
    def verify(token):
        user, _ = accounts.token_user(token, {"verify"}, g.now)
        if not user or user["status"] != "pending_email":
            return render_template("message.html", **expired), 410
        if request.method == "GET":
            return render_template("verify.html")
        # The password proves that the person with the mailbox is the one who registered.
        if accounts.locked(user, g.now) or not accounts.password_ok(user, request.form.get("password", "")):
            if not accounts.locked(user, g.now):
                note_failure(user)
            return render_template("verify.html", error="That is not the password you registered with. "
                                   "If you did not register, please ignore the email. "
                                   "You can also register again."), 401
        if not accounts.use_token(token, g.now):
            return render_template("message.html", **expired), 410
        store.run("UPDATE user SET status='pending_approval', email_verified_at=?, failed_attempts=0 "
                  "WHERE id=? AND status='pending_email'", (g.now, user["id"]))
        accounts.audit(g.now, user["email"], "confirmed the email", ip=request.remote_addr or "")
        mailer.send(wc.admin_email, "A new user is waiting for your approval",
                    f"Name: {user['full_name']}\n\nEmail: {user['email']}", g.now,
                    link("users"), "Open the approval page", 3 * 86400)
        return render_template("message.html", title="Thanks for registering!",
                               text="Your account is waiting for admin approval. We will email you once it is ready.")

    @app.route("/forgot", methods=["GET", "POST"])
    def forgot():
        if request.method == "GET":
            return render_template("forgot.html")
        email = request.form.get("email", "").strip().lower()[:200]
        if accounts.allow("forgot", request.remote_addr or "", 10, 3600, g.now):
            user = accounts.one("SELECT * FROM user WHERE email=?", (email,))
            if user and user["status"] in ("pending_approval", "approved_needs_2fa", "active") \
                    and user["password_hash"] and accounts.allow("reset", email, 3, 3600, g.now):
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
            store.run("UPDATE user SET username=?, status='approved_needs_2fa', email_verified_at=?, "
                      "approved_by='system', approved_at=? WHERE id=?", (username, g.now, g.now, user["id"]))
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
        page = "settings_page" if "settings" in request.values.get("next", "") else "users"
        if request.method == "GET":
            return render_template("confirm.html", next=request.args.get("next", ""))
        if accounts.code_ok(g.user, request.form.get("code", "")[:40], g.now):
            accounts.confirm_again(g.session, g.now)
            return go(page, m="confirmed" if page == "users" else None)
        note_failure(g.user)
        if accounts.locked(accounts.user(g.user["id"]), g.now):
            accounts.end_session(request.cookies[SESSION])
            return without_session(go("sign_in", m="ended"))
        return render_template("confirm.html", next=request.form.get("next", ""),
                               error="That code did not work. Please enter the newest code."), 401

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

    # Client emails

    def company_arg():
        name = request.values.get("co", "")
        return name if g.user["role"] == "admin" and name in {c.name for c in base_cfg.companies} else ""

    @app.get("/today")
    @signed_in()
    def today():
        cfg, co = settings(), company_arg()
        found = [i for i in items.visible(items.load(cfg, store, g.now, waits()), g.user)
                 if not co or i["company"] == co]
        groups = {t: [i for i in found if i["tab"] == t] for t in items.TABS}
        tab = request.args.get("tab") if request.args.get("tab") in items.TABS else "missed"
        chosen = request.args.get("item", "")
        sel = next((i for i in groups[tab] if i["key"] == chosen), None)
        opened = sel is not None
        sel = sel or (groups[tab][0] if groups[tab] else None)
        closing = datetime.combine(datetime.fromtimestamp(g.now, cfg.clock.tz).date(), cfg.clock.end,
                                   cfg.clock.tz).timestamp()
        extra = {}
        if sel:
            cc = "" if sel["owner"] == g.user["email"] else sel["owner"]
            subject = re.sub(r"^\s*((re|fwd?)\s*:\s*)+", "", sel["subject"] or "", flags=re.I)
            query = sel["rfc_id"].strip("<>")
            extra = {
                "log": items.history(store, sel),
                "write": "https://mail.google.com/mail/?" + urlencode(
                    {"authuser": g.user["email"], "view": "cm", "fs": "1", "to": sel["client"],
                     "cc": cc, "su": f"Re: {subject}"}),
                "open": f"https://mail.google.com/mail/?authuser={quote(g.user['email'])}#" + (
                    "search/" + quote(f"rfc822msgid:{query}", safe="") if "@" in query else
                    "all/" + quote(sel["gmail_id"], safe="")),
                "chat": any(c.name == sel["company"] and c.chat_webhook for c in cfg.companies),
            }
        return render_template(
            "today.html", groups=groups, tab=tab, co=co, sel=sel, opened=opened, limit=cfg.limit_seconds,
            companies=[c.name for c in base_cfg.companies], reading=reading(cfg),
            due_today=sum(1 for i in groups["wait"] if i["due"] and i["due"] <= closing), **extra)

    def closing_action(admin):
        def wrap(view):
            @wraps(view)
            @signed_in(admin=admin)
            def inner(key):
                back = {"tab": request.form.get("tab"), "co": company_arg() or None}
                found = items.visible(items.load(settings(), store, g.now, waits()), g.user)
                item = next((i for i in found if i["key"] == key), None)
                if not item or item["ended"]:
                    return go("today", m="gone", **back)
                done = view(item)
                # Stay on the same email, so the next button never acts on another one.
                stays = done.startswith("remind") or done == "asked"
                return go("today", m=done, item=key if stays else None, **back)
            return inner
        return wrap

    def close(item, answered):
        try:
            shown = min(g.now, float(request.form.get("shown", "")))
        except ValueError:
            shown = g.now
        items.engine.close(store, item, g.now, shown, answered, item["over"] >= 0)
        store.run("UPDATE request SET decided=? WHERE owner=? AND rfc_id=? AND decided IS NULL",
                  (g.now, item["owner"], item["rfc_id"]))
        forget_waits()

    @app.post("/item/<key>/remind")
    @closing_action(admin=True)
    def remind(item):
        company = next((c for c in base_cfg.companies if c.name == item["company"]), None)
        if not company or not company.chat_webhook:
            return "remind-failed"
        if not accounts.allow("remind", item["key"], 1, REMIND_AGAIN, g.now):
            return "remind-wait"
        error = notify.remind(settings(), company, names().get(item["owner"], item["owner"]),
                              item["client_name"] or item["client"], item["subject"], item["received"],
                              **({"post": post} if post else {}))
        if error:
            log.error("Google Chat reminder for %s: %s", company.name, error)
            store.run("DELETE FROM attempt WHERE kind='remind' AND who=?", (item["key"],))
            return "remind-failed"
        items.event(store, item, g.now, "remind", "A reminder was posted in Google Chat")
        return "reminded"

    @app.post("/item/<key>/remove")
    @closing_action(admin=True)
    def remove(item):
        close(item, answered=False)
        audit("removed an email, no reply needed", f"{item['client']} to {item['owner']}")
        return "removed"

    @app.post("/item/<key>/answered")
    @closing_action(admin=True)
    def answered(item):
        close(item, answered=True)
        audit("marked an email as answered", f"{item['client']} to {item['owner']}")
        return "answered"

    @app.post("/item/<key>/keep")
    @closing_action(admin=True)
    def keep(item):
        if store.run("UPDATE request SET decided=? WHERE owner=? AND rfc_id=? AND decided IS NULL",
                     (g.now, item["owner"], item["rfc_id"])):
            items.event(store, item, g.now, "keep", "The administrator kept it: a reply is needed")
        return "kept"

    @app.post("/item/<key>/ask")
    @closing_action(admin=False)
    def ask(item):
        reason = " ".join(request.form.get("reason", "").split())[:200] or "No reply is needed."
        if store.run("INSERT OR IGNORE INTO request VALUES (?,?,?,?,?,NULL)",
                     (item["owner"], item["rfc_id"], g.user["email"], reason, g.now)):
            items.event(store, item, g.now, "ask", f"{g.user['full_name']} asked to remove it")
        return "asked"

    # Scores, reports and mailboxes

    def month_arg(cfg):
        this = f"{datetime.fromtimestamp(g.now, cfg.clock.tz):%Y-%m}"
        month = request.args.get("month", "")
        return month if re.fullmatch(r"20\d\d-(0[1-9]|1[0-2])", month) and month <= this else this

    @app.get("/kpi")
    @signed_in()
    def kpi():
        cfg, co = settings(), company_arg()
        month = month_arg(cfg)
        rows = items.scores(cfg, store, month, co or None)
        if g.user["role"] != "admin":
            rows = [r for r in rows if r["owner"] == g.user["email"]]
        total = {k: sum(r[k] for r in rows) for k in ("ontime", "late", "missed", "total")}
        first = datetime.strptime(month, "%Y-%m")
        this = f"{datetime.fromtimestamp(g.now, cfg.clock.tz):%Y-%m}"
        return render_template(
            "kpi.html", rows=rows, total=total, score=items.percent(total["ontime"], total["total"]),
            month=month, title=f"{first:%B %Y}", co=co, companies=[c.name for c in base_cfg.companies],
            before=f"{first - timedelta(days=1):%Y-%m}",
            after=f"{first + timedelta(days=32):%Y-%m}" if month < this else None,
            limit=f"{cfg.limit_seconds / 3600:g}")

    @app.get("/kpi.csv")
    @signed_in(admin=True)
    def kpi_csv():
        cfg = settings()
        month, out = month_arg(cfg), io.StringIO()
        w = csv.writer(out)
        w.writerow(["Month", "Staff", "Mailbox", "Company", "On-time score %", "On time", "Late", "Missed"])

        def safe(text):  # Excel runs a cell that starts with one of these
            return "'" + text if text[:1] in "=+-@\t" else text

        for r in items.scores(cfg, store, month, company_arg() or None):
            w.writerow([month, safe(names().get(r["owner"], r["owner"])), safe(r["owner"]), safe(r["company"]),
                        "" if r["score"] is None else r["score"], r["ontime"], r["late"], r["missed"]])
        return Response("\ufeff" + out.getvalue(), mimetype="text/csv", headers={
            "Content-Disposition": f'attachment; filename="on-time-score-{month}.csv"'})

    @app.get("/reports")
    @signed_in(admin=True)
    def reports():
        cfg = settings()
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
        return render_template("reports.html", days=days, d=chosen, opened="day" in request.args,
                               office_day=cfg.clock.is_workday(local.date()),
                               at=f"{cfg.report_time:%I:%M %p}".lstrip("0"), sender=cfg.report_from,
                               to=", ".join(cfg.report_to))

    @app.get("/mailboxes")
    @signed_in(admin=True)
    def mailboxes():
        cfg = settings()
        state = reading(cfg)
        known = {r["name"] for r in state["boxes"]}
        shared = [r for r in store.query("SELECT DISTINCT owner, company FROM message WHERE kind='in' AND ts>? "
                                         "ORDER BY company, owner", (g.now - 60 * 86400,)) if r["owner"] not in known]
        return render_template("mailboxes.html", s=state, shared=shared,
                               lists=[r for r in state["bad"] if "@" not in r["name"]],
                               excluded=[(a, c.name) for c in base_cfg.companies for a in sorted(c.exclude)])

    # Users

    @app.get("/users")
    @signed_in(admin=True)
    def users():
        find, status = request.args.get("find", "").strip()[:80], request.args.get("status", "")
        everyone = store.query("SELECT * FROM user ORDER BY full_name")
        boxes = {r["name"] for r in store.query("SELECT name FROM status")}
        shown = [u for u in everyone if (not status or u["status"] == status) and
                 (not find or find.lower() in f"{u['full_name']} {u['email']} {u['username']}".lower())]
        return render_template("users.html", pending=[u for u in everyone if u["status"] == "pending_approval"],
                               users=shown, find=find, status=status, boxes=boxes,
                               log=store.query("SELECT * FROM audit_log ORDER BY id DESC LIMIT 50"))

    @app.post("/users/<int:user_id>/<action>")
    @signed_in(admin=True, fresh=True)
    def change_user(user_id, action):
        u = accounts.user(user_id)
        if not u or u["id"] == g.user["id"]:
            abort(404)

        def move(before, after):
            """Only one click can win when two happen together."""
            marks = ",".join("?" * len(before))
            return store.run(f"UPDATE user SET status=? WHERE id=? AND status IN ({marks})",
                             (after, u["id"], *before))

        if action == "approve" and move(["pending_approval"], "approved_needs_2fa"):
            store.run("UPDATE user SET approved_by=?, approved_at=? WHERE id=?", (g.user["email"], g.now, u["id"]))
            mailer.send(u["email"], "Your account is approved",
                        "Sign in to finish setting up two-factor authentication.", g.now,
                        link("sign_in"), "Sign in", 3 * 86400)
            done = "approved"
        elif action == "reject" and move(["pending_approval"], "rejected"):
            reason = " ".join(request.form.get("reason", "").split())[:200]
            mailer.send(u["email"], "About your registration",
                        f"Thank you for registering for {wc.app_name}. We could not approve your account."
                        + (f"\n\nReason: {reason}" if reason else "")
                        + "\n\nPlease contact the administrator if you have a question.", g.now)
            done = "rejected"
        elif action == "suspend" and move(["active", "approved_needs_2fa"], "suspended"):
            accounts.end_all(u["id"])
            done = "suspended"
        elif action == "reactivate" and move(["suspended", "rejected"], "active" if u["totp_enabled_at"]
                                             else "approved_needs_2fa"):
            done = "reactivated"
        elif action == "reset-2fa" and u["status"] == "active":
            accounts.reset_2fa(u["id"])
            mailer.send(u["email"], "Your 2FA was reset",
                        "The administrator reset your two-factor authentication. Sign in to set it up again.",
                        g.now, link("sign_in"), "Sign in")
            done = "2fa-reset"
        elif action == "send-again" and u["status"] == "pending_email" and u["password_hash"]:
            send_verify(u)
            done = "sent"
        elif action == "send-again" and u["status"] == "approved_needs_2fa":
            mailer.send(u["email"], "Your account is approved",
                        "Sign in to finish setting up two-factor authentication.", g.now,
                        link("sign_in"), "Sign in", 3 * 86400)
            done = "sent"
        else:
            return go("users", m="changed")
        audit({"2fa-reset": "reset 2FA of", "sent": "sent an email again to"}.get(done, done), u["email"])
        return go("users", m=done)

    # Settings

    def settings_form(cfg):
        return {"start": f"{cfg.clock.start:%H:%M}", "end": f"{cfg.clock.end:%H:%M}",
                "limit_hours": f"{cfg.limit_seconds / 3600:g}", "weekdays": sorted(cfg.clock.weekdays),
                "holidays": "\n".join(d.isoformat() for d in sorted(cfg.clock.holidays)),
                "report_time": f"{cfg.report_time:%H:%M}", "report_to": "\n".join(cfg.report_to),
                "ignore_senders": "\n".join(sorted(cfg.ignore_senders))}

    def show_settings(f, error=None):
        return render_template("settings.html", f=f, error=error, days=[d.title() for d in DAYS],
                               chats=[(c.name, bool(c.chat_webhook)) for c in base_cfg.companies])

    @app.get("/settings")
    @signed_in(admin=True, fresh=True)
    def settings_page():
        return show_settings(settings_form(settings()))

    @app.post("/settings")
    @signed_in(admin=True, fresh=True)
    def save_settings():
        f = {k: request.form.get(k, "") for k in ("start", "end", "limit_hours", "holidays", "report_time",
                                                  "report_to", "ignore_senders")}
        f["weekdays"] = sorted({int(d) for d in request.form.getlist("weekdays") if d in "0123456" and d})

        def lines(name):
            return [x for x in re.split(r"[\s,;]+", f[name].strip().lower()) if x]

        allowed = set(base_cfg.report_to)
        problem = None
        for a in lines("report_to"):
            if not EMAIL.fullmatch(a) or not (a in allowed or matches(a, base_cfg.own_domains)):
                problem = f"{a} is not a company email."
        for a in lines("ignore_senders"):
            if not re.fullmatch(r"([^@\s]+@)?[a-z0-9-]+(\.[a-z0-9-]+)+", a):
                problem = f"{a} is not an email address or a domain."
            elif matches("x@" + a.rpartition("@")[2], base_cfg.own_domains):
                problem = f"{a} is one of your own companies."
        if not lines("report_to"):
            problem = "Please enter at least one email for the report."
        try:
            values = {"start": f["start"], "end": f["end"], "limit_hours": float(f["limit_hours"]),
                      "weekdays": f["weekdays"], "holidays": lines("holidays"), "report_time": f["report_time"],
                      "report_to": lines("report_to"), "ignore_senders": lines("ignore_senders")}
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

    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(405)
    @app.errorhandler(413)
    def not_found(e):
        text = {403: "Only the administrator can open this page."}.get(e.code, "Please check the address.")
        return render_template("message.html", title="We could not open that page", text=text), e.code

    @app.errorhandler(500)
    def broken(e):
        return render_template("message.html", title="Something went wrong",
                               text="Please try again. If it keeps happening, tell your administrator."), 500

    return app




def invite_admin(app, wc, now):
    """Emails the one-hour setup link when the administrator has no password yet."""
    user = app.accounts.ensure_admin(wc.admin_email, now)
    if not user:
        return None
    url = f"{wc.url}/reset/{app.accounts.new_token(user['id'], 'setup', now)}"
    app.mailer.send(user["email"], f"Set up your {wc.app_name} account",
                    "You are the administrator. Choose your username and password with this link. "
                    "It works once, for 1 hour.", now, url, "Set up my account", 3600)
    return url


def admin_link(cfg, store):
    wc = web_config()
    app = create_app(cfg, store, wc)
    url = invite_admin(app, wc, time.time())
    if not url:
        print("The administrator already has a password. Use \"Forgot password?\" on the sign-in page.")
        return 1
    print(f"Open this link within 1 hour, and do not share it:\n{url}")
    return 0


def serve(cfg, store):
    import waitress

    wc = web_config()
    app = create_app(cfg, store, wc)
    if app.accounts.ensure_admin(wc.admin_email, time.time()) and not store.query(
            "SELECT 1 FROM token WHERE kind='setup' AND expires_at>?", (time.time(),)):
        invite_admin(app, wc, time.time())
        log.info("sent the administrator a setup link that works for 1 hour")
    threading.Thread(target=app.mailer.loop, args=(time.time,), daemon=True).start()
    log.info("web app ready on port %d", wc.port)
    waitress.serve(app, host=wc.host, port=wc.port, threads=4, ident=None, max_request_body_size=64 * 1024,
                   connection_limit=100)
    return 0


