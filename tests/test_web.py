import re
import sqlite3
from contextlib import contextmanager
from types import SimpleNamespace

import pyotp
import pytest
from test_opshub import ANA, BEN, FakeGoogle, at, cfg, mail, store  # noqa: F401

from opshub import engine, items, notify
from opshub.config import ConfigError
from opshub.web import WebConfig, create_app, invite_admin, web_config

URL, OWNER = "https://ops.example.com", "owner@ours.com"
PASSWORD = "seven green boats sail"


class World:
    """The app, a clock that tests can move, and what was sent."""

    def __init__(self, cfg, store):
        self.now, self.mails, self.chats, self.secrets = at(5, 9), [], [], {}
        self.cfg, self.store, self.google = cfg, store, FakeGoogle()
        self.wc = WebConfig(url=URL, secret="s" * 32, admin_email=OWNER)

        @contextmanager
        def connect(_):
            yield SimpleNamespace(send_message=self.mails.append)

        def post(url, json, timeout):
            self.chats.append((url, json["text"]))
            return SimpleNamespace(ok=True, status_code=200)

        self.app = create_app(cfg, store, self.wc, clock=lambda: self.now, post=post, connect=connect,
                              breached=lambda p: p == "leaked phrase number nine")

    def browser(self):
        return Browser(self)

    def link(self):
        self.app.mailer.deliver(self.now)
        body = self.mails[-1].get_body(("plain",)).get_content()
        return re.search(re.escape(URL) + r"(\S+)", body)[1]

    def code(self, email):
        self.now += 30  # a code works only once
        return pyotp.TOTP(self.secrets[email]).at(self.now)

    def scan(self, *messages):
        for user, gid, ts, headers in messages:
            self.google.put(user, gid, ts, headers, thread=gid)
        failed = engine.scan(self.cfg, self.store, self.google, self.now)
        engine.evaluate(self.cfg, self.store, self.google, self.now, failed)

    def admin(self):
        invite_admin(self.app, self.wc, self.now)
        b = self.browser()
        r = b.post(self.link(), username="owner", password=PASSWORD, confirm=PASSWORD)
        assert r.status_code == 303
        b.finish(OWNER)
        return b

    def staff(self, admin, email=ANA, name="Ana Reyes"):
        b = self.browser()
        b.register(email, name)
        b.post(self.link(), password=PASSWORD)
        uid = self.app.accounts.find(email)["id"]
        admin.fresh()
        assert "approved" in admin.post(f"/users/{uid}/approve").location
        b.finish(email)
        return b


class Browser:
    def __init__(self, world):
        self.w, self.c = world, world.app.test_client()

    def get(self, path, **kw):
        return self.c.get(path, base_url=URL, **kw)

    def text(self, path):
        return self.get(path).get_data(as_text=True)

    def post(self, path, origin=URL, page="/sign-in", **form):
        html = self.text(page)
        mark = re.search(r'name="form_mark" value="([^"]+)"', html)
        if not mark:  # signed in already
            mark = re.search(r'name="form_mark" value="([^"]+)"', self.text("/account"))
        return self.c.post(path, data={"form_mark": mark[1], **form}, base_url=URL, headers={"Origin": origin})

    def register(self, email=ANA, name="Ana Reyes", password=PASSWORD, username=None):
        return self.post("/register", full_name=name, email=email, username=username or email.split("@")[0],
                         password=password, confirm=password)

    def sign_in(self, login, password=PASSWORD):
        return self.post("/sign-in", username=login, password=password)

    def finish(self, email):
        """First sign-in after approval, with the QR step."""
        assert self.sign_in(email).location == "/enroll"
        self.w.secrets[email] = re.search(r"<strong>([A-Z2-7 ]+)</strong>", self.text("/enroll"))[1].replace(" ", "")
        r = self.post("/enroll", page="/enroll", code=self.w.code(email))
        assert r.status_code == 200
        return re.findall(r"<li>([A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4})</li>", r.get_data(as_text=True))

    def again(self, email):
        assert self.sign_in(email).location == "/code"
        return self.post("/code", page="/code", code=self.w.code(email))

    def fresh(self):
        return self.post("/confirm", next="change_user", code=self.w.code(OWNER))


@pytest.fixture
def w(cfg, store):  # noqa: F811
    return World(cfg, store)


PAGES = ["/today", "/kpi", "/kpi.csv", "/reports", "/mailboxes", "/users", "/settings", "/account", "/more"]


def test_account_from_register_to_active(w):
    admin = w.admin()
    b = w.browser()
    assert "Check your inbox" in b.register().get_data(as_text=True)
    link = w.link()
    assert link.startswith("/verify/") and w.mails[-1]["To"] == ANA
    assert "confirm your email first" in b.sign_in("ana").get_data(as_text=True)
    assert "Confirm my email" in b.text(link)  # opening the link changes nothing
    assert b.post(link, password="not the right one").status_code == 401
    assert "waiting for admin approval" in b.post(link, password=PASSWORD).get_data(as_text=True)
    assert b.post(link, password=PASSWORD).status_code == 410
    w.app.mailer.deliver(w.now)
    assert w.mails[-1]["To"] == OWNER and ANA in w.mails[-1].get_body(("plain",)).get_content()
    assert "waiting for admin approval" in b.sign_in("ana").get_data(as_text=True)
    assert all(b.get(p).status_code == 303 for p in PAGES)
    uid = w.app.accounts.find(ANA)["id"]
    admin.post(f"/users/{uid}/approve")
    assert b.sign_in(ANA).location == "/enroll"
    assert all(b.get(p).status_code == 303 for p in PAGES)  # still nothing before 2FA
    codes = b.finish(ANA)
    assert len(set(codes)) == 10
    assert b.get("/today").status_code == 200
    log = [r["action"] for r in w.store.query("SELECT action FROM audit_log")]
    assert {"registered", "confirmed the email", "approved", "turned on 2FA", "signed in", "failed sign-in"} <= set(log)


def test_register_rules(w):
    b = w.browser()
    assert "company email" in b.register("someone@gmail.com").get_data(as_text=True)
    assert "at least 12" in b.register(password="short").get_data(as_text=True)
    assert "easy to guess" in b.register(password="password password").get_data(as_text=True)
    assert "easy to guess" in b.register(password="reyes loves long walks").get_data(as_text=True)
    assert "data leak" in b.register(password="leaked phrase number nine").get_data(as_text=True)
    assert not w.store.query("SELECT 1 FROM user")
    # An unconfirmed registration by someone else does not hold the address.
    b.register(password="a stranger chose this one", username="stranger")
    b.register()
    assert b.post(w.link(), password=PASSWORD).status_code == 200
    # Registering an address that has an account shows the same page and changes nothing.
    r = b.register(password="another long phrase here")
    assert "Check your inbox" in r.get_data(as_text=True)
    w.link()
    assert w.mails[-1]["Subject"] == "You already have an account"
    assert "waiting for admin approval" in b.sign_in(ANA).get_data(as_text=True)


def test_sign_in_does_not_reveal_accounts_and_locks(w):
    w.admin()
    b = w.browser()
    unknown = b.sign_in("nobody@ours.com").get_data(as_text=True).replace("nobody@ours.com", "X")
    wrong = b.sign_in(OWNER, "wrong").get_data(as_text=True).replace(OWNER, "X")
    strip = lambda t: re.sub(r'value="[^"]*"', "", t)  # noqa: E731
    assert strip(unknown) == strip(wrong) and "Incorrect username or password" in wrong
    for _ in range(4):
        b.sign_in(OWNER, "wrong")
    assert b.sign_in(OWNER).status_code == 401  # the right password waits too
    w.app.mailer.deliver(w.now)
    assert "paused" in w.mails[-1]["Subject"]
    w.now += 15 * 60 + 1
    assert b.sign_in("OWNER").location == "/code"


def test_wrong_codes_lock_and_a_code_works_once(w):
    w.admin()
    b = w.browser()
    b.sign_in(OWNER)
    code = w.code(OWNER)
    assert b.post("/code", page="/code", code=code).location == "/today"
    other = w.browser()
    other.sign_in(OWNER)
    assert other.post("/code", page="/code", code=code).status_code == 401
    for _ in range(4):
        other.sign_in(OWNER)  # the right password must not reset the count
        other.post("/code", page="/code", code="000000")
    assert other.sign_in(OWNER).status_code == 401


def test_recovery_codes(w):
    b, admin = w.browser(), w.admin()
    r = admin.post("/account/codes", code=w.code(OWNER)).get_data(as_text=True)
    code = re.search(r"<li>([A-Z2-7-]{14})</li>", r)[1]
    b.sign_in(OWNER)
    assert b.post("/code", page="/code", code=code.lower(), recovery="1").location == "/today"
    b.sign_in(OWNER)
    assert b.post("/code", page="/code", code=code, recovery="1").status_code == 401


def test_session_ends_after_45_minutes_even_when_active(w):
    b = w.admin()
    for _ in range(4):
        w.now += 11 * 60
        assert b.get("/today").status_code == 200
    w.now += 61
    assert b.get("/today").location == "/sign-in?m=ended"
    assert not w.store.query("SELECT 1 FROM session WHERE expires_at>?", (w.now,))


def test_forms_from_other_sites_are_refused(w):
    b = w.admin()
    assert b.post("/sign-out", origin="https://evil.example").status_code == 400
    assert b.c.post("/sign-out", base_url=URL).status_code == 400
    assert w.browser().c.post("/sign-in", base_url=URL, data={"form_mark": ""}).status_code == 400
    assert b.get("/today").status_code == 200
    r = b.get("/today")
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"] and r.headers["Cache-Control"] == "no-store"
    cookie = next(v for v in w.browser().get("/sign-in").headers.getlist("Set-Cookie"))
    assert all(x in cookie for x in ("__Host-", "Secure", "HttpOnly", "SameSite=Lax"))


def test_password_reset(w):
    admin = w.admin()
    ana = w.staff(admin)
    b = w.browser()
    same = b.post("/forgot", email="nobody@ours.com").get_data(as_text=True)
    assert same == b.post("/forgot", email=ANA).get_data(as_text=True)
    link = w.link()
    new = "four quiet lamps glow"
    b.post(link, password=new, confirm=new)
    assert b.post(link, password=new, confirm=new).status_code == 410
    assert ana.get("/today").status_code == 303  # signed out everywhere
    assert b.sign_in(ANA).status_code == 401
    assert b.sign_in(ANA, new).location == "/code"  # 2FA stays
    b.post("/forgot", email=ANA)
    link = w.link()
    w.now += 31 * 60
    assert b.get(link).status_code == 410


def test_admin_changes_need_a_new_code(w):
    admin = w.admin()
    ana = w.staff(admin)
    uid = w.app.accounts.find(ANA)["id"]
    w.now += 16 * 60
    assert admin.post(f"/users/{uid}/suspend").location.startswith("/confirm")
    assert ana.get("/today").status_code == 200
    admin.fresh()
    admin.post(f"/users/{uid}/suspend")
    assert ana.get("/today").status_code == 303
    assert "not active" in ana.sign_in(ANA).get_data(as_text=True)
    admin.post(f"/users/{uid}/reactivate")
    assert ana.again(ANA).location == "/today"
    admin.post(f"/users/{uid}/reset-2fa")
    assert ana.get("/today").status_code == 303
    assert ana.sign_in(ANA).location == "/enroll"


def test_reject_sends_a_notice(w):
    admin, b = w.admin(), w.browser()
    b.register()
    b.post(w.link(), password=PASSWORD)
    uid = w.app.accounts.find(ANA)["id"]
    admin.post(f"/users/{uid}/reject", reason="Not in the team")
    w.app.mailer.deliver(w.now)
    assert "Not in the team" in w.mails[-1].get_body(("plain",)).get_content()
    assert "not active" in b.sign_in(ANA).get_data(as_text=True)
    assert "m=changed" in admin.post(f"/users/{uid}/approve").location


def test_admin_link_is_not_made_twice(w):
    w.admin()
    assert invite_admin(w.app, w.wc, w.now) is None


def test_staff_see_only_their_own_emails(w):
    admin = w.admin()
    ana = w.staff(admin)
    w.now = at(7, 18, 1)
    admin, ana = w.browser(), w.browser()
    admin.again(OWNER), ana.again(ANA)
    w.scan((ANA, "a1", at(5, 9), mail("Client One <c1@client.com>", ANA, "a1", Subject="For Ana")),
           (BEN, "b1", at(5, 9), mail("Client Two <c2@client.com>", BEN, "b1", Subject="For Ben")),
           (ANA, "s1", at(5, 10), mail("Client Three <c3@client.com>", "sales@ours.com", "s1", Subject="For sales")))
    page = ana.text("/today")
    assert "For Ana" in page and "For sales" in page and "For Ben" not in page
    assert "For Ben" in admin.text("/today")
    key = items.key(BEN, "<b1>")
    for name in ("remind", "remove", "answered", "keep"):
        assert ana.post(f"/item/{key}/{name}").status_code == 403
    assert "m=gone" in ana.post(f"/item/{key}/ask").location
    assert not w.store.query("SELECT 1 FROM request")
    for path in ("/reports", "/mailboxes", "/users", "/settings", "/kpi.csv"):
        assert ana.get(path).status_code == 403
    assert BEN not in ana.text("/kpi")


def test_actions_on_an_email(w):
    admin = w.admin()
    ana = w.staff(admin)
    w.scan((ANA, "a1", at(4, 9), mail("Client <c@client.com>", ANA, "a1", Subject="<!channel> *Hi*")),
           (ANA, "a2", at(4, 9, 5), mail("Second <c2@client.com>", ANA, "a2")))
    one, two = items.key(ANA, "<a1>"), items.key(ANA, "<a2>")
    assert "m=reminded" in admin.post(f"/item/{one}/remind").location
    assert f"item={one}" in admin.post(f"/item/{one}/remind").location  # stays on the same email
    assert "m=remind-wait" in admin.post(f"/item/{one}/remind").location
    assert len(w.chats) == 1 and "<!channel>" not in w.chats[0][1] and "Ana Reyes" in w.chats[0][1]
    ana.post(f"/item/{one}/ask", reason="Only a thank you")
    page = admin.text("/today?tab=ask")
    assert "Only a thank you" in page and "Agree, remove it" in page
    admin.post(f"/item/{one}/keep")
    assert "A reply is needed" in ana.text(f"/today?tab=wait&item={one}")
    admin.post(f"/item/{one}/remove", shown=str(w.now))
    assert "m=gone" in admin.post(f"/item/{one}/remove").location
    admin.post(f"/item/{two}/answered", shown=str(w.now))
    w.now += 3600
    w.scan()  # the next read must not bring them back
    found = {i["key"]: i["state"] for i in items.load(w.cfg, w.store, w.now)}
    assert found == {one: "removed", two: "ontime"}
    row = next(r for r in items.scores(w.cfg, w.store, "2027-01") if r["owner"] == ANA)
    assert (row["ontime"], row["late"], row["missed"], row["score"]) == (1, 0, 0, 100)


def test_scores_count_late_and_missed(w):
    w.now = at(12, 9)
    w.scan((ANA, "a1", at(4, 9), mail("c@client.com", ANA, "a1")),
           (ANA, "a2", at(5, 9), mail("d@client.com", ANA, "a2")),
           (ANA, "a3", at(4, 9), mail("e@client.com", ANA, "a3")),
           (ANA, "r2", at(5, 12), mail(ANA, "d@client.com", "r2", refs="a2")),
           (ANA, "r3", at(8, 9), mail(ANA, "e@client.com", "r3", refs="a3")))
    row = next(r for r in items.scores(w.cfg, w.store, "2027-01") if r["owner"] == ANA)
    assert (row["ontime"], row["late"], row["missed"], row["score"]) == (1, 1, 1, 33)
    assert items.scores(w.cfg, w.store, "2026-12")[0]["score"] is None
    states = sorted(i["state"] for i in items.load(w.cfg, w.store, w.now))
    assert states == ["late", "missed", "ontime"]


def test_pages_say_when_the_list_is_not_complete(w):
    admin = w.admin()
    assert "Waiting for the mailbox reader" in admin.text("/today")
    w.google.broken = {BEN}
    w.scan()
    assert "in the mailboxes we could read" in admin.text("/today")
    assert "1 of 2 staff mailboxes" in admin.text("/mailboxes")
    admin = w.browser()
    w.now += 2 * 3600
    admin.again(OWNER)
    assert "This list may be old" in admin.text("/today")


def test_all_pages_open(w):
    admin = w.admin()
    w.scan((ANA, "a1", at(4, 9), mail("=cmd <c@client.com>", ANA, "a1", Subject="<script>alert(1)</script>")))
    for p in PAGES + ["/today?tab=wait", "/today?tab=closed", "/kpi?month=2026-11", "/kpi?month=2099-01"]:
        r = admin.get(p)
        assert r.status_code == 200, p
        assert "<script>alert" not in r.get_data(as_text=True)
    assert admin.get("/nothing").status_code == 404
    assert w.browser().get("/health").data == b"ok"


def test_report_copy_is_kept(w):
    admin = w.admin()
    w.scan((ANA, "a1", at(4, 9), mail("c@client.com", ANA, "a1", Subject="Old quote")))
    w.now = at(6, 18, 1)
    w.scan()

    @contextmanager
    def smtp(_):
        yield SimpleNamespace(send_message=w.mails.append)

    notify.send_report(w.cfg, w.store, w.now, smtp)
    admin = w.browser()
    admin.again(OWNER)
    page = admin.text("/reports?day=2027-01-06")
    assert "Old quote" in page and "Status: Sent" in page


def test_settings(w):
    admin = w.admin()
    good = {"start": "09:00", "end": "17:00", "limit_hours": "16", "weekdays": ["0", "1"], "report_time": "17:30",
            "holidays": "2027-12-25", "report_to": "boss@ours.com", "ignore_senders": "supplier.com"}
    for bad in ({"report_to": "x@gmail.com"}, {"end": "08:00"}, {"holidays": "Christmas"}, {"weekdays": []},
                {"limit_hours": "nan"}, {"ignore_senders": "ours.com"}, {"start": "zz"}):
        assert admin.post("/settings", **{**good, **bad}).status_code == 400, bad
    assert w.store.settings() == {}
    assert "m=saved" in admin.post("/settings", **good).location
    page = admin.text("/settings")
    assert 'value="17:30"' in page and "supplier.com" in page


def test_web_config():
    good = {"OPSHUB_URL": URL, "OPSHUB_SECRET": "x" * 32, "ADMIN_EMAIL": OWNER}
    assert web_config(good).session_minutes == 45
    for bad in ({"OPSHUB_URL": "http://ops.example.com"}, {"OPSHUB_SECRET": "short"}, {"ADMIN_EMAIL": ""},
                {"SESSION_TIMEOUT_MINUTES": "x"}, {"SESSION_TIMEOUT_MINUTES": "0"}):
        with pytest.raises(ConfigError):
            web_config({**good, **bad})


def test_nothing_secret_is_stored_as_text(w):
    w.staff(w.admin())
    dump = "\n".join(w.store.db.iterdump()) if isinstance(w.store.db, sqlite3.Connection) else ""
    for secret in [PASSWORD, *w.secrets.values()]:
        assert secret not in dump
