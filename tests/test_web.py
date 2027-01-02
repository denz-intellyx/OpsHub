import io
import re
import sqlite3
import zipfile
from contextlib import contextmanager
from types import SimpleNamespace

import pyotp
import pytest
from test_opshub import ANA, BEN, FakeGoogle, at, cfg, mail, store  # noqa: F401

from opshub import engine, export, items, notify
from opshub.config import ConfigError, with_settings
from opshub.web import WebConfig, create_app, invite_owner, web_config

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
        for user, gid, ts, headers, *thread in messages:
            self.google.put(user, gid, ts, headers, thread=thread[0] if thread else gid)
        failed = engine.scan(self.cfg, self.store, self.google, self.now)
        engine.evaluate(self.cfg, self.store, self.google, self.now, failed)

    def owner(self):
        invite_owner(self.app, self.wc, self.now)
        b = self.browser()
        r = b.post(self.link(), username="owner", password=PASSWORD, confirm=PASSWORD)
        assert r.status_code == 303
        b.finish(OWNER)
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

    def sign_in(self, login, password=PASSWORD):
        return self.post("/sign-in", username=login, password=password)

    def finish(self, email):
        """First sign-in, with the QR step."""
        assert self.sign_in(email).location == "/enroll"
        self.w.secrets[email] = re.search(r"<strong>([A-Z2-7 ]+)</strong>", self.text("/enroll"))[1].replace(" ", "")
        r = self.post("/enroll", page="/enroll", code=self.w.code(email))
        assert r.status_code == 200
        return re.findall(r"<li>([A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4})</li>", r.get_data(as_text=True))

    def again(self, email):
        assert self.sign_in(email).location == "/code"
        return self.post("/code", page="/code", code=self.w.code(email))

    def fresh(self):
        return self.post("/confirm", code=self.w.code(OWNER))


@pytest.fixture
def w(cfg, store):  # noqa: F811
    return World(cfg, store)


PAGES = ["/dashboard", "/emails", "/reports", "/reports/missed-emails.xlsx", "/reports/missed-emails.pdf",
         "/mailboxes", "/settings", "/account", "/more"]


def test_first_sign_in(w):
    b = w.browser()
    invite_owner(w.app, w.wc, w.now)
    link = w.link()
    assert w.mails[-1]["To"] == OWNER
    assert b.sign_in(OWNER).status_code == 401  # no password yet
    for bad in ("short", "password password", "leaked phrase number nine"):
        assert b.post(link, username="owner", password=bad, confirm=bad).status_code == 400
    assert b.post(link, username="owner", password=PASSWORD, confirm=PASSWORD).status_code == 303
    assert b.post(link, username="owner", password=PASSWORD, confirm=PASSWORD).status_code == 410
    assert b.sign_in("owner").location == "/enroll"
    assert all(b.get(p).status_code == 303 for p in PAGES)  # nothing opens before 2FA
    assert len(set(b.finish(OWNER))) == 10
    assert all(b.get(p).status_code == 200 for p in PAGES)
    log = [r["action"] for r in w.store.query("SELECT action FROM audit_log")]
    assert {"turned on 2FA", "signed in", "failed sign-in", "extracted a report (PDF)"} <= set(log)


def test_there_is_only_one_login(w):
    b = w.owner()
    for path in ("/register", "/users", "/verify/x"):
        assert b.get(path).status_code == 404
    assert "Create an account" not in w.browser().text("/sign-in")
    for email in ("new@ours.com", ANA):  # staff cannot get a link either
        w.browser().post("/forgot", email=email)
    assert not w.app.mailer.deliver(w.now)
    # A new ADMIN_EMAIL replaces the old login and everything it could open.
    assert w.app.accounts.ensure_owner("next@ours.com", w.now)["status"] == "new"
    assert [u["email"] for u in w.store.query("SELECT email FROM user")] == ["next@ours.com"]
    assert b.get("/dashboard").status_code == 303


def test_sign_in_does_not_reveal_accounts_and_locks(w):
    w.owner()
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
    w.owner()
    b = w.browser()
    b.sign_in(OWNER)
    code = w.code(OWNER)
    assert b.post("/code", page="/code", code=code).location == "/dashboard"
    other = w.browser()
    other.sign_in(OWNER)
    assert other.post("/code", page="/code", code=code).status_code == 401
    for _ in range(4):
        other.sign_in(OWNER)  # the right password must not reset the count
        other.post("/code", page="/code", code="000000")
    assert other.sign_in(OWNER).status_code == 401


def test_recovery_codes(w):
    b, owner = w.browser(), w.owner()
    r = owner.post("/account/codes", code=w.code(OWNER)).get_data(as_text=True)
    code = re.search(r"<li>([A-Z2-7-]{14})</li>", r)[1]
    b.sign_in(OWNER)
    assert b.post("/code", page="/code", code=code.lower(), recovery="1").location == "/dashboard"
    b.sign_in(OWNER)
    assert b.post("/code", page="/code", code=code, recovery="1").status_code == 401


def test_session_ends_after_45_minutes_even_when_active(w):
    b = w.owner()
    for _ in range(4):
        w.now += 11 * 60
        assert b.get("/emails").status_code == 200
    w.now += 61
    assert b.get("/emails").location == "/sign-in?m=ended"
    assert not w.store.query("SELECT 1 FROM session WHERE expires_at>?", (w.now,))


def test_forms_from_other_sites_are_refused(w):
    b = w.owner()
    assert b.post("/sign-out", origin="https://evil.example").status_code == 400
    assert b.c.post("/sign-out", base_url=URL).status_code == 400
    assert w.browser().c.post("/sign-in", base_url=URL, data={"form_mark": ""}).status_code == 400
    assert b.get("/emails").status_code == 200
    r = b.get("/emails")
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"] and r.headers["Cache-Control"] == "no-store"
    cookie = next(v for v in w.browser().get("/sign-in").headers.getlist("Set-Cookie"))
    assert all(x in cookie for x in ("__Host-", "Secure", "HttpOnly", "SameSite=Lax"))


def test_password_reset(w):
    owner, b = w.owner(), w.browser()
    same = b.post("/forgot", email="nobody@ours.com").get_data(as_text=True)
    assert same == b.post("/forgot", email=OWNER).get_data(as_text=True)
    link = w.link()
    new = "four quiet lamps glow"
    b.post(link, password=new, confirm=new)
    assert b.post(link, password=new, confirm=new).status_code == 410
    assert owner.get("/emails").status_code == 303  # signed out everywhere
    assert b.sign_in(OWNER).status_code == 401
    assert b.sign_in(OWNER, new).location == "/code"  # 2FA stays
    b.post("/forgot", email=OWNER)
    link = w.link()
    w.now += 31 * 60
    assert b.get(link).status_code == 410


def test_settings_need_a_new_code(w):
    b = w.owner()
    w.now += 16 * 60
    assert b.get("/settings").location == "/confirm"
    assert b.fresh().location == "/settings"
    assert b.get("/settings").status_code == 200


def test_sign_out_everywhere_and_lost_phone(w):
    one, two = w.owner(), w.browser()
    two.again(OWNER)
    two.post("/account/sign-out-everywhere")
    assert one.get("/dashboard").status_code == two.get("/dashboard").status_code == 303
    w.app.accounts.reset_2fa(w.app.accounts.find(OWNER)["id"])
    assert one.sign_in(OWNER).location == "/enroll"


def test_setup_link_is_not_made_twice(w):
    w.owner()
    assert invite_owner(w.app, w.wc, w.now) is None


def test_actions_on_an_email(w):
    b = w.owner()
    w.scan((ANA, "a1", at(4, 9), mail("Client <c@client.com>", ANA, "a1", Subject="<!channel> *Hi*")),
           (ANA, "a2", at(4, 9, 5), mail("Second <c2@client2.com>", ANA, "a2")))
    one, two = items.key(ANA, "<a1>"), items.key(ANA, "<a2>")
    assert "m=reminded" in b.post(f"/item/{one}/remind").location
    r = b.post(f"/item/{one}/remind", staff=ANA, co="Ours").location
    assert all(x in r for x in (f"item={one}", "m=remind-wait", "staff=", "co=Ours"))  # stays where it was
    assert len(w.chats) == 1 and "<!channel>" not in w.chats[0][1] and "Ana Reyes" in w.chats[0][1]
    page = b.text(f"/emails?tab=wait&item={one}")
    assert "You sent a reminder" in page and "Remind Ana in Chat" in page and "cc=ana%40ours.com" in page
    b.post(f"/item/{one}/remove", shown=str(w.now))
    assert "m=gone" in b.post(f"/item/{one}/remove").location
    b.post(f"/item/{two}/answered", shown=str(w.now))
    w.now += 3600
    w.scan()  # the next read must not bring them back
    found = items.load(w.cfg, w.store, w.now)
    assert {i["key"]: i["state"] for i in found} == {one: "removed", two: "ontime"}
    assert {k: items.tally(found)[k] for k in ("ontime", "missed", "total", "score")} == {
        "ontime": 1, "missed": 0, "total": 1, "score": 100}
    b = w.browser()
    b.again(OWNER)
    assert "You marked it as answered" in b.text("/emails?tab=ontime")


def busy_week(w):
    """Ana: one late, one missed, one on time by the owner. Ben: one waiting. Sales: one missed."""
    w.now = at(12, 9)
    w.scan((ANA, "a1", at(4, 9), mail("Missed Co <c@one.com>", ANA, "a1", Subject="=1+1 <script>alert(1)</script>")),
           (ANA, "a1b", at(5, 9), mail("Missed Co <c@one.com>", ANA, "a1b", refs="a1"), "a1"),
           (ANA, "a2", at(5, 9), mail("d@two.com", ANA, "a2")),
           (BEN, "r2", at(5, 12), mail(BEN, "d@two.com", "r2", refs="a2")),
           (ANA, "a3", at(4, 9), mail("e@three.com", ANA, "a3")),
           (ANA, "r3", at(8, 9), mail("a@ours.com", "e@three.com", "r3", refs="a3")),
           (BEN, "b1", at(11, 9), mail("f@four.com", BEN, "b1")),
           (BEN, "s1", at(4, 10), mail("Vendor <v@vendor.com>", "sales@ours.com", "s1")))


def test_dashboard_numbers(w):
    busy_week(w)
    d = items.dashboard(w.cfg, w.store, w.now, None, "2027-01", "client")
    t = d["total"]
    assert (t["missed"], t["late"], t["ontime"], t["wait"], t["score"]) == (2, 1, 1, 1, 25)
    ana = next(p for p in d["people"] if p["owner"] == ANA)
    assert (ana["missed"], ana["late"], ana["ontime"], ana["score"], ana["trend"]) == (1, 1, 1, 33, None)
    assert ana["average"] == (3 + 40) / 2 * 3600
    assert [(x["missed"], x["late"]) for x in d["weeks"]] == [(0, 0)] * 4 + [(2, 1), (0, 0)]
    assert [i["owner"] for i in d["open"]] == [ANA, "sales@ours.com"]
    # In February nothing came in yet, but old emails with no reply stay on the list.
    later = items.dashboard(w.cfg, w.store, at(12, 9) + 30 * 86400, None, "2027-02", "client")
    assert later["total"]["total"] == 0 and len(later["open"]) == 3


def test_dashboard_and_emails_agree(w):
    busy_week(w)
    b = w.owner()
    page = b.text("/dashboard")
    assert "2 client emails have no reply yet" in page and "Ana Reyes" in page
    for href, n in re.findall(r'<a href="(/emails\?tab=\w+[^"]*)"><span class="state">.*?<strong>(\d+)</strong>', page, re.S):
        tab = re.search(r'aria-current="true">[^<]*?(\d+)</a>', b.text(href.replace("&amp;", "&")).split('class="filter"')[1])
        assert tab[1] == n, href
    page = b.text(f"/emails?staff={ANA}&item={items.key(ANA, '<a1>')}")
    assert "Ana Reyes has 1 client email with no reply" in page and "wrote again" in page and "Vendor" not in page
    page = b.text("/emails?tab=ontime")
    assert f"{BEN} replied. Closed on time" in page


def test_owner_reply_is_named(w):
    w.google.staff["Ours"].append([OWNER])
    w.scan((ANA, "a1", at(4, 9), mail("c@client.com", ANA, "a1", Cc=OWNER)),
           (OWNER, "r1", at(4, 11), mail(OWNER, "c@client.com", "r1", refs="a1")))
    assert "You replied for Ana Reyes. Closed on time" in w.owner().text("/emails?tab=ontime")


def test_suppliers_have_their_own_list(w):
    busy_week(w)
    b = w.owner()
    sales = items.key("sales@ours.com", "<s1>")
    assert "Vendor" in b.text("/dashboard")
    assert "m=supplier" in b.post(f"/item/{sales}/move").location
    assert w.store.settings() == {"suppliers": ["vendor.com"]}
    assert "Vendor" not in b.text("/dashboard") and "Vendor" in b.text("/dashboard?kind=supplier")
    cfg = with_settings(w.cfg, w.store.settings())
    w.chats.clear()
    notify.warn(cfg, w.store, w.now, post=lambda url, json, timeout: (
        w.chats.append(json["text"]), SimpleNamespace(ok=True))[1])
    assert "Missed Co" in w.chats[0] and "Vendor" not in w.chats[0]
    assert [r["who"] for r in notify.report_data(cfg, w.store, w.now)["new"]] == ["Ana Reyes", "Ana Reyes"]
    b.post(f"/item/{sales}/move", kind="supplier")
    assert w.store.settings() == {"suppliers": []} and "Vendor" in b.text("/dashboard")


def test_excel_and_pdf_reports(w):
    busy_week(w)
    b = w.owner()
    r = b.get("/reports/missed-emails.xlsx?from=2027-01-01&to=2027-01-31")
    assert "missed-emails-2027-01-01-to-2027-01-12.xlsx" in r.headers["Content-Disposition"]
    z = zipfile.ZipFile(io.BytesIO(r.data))
    sheets = [z.read(f"xl/worksheets/sheet{n}.xml").decode() for n in (1, 2)]
    assert sheets[0].count("<row ") == 6 and "<f>" not in sheets[0] + sheets[1]  # 5 emails, never a formula
    assert "=1+1 &lt;script&gt;" in sheets[0] and "Ana Reyes" in sheets[1]
    assert sheets[0].index("No reply") < sheets[0].index("Answered late") < sheets[0].index("Answered on time")
    only = b.get("/reports/missed-emails.xlsx?state=missed&staff=" + ANA)
    z = zipfile.ZipFile(io.BytesIO(only.data))
    assert z.read("xl/worksheets/sheet1.xml").decode().count("<row ") == 2
    assert "<v>0.33</v>" in z.read("xl/worksheets/sheet2.xml").decode()  # the score still counts every email
    assert b.get("/reports/missed-emails.pdf?state=missed").data.startswith(b"%PDF")
    page = b.text("/reports?co=Ours&state=missed&state=late")
    assert "3 emails in this report" in page and "&lt;script&gt;" in page
    assert "2 with no reply, 1 answered late" in b.text("/reports?show=pdf")
    assert "0 emails in this report" in b.text("/reports?from=2026-01-01&to=2026-02-01")
    for odd in ("from=x&to=y", "from=2027-01-20&to=2027-01-02", "from=0001-01-01&month=2026-12", "staff=nobody&co=x"):
        assert b.get("/reports?" + odd).status_code == 200
    assert b.get("/reports/missed-emails.csv").status_code == 404


def test_a_report_that_is_too_big_is_refused(w, monkeypatch):
    busy_week(w)
    monkeypatch.setattr(export, "MAX_EMAILS", 2)
    b = w.owner()
    assert "Too many emails" in b.text("/reports")
    assert "m=too-many" in b.get("/reports/missed-emails.xlsx").location


def test_pdf_handles_any_text(w):
    w.scan((ANA, "a1", at(4, 9), mail("\u0928\u092e <c@client.com>", ANA, "a1", Subject="\U0001f600 ₱500 Peña " + "x" * 400)))
    assert w.owner().get("/reports/missed-emails.pdf").data.startswith(b"%PDF")


def test_pages_say_when_the_list_is_not_complete(w):
    b = w.owner()
    assert "Waiting for the mailbox reader" in b.text("/dashboard")
    w.google.broken = {BEN}
    w.scan()
    assert "in the mailboxes we could read" in b.text("/dashboard")
    assert "1 of 2 staff mailboxes" in b.text("/mailboxes")
    b = w.browser()
    w.now += 2 * 3600
    b.again(OWNER)
    assert "This list may be old" in b.text("/emails") and "may be old" in b.text("/dashboard")


def test_all_pages_open(w):
    b = w.owner()
    w.scan((ANA, "a1", at(4, 9), mail("=cmd <c@client.com>", ANA, "a1", Subject="<script>alert(1)</script>")))
    for p in PAGES + ["/emails?tab=wait", "/emails?tab=removed", "/emails?month=2026-11", "/dashboard?month=2099-01",
                      "/dashboard?month=2026-12&kind=supplier&co=Sister", "/reports?show=pdf&kind=supplier"]:
        r = b.get(p)
        assert r.status_code == 200, p
        assert b"<script>alert" not in r.data
    assert b.get("/nothing").status_code == 404
    assert w.browser().get("/health").data == b"ok"


def test_report_copy_is_kept(w):
    b = w.owner()
    w.scan((ANA, "a1", at(4, 9), mail("c@client.com", ANA, "a1", Subject="Old quote")))
    w.now = at(6, 18, 1)
    w.scan()

    @contextmanager
    def smtp(_):
        yield SimpleNamespace(send_message=w.mails.append)

    notify.send_report(w.cfg, w.store, w.now, smtp)
    b = w.browser()
    b.again(OWNER)
    page = b.text("/reports?day=2027-01-06")
    assert "Old quote" in page and "Status: Sent" in page


def test_settings(w):
    b = w.owner()
    good = {"start": "09:00", "end": "17:00", "limit_hours": "16", "weekdays": ["0", "1"], "report_time": "17:30",
            "holidays": "2027-12-25", "report_to": "boss@ours.com", "ignore_senders": "jobs.com",
            "suppliers": "supplier.com"}
    for bad in ({"report_to": "x@gmail.com"}, {"end": "08:00"}, {"holidays": "Christmas"}, {"weekdays": []},
                {"limit_hours": "nan"}, {"ignore_senders": "ours.com"}, {"suppliers": "ours.com"}, {"start": "zz"}):
        assert b.post("/settings", **{**good, **bad}).status_code == 400, bad
    assert w.store.settings() == {}
    assert "m=saved" in b.post("/settings", **good).location
    page = b.text("/settings")
    assert 'value="17:30"' in page and "supplier.com" in page


def test_web_config():
    good = {"OPSHUB_URL": URL, "OPSHUB_SECRET": "x" * 32, "ADMIN_EMAIL": OWNER}
    assert web_config(good).session_minutes == 45
    for bad in ({"OPSHUB_URL": "http://ops.example.com"}, {"OPSHUB_SECRET": "short"}, {"ADMIN_EMAIL": ""},
                {"SESSION_TIMEOUT_MINUTES": "x"}, {"SESSION_TIMEOUT_MINUTES": "0"}):
        with pytest.raises(ConfigError):
            web_config({**good, **bad})


def test_nothing_secret_is_stored_as_text(w):
    w.owner()
    dump = "\n".join(w.store.db.iterdump()) if isinstance(w.store.db, sqlite3.Connection) else ""
    for secret in [PASSWORD, *w.secrets.values()]:
        assert secret not in dump
