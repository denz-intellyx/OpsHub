from datetime import datetime
from types import SimpleNamespace
from zoneinfo import ZoneInfo

import pytest

from opshub import engine, notify
from opshub.classify import classify
from opshub.config import ConfigError, load
from opshub.google import Google, GoogleError
from opshub.store import Store

TZ = ZoneInfo("Asia/Manila")
OWN = frozenset({"ours.com", "sister.com"})
ANA, BEN = "ana@ours.com", "ben@ours.com"


def at(day, hour=9, minute=0):  # January 2027: the 4th is a Monday
    return datetime(2027, 1, day, hour, minute, tzinfo=TZ).timestamp()


def mail(sender, to, mid="m1", refs="", **extra):
    h = {"From": sender, "To": to, "Subject": "Quote", "Message-ID": f"<{mid}>", **extra}
    if refs:
        h["References"] = " ".join(f"<{r}>" for r in refs.split())
    return [{"name": k.replace("_", "-"), "value": v} for k, v in h.items()]


class FakeGoogle:
    def __init__(self):
        self.staff = {"Ours": [[ANA, "a@ours.com"], [BEN]], "Sister": []}
        self.names = {ANA: "Ana Reyes", "a@ours.com": "Ana Reyes"}
        self.mail, self.broken, self.spam, self.reads = {}, set(), set(), 0

    def put(self, user, gid, ts, headers, thread="t1", labels=("INBOX",)):
        self.mail.setdefault(user, []).append(
            {"id": gid, "threadId": thread, "internalDate": str(int(ts * 1000)),
             "labelIds": list(labels), "payload": {"headers": headers}})

    def users(self, company):
        if company.name in self.broken:
            raise GoogleError("HTTP 403 not authorized", 403)
        return self.staff[company.name]

    def mailbox(self, user):
        def pages(label=None):
            if user in self.broken:
                raise GoogleError("HTTP 400 failed", 400)
            found = sorted(self.mail.get(user, []), key=lambda m: -int(m["internalDate"]))
            yield [m["id"] for m in found if not label or label in m["labelIds"]]

        def message(gid):
            self.reads += 1
            return next(m for m in self.mail[user] if m["id"] == gid)

        return SimpleNamespace(pages=pages, message=message,
                               labels=lambda gid: ["SPAM"] if gid in self.spam else ["INBOX"])


@pytest.fixture
def cfg(tmp_path):
    text = open("config.example.toml", encoding="utf-8").read()
    text = (text.replace("Company A", "Ours").replace('["example.com"]', '["ours.com"]')
            .replace("Company B", "Sister").replace('["example.org"]', '["sister.com"]')
            .replace("lookback_days = 7", "lookback_days = 20"))
    (tmp_path / "c.toml").write_text(text, encoding="utf-8")
    return load(tmp_path / "c.toml", {"CHAT_WEBHOOK_A": "https://chat/a", "OPSHUB_DB": ":memory:"})


@pytest.fixture
def store():
    return Store(":memory:")


def go(cfg, store, google, now):
    engine.evaluate(cfg, store, google, now, engine.scan(cfg, store, google, now))
    return store.query("SELECT * FROM missed ORDER BY received")


# Office hours

def test_office_hours(cfg):
    e = cfg.clock.elapsed
    assert e(at(4, 8), at(4, 18)) == 10 * 3600
    assert e(at(4, 17), at(5, 9)) == 2 * 3600          # overnight does not count
    assert e(at(8, 17), at(11, 9)) == 2 * 3600         # weekend does not count
    assert e(at(1, 0), at(4, 9)) == 3600               # New Year holiday does not count
    assert e(at(5), at(4)) == 0


# Which emails count

def kind(headers, labels=("INBOX",), **kw):
    return classify(headers, labels, [ANA, "a@ours.com"], {ANA, "a@ours.com", BEN}, OWN, **kw)


@pytest.mark.parametrize("headers,labels,expected", [
    (mail("Joe <joe@client.com>", ANA), (), "in"),
    (mail("joe@client.com", "A <a@ours.com>"), (), "in"),
    (mail("joe@client.com", BEN, Cc=ANA), (), "skip"),
    (mail("joe@client.com", "undisclosed-recipients:;"), (), "skip"),
    (mail(BEN, ANA), (), "skip"),
    (mail("x@sister.com", ANA), (), "skip"),
    (mail(ANA, "joe@client.com"), ("SENT",), "out"),
    (mail(ANA, "joe@client.com", Auto_Submitted="auto-replied"), ("SENT",), "skip"),
    (mail("no-reply@client.com", ANA), (), "skip"),
    (mail("joe@client.com", ANA, List_Unsubscribe="<x>"), (), "skip"),
    (mail("joe@client.com", ANA, Precedence="bulk"), (), "skip"),
    (mail("joe@client.com", ANA), ("CATEGORY_PROMOTIONS",), "skip"),
    (mail("not an address", ANA), (), "skip"),
    (mail("joe@client.com", ANA, Sender="Google Calendar <calendar-notification@google.com>"), (), "skip"),
    (mail("joe@client.com", ANA, Content_Class="urn:content-classes:calendarmessage"), (), "skip"),
])
def test_kind(headers, labels, expected):
    assert kind(headers, labels).kind == expected


def test_shared_address_and_google_group():
    r = kind(mail("Joe via Sales <sales@ours.com>", "sales@ours.com",
                  List_Id="<sales.ours.com>", Precedence="list",
                  X_Original_From="Joe <joe@client.com>"))
    assert (r.kind, r.owner, r.client) == ("in", "sales@ours.com", "joe@client.com")


def test_ignore_and_client_lists():
    m = mail("joe@mail.client.com", ANA)
    assert kind(m, ignore={"client.com"}).kind == "skip"
    assert kind(m, clients={"other.com"}).kind == "skip"
    assert kind(m, clients={"client.com"}).kind == "in"


def test_encoded_headers_are_readable():
    r = kind(mail("=?utf-8?B?Sm9zw6k=?= <j@client.com>", ANA, Subject="=?utf-8?Q?Caf=C3=A9?="))
    assert (r.client_name, r.subject) == ("José", "Café")


# Missed or not

def test_missed_only_after_24_office_hours(cfg, store):
    g = FakeGoogle()
    g.put(ANA, "1", at(4, 8), mail("joe@client.com", ANA))
    assert go(cfg, store, g, at(6, 11, 59)) == []
    [m] = go(cfg, store, g, at(6, 12))
    assert (m["owner"], m["client"], m["answered"]) == (ANA, "joe@client.com", None)


def test_reply_in_time_is_not_missed(cfg, store):
    g = FakeGoogle()
    g.put(ANA, "1", at(4), mail("joe@client.com", ANA))
    g.put(ANA, "2", at(5), mail(ANA, "joe@client.com", "m2", "m1"), labels=("SENT",))
    assert go(cfg, store, g, at(15)) == []


def test_forward_to_colleague_or_supplier_is_not_an_answer(cfg, store):
    g = FakeGoogle()
    g.put(ANA, "1", at(4), mail("joe@client.com", ANA))
    g.put(ANA, "2", at(5), mail(ANA, BEN, "m2", "m1"), labels=("SENT",))
    g.put(ANA, "3", at(5), mail(ANA, "x@supplier.com", "m3", "m1"), labels=("SENT",))
    assert len(go(cfg, store, g, at(15))) == 1


def test_free_mail_needs_the_same_person(cfg, store):
    g = FakeGoogle()
    g.put(ANA, "1", at(4), mail("joe@gmail.com", ANA))
    g.put(ANA, "2", at(5), mail(ANA, "other@gmail.com", "m2", "m1"), labels=("SENT",))
    assert len(go(cfg, store, g, at(15))) == 1


def test_colleague_reply_from_another_mailbox_counts(cfg, store):
    g = FakeGoogle()
    g.put(ANA, "1", at(4), mail("joe@client.com", ANA))
    g.put(BEN, "9", at(5), mail(BEN, "sue@client.com", "m2", "m1"), "other", ("SENT",))
    assert go(cfg, store, g, at(15)) == []


def test_draft_is_not_an_answer(cfg, store):
    g = FakeGoogle()
    g.put(ANA, "1", at(4), mail("joe@client.com", ANA))
    g.put(ANA, "2", at(5), mail(ANA, "joe@client.com", "m2", "m1"), labels=("DRAFT",))
    assert len(go(cfg, store, g, at(15))) == 1
    assert "2" not in store.seen(ANA)


def test_follow_ups_are_one_item_and_a_new_wait_is_another(cfg, store):
    g = FakeGoogle()
    g.put(ANA, "1", at(4), mail("joe@client.com", ANA))
    g.put(ANA, "2", at(5), mail("joe@client.com", ANA, "m2", "m1"))
    [m] = go(cfg, store, g, at(8))
    assert m["rfc_id"] == "<m1>"
    g.put(ANA, "3", at(8, 10), mail(ANA, "joe@client.com", "m3", "m1 m2"), labels=("SENT",))
    g.put(ANA, "4", at(8, 11), mail("joe@client.com", ANA, "m4", "m1 m2 m3"))
    first, second = go(cfg, store, g, at(15))
    assert first["answered"] == at(8, 10) and second["rfc_id"] == "<m4>"


def test_shared_address_counts_once(cfg, store):
    g = FakeGoogle()
    for user in (ANA, BEN):
        g.put(user, "1", at(4), mail("joe@client.com", "sales@ours.com"))
    [m] = go(cfg, store, g, at(15))
    assert m["owner"] == "sales@ours.com"


def test_late_answer_found_after_downtime_is_still_missed(cfg, store):
    g = FakeGoogle()
    g.put(ANA, "1", at(4), mail("joe@client.com", ANA))
    g.put(ANA, "2", at(8), mail(ANA, "joe@client.com", "m2", "m1"), labels=("SENT",))
    [m] = go(cfg, store, g, at(15))
    assert m["answered"] == at(8)


def test_moved_to_spam_is_dropped(cfg, store):
    g = FakeGoogle()
    g.put(ANA, "1", at(4), mail("joe@client.com", ANA))
    go(cfg, store, g, at(4, 10))
    g.spam.add("1")
    assert go(cfg, store, g, at(15)) == []
    assert go(cfg, store, g, at(16)) == []


def test_old_mail_stops_the_scan_and_known_mail_is_not_read_again(cfg, store):
    g = FakeGoogle()
    for i in range(50):
        g.put(ANA, f"old{i}", at(4) - 40 * 86400 - i, mail("joe@client.com", ANA, f"o{i}"))
    g.put(ANA, "1", at(4), mail("joe@client.com", ANA))
    go(cfg, store, g, at(5))
    assert g.reads == 1 + engine.STOP_AFTER_OLD
    go(cfg, store, g, at(5))
    assert g.reads == 1 + 2 * engine.STOP_AFTER_OLD


@pytest.mark.parametrize("broken", [ANA, "Ours"])
def test_unreadable_mailbox_is_reported_not_judged(cfg, store, broken):
    g = FakeGoogle()
    g.put(ANA, "1", at(4), mail("joe@client.com", ANA))
    go(cfg, store, g, at(4, 10))
    g.broken.add(broken)
    assert go(cfg, store, g, at(15)) == []
    text = notify.build_report(cfg, notify.report_data(cfg, store, at(15))).get_body(("plain",)).get_content()
    assert "not complete" in text and "HTTP 40" in text


def test_settled_emails_are_not_looked_at_again(cfg, store):
    g = FakeGoogle()
    g.put(ANA, "1", at(4), mail("joe@client.com", ANA))
    g.put(ANA, "2", at(5), mail(ANA, "joe@client.com", "m2", "m1"), labels=("SENT",))
    go(cfg, store, g, at(5, 10))
    assert engine.conversations(store) == []
    g.put(ANA, "3", at(5, 11), mail("joe@client.com", ANA, "m3", "m1 m2"))
    [m] = go(cfg, store, g, at(15))
    assert m["rfc_id"] == "<m3>"


def test_nothing_is_settled_while_a_mailbox_is_unread(cfg, store):
    g = FakeGoogle()
    g.put(ANA, "1", at(4), mail("joe@client.com", ANA))
    g.put(ANA, "2", at(8), mail(ANA, "joe@client.com", "m2", "m1"), labels=("SENT",))
    g.put(BEN, "9", at(5), mail(BEN, "joe@client.com", "m3", "m1"), "other", ("SENT",))
    g.broken.add(BEN)
    assert len(go(cfg, store, g, at(8, 10))) == 1
    g.broken.clear()
    assert go(cfg, store, g, at(8, 11)) == []  # Ben had answered in time


def test_new_email_after_a_dismissed_one_still_counts(cfg, store):
    g = FakeGoogle()
    g.put(ANA, "1", at(4), mail("joe@client.com", ANA))
    [m] = go(cfg, store, g, at(7))
    assert engine.dismiss(store, m["id"], at(7)) and not engine.dismiss(store, 99, at(7))
    g.put(ANA, "2", at(8), mail("joe@client.com", ANA, "m2", "m1"))
    old, new = go(cfg, store, g, at(15))
    assert old["dismissed"] and new["rfc_id"] == "<m2>" and not new["dismissed"]


# Warning and report

def missed_one(cfg, store, **extra):
    g = FakeGoogle()
    g.put(ANA, "1", at(4), mail("Joe <joe@client.com>", ANA, **extra))
    go(cfg, store, g, at(7))
    return g


def test_chat_warning_is_sent_once_and_retried_on_failure(cfg, store):
    missed_one(cfg, store, Subject="<users/all> *hi*")
    sent = []

    def post(ok):
        return lambda url, json, timeout: sent.append((url, json)) or SimpleNamespace(ok=ok, status_code=500)

    assert notify.warn(cfg, store, at(7), post(False)) == ["Google Chat warning for Ours: HTTP 500"]
    assert notify.warn(cfg, store, at(7), post(True)) == []
    assert notify.warn(cfg, store, at(7), post(True)) == []
    assert len(sent) == 2 and sent[1][0] == "https://chat/a"
    assert "Ana Reyes" in sent[1][1]["text"] and "<" not in sent[1][1]["text"]


class Smtp:
    def __init__(self, fail=False):
        self.sent, self.fail = [], fail

    def __call__(self, cfg):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def send_message(self, m):
        if self.fail:
            raise OSError("down")
        self.sent.append(m)


def test_report(cfg, store):
    missed_one(cfg, store, Subject="<b>Price</b>")
    assert not notify.report_due(cfg, store, at(7, 17, 59))
    assert notify.report_due(cfg, store, at(7, 18))
    with pytest.raises(OSError):
        notify.send_report(cfg, store, at(7, 18), Smtp(fail=True))
    assert notify.report_due(cfg, store, at(7, 18))
    smtp = Smtp()
    notify.send_report(cfg, store, at(7, 18), smtp)
    assert not notify.report_due(cfg, store, at(7, 18, 15))
    [m] = smtp.sent
    assert m["Subject"] == "What was missed today, January 7, 2027"
    assert m["To"] == "owner@example.com"
    text = m.get_body(("plain",)).get_content()
    assert "1 new, 0 still" in text and "Ana Reyes" in text and "joe@client.com" in text
    assert "&lt;b&gt;Price" in m.get_body(("html",)).get_content()
    # next day it moves to the second list
    text = notify.build_report(cfg, notify.report_data(cfg, store, at(8, 18))).get_body(("plain",)).get_content()
    assert "0 new, 1 still" in text
    store.run("UPDATE missed SET dismissed=1")
    assert "0 new, 0 still" in notify.build_report(cfg, notify.report_data(cfg, store, at(8, 18))).get_body(("plain",)).get_content()


def test_no_report_on_weekend_or_holiday(cfg, store):
    assert not notify.report_due(cfg, store, at(9, 19))
    assert not notify.report_due(cfg, store, at(1, 19))


# Google client and settings

def google(responses):
    g = Google.__new__(Google)
    g.gap, g.sleep, g.names = 0, lambda s: None, {}
    calls = []

    def get(url, params, timeout):
        calls.append((url, dict(params)))
        status, body = responses[len(calls) - 1]
        return SimpleNamespace(ok=status == 200, status_code=status, json=lambda: body)

    g.session = lambda user, scope: SimpleNamespace(get=get)
    return g, calls


def test_google_retries_rate_limits_but_not_refusals():
    limited = {"error": {"message": "slow", "errors": [{"reason": "rateLimitExceeded"}]}}
    refused = {"error": {"message": "no", "errors": [{"reason": "forbidden"}]}}
    g, calls = google([(403, limited), (429, {}), (200, {"id": "1"})])
    assert g.mailbox(ANA).message("1") == {"id": "1"} and len(calls) == 3
    g, calls = google([(403, refused)])
    with pytest.raises(GoogleError, match="403 no"):
        g.mailbox(ANA).message("1")
    assert len(calls) == 1


def test_google_lists_active_staff_across_pages():
    g, calls = google([
        (200, {"users": [{"primaryEmail": "Ana@ours.com", "aliases": ["a@ours.com"],
                          "name": {"fullName": "Ana Reyes"}},
                         {"primaryEmail": "x@ours.com", "suspended": True}], "nextPageToken": "p"}),
        (200, {"users": [{"primaryEmail": BEN}]})])
    assert g.users(SimpleNamespace(admin="x")) == [[ANA, "a@ours.com"], [BEN]]
    assert g.names == {ANA: "Ana Reyes", "a@ours.com": "Ana Reyes", BEN: ""}
    assert calls[1][1]["pageToken"] == "p"


def test_messages_are_listed_without_search():
    g, calls = google([(200, {"messages": [{"id": "1"}]})])
    assert list(g.mailbox(ANA).pages()) == [["1"]]
    assert "q" not in calls[0][1]


def test_bad_settings_are_explained(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load(tmp_path / "none.toml")
    (tmp_path / "c.toml").write_text("[office]\n")
    with pytest.raises(ConfigError, match="KeyError"):
        load(tmp_path / "c.toml")


def test_two_companies_must_have_different_names(tmp_path):
    text = open("config.example.toml", encoding="utf-8").read().replace("Company B", "Company A")
    (tmp_path / "c.toml").write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError, match="unique"):
        load(tmp_path / "c.toml", {})
