"""Emails as the web app shows them: the lists, the dashboard numbers and the on-time score."""
import hashlib
from collections import defaultdict
from datetime import datetime, timedelta
from functools import lru_cache

from . import engine
from .classify import kind

CLOSED_DAYS = 30
STATES = {"missed": "No reply", "late": "Answered late", "wait": "Still waiting", "ontime": "Answered on time"}
WEEKS = 6


def key(owner, rfc_id):
    return hashlib.sha256(f"{owner}\0{rfc_id}".encode()).hexdigest()[:20]


def load(cfg, store, now, waits=None, since=None, until=None):
    """Every open email, and the closed ones received from since to until.

    Without since: the ones closed in the last 30 days.
    """
    waits = engine.conversations(store) if waits is None else waits
    if since is None:
        closed, args = "MAX(COALESCE(answered, 0), {})>?", (now - CLOSED_DAYS * 86400,)
    else:
        closed, args = "received>=? AND received<?", (since, until or now + 1)
    missed = {(r["owner"], r["rfc_id"]): r for r in store.query(
        "SELECT * FROM missed WHERE (answered IS NULL AND dismissed IS NULL) OR ("
        + closed.format("COALESCE(dismissed, 0)") + ")", args)}
    items = {}
    kind_of = lru_cache(maxsize=None)(lambda address: kind(address, cfg.suppliers))

    def add(row, received, state, ended=None, by=None):
        k = (row["owner"], row["rfc_id"])
        seconds = cfg.clock.elapsed(received, ended or now)
        if state == "open":
            state = "missed" if seconds >= cfg.limit_seconds or k in missed else "wait"
        items[k] = {
            "key": key(*k), "owner": k[0], "rfc_id": k[1], "gmail_id": row["gmail_id"],
            "mailbox": row["mailbox"], "company": row["company"], "client": row["client"],
            "client_name": row["client_name"], "subject": row["subject"], "received": received,
            "ended": ended, "by": by, "state": state, "kind": kind_of(row["client"]),
            "seconds": seconds, "over": seconds - cfg.limit_seconds,
            "warned": missed[k]["warned"] if k in missed else None,
        }

    for w in waits:
        m = w["first"]
        k = (m["owner"], m["rfc_id"])
        if w["answered"] is None and not (k in missed and (missed[k]["dismissed"] or missed[k]["answered"])):
            add(m, m["ts"], "open")
    for k, r in missed.items():
        if k not in items:
            state = "removed" if r["dismissed"] else "late" if r["answered"] else "open"
            add(r, r["received"], state, r["dismissed"] or r["answered"], r["answered_by"])
    for r in store.query("SELECT * FROM ontime WHERE " + closed.format("0"), args):
        if (r["owner"], r["rfc_id"]) not in items:
            add(r, r["received"], "ontime", r["answered"], r["answered_by"])
    return sorted(items.values(), key=lambda i: (
        -i["ended"] if i["ended"] else 0, -i["over"] if not i["ended"] else 0))


def choose(items, company=None, kind=None, owner=None, since=None, until=None):
    return [i for i in items if (not company or i["company"] == company) and (not kind or i["kind"] == kind)
            and (not owner or i["owner"] == owner) and (since is None or i["received"] >= since)
            and (until is None or i["received"] < until)]


def due(cfg, item):
    return cfg.clock.due(item["received"], cfg.limit_seconds)


def history(store, item, name, me=""):
    """What happened to one email. name: turns an address into a person's name."""
    k = (item["owner"], item["rfc_id"])
    client = item["client_name"] or item["client"]
    lines = [(item["received"], f"{client} wrote to {name(k[0])}")]
    lines += [(r["ts"], f"{client} wrote again") for r in store.query(
        "SELECT DISTINCT ts FROM message WHERE kind='in' AND mailbox=? AND client=? AND ts>? AND ts<? AND "
        "thread_id=(SELECT thread_id FROM message WHERE mailbox=? AND gmail_id=?) ORDER BY ts LIMIT 20",
        (item["mailbox"], item["client"], item["received"], item["ended"] or 1e12,
         item["mailbox"], item["gmail_id"]))]
    if item["warned"]:
        lines.append((item["warned"], "Ops Hub posted a warning in Google Chat"))
    lines += [(r["ts"], r["text"]) for r in store.query(
        "SELECT * FROM item_event WHERE owner=? AND rfc_id=?", k)]
    if item["state"] == "removed":
        lines.append((item["ended"], "You removed it, no reply needed"))
    elif item["ended"]:
        who = item["by"]
        text = "You marked it as answered" if not who else f"{name(who)} replied" if who != me else \
            "You replied" + (f" for {name(k[0])}" if k[0] != me else "")
        lines.append((item["ended"], text + (". Closed as late" if item["state"] == "late" else ". Closed on time")))
    return sorted(lines, key=lambda x: x[0])


def event(store, item, now, kind, text):
    store.run("INSERT INTO item_event VALUES (?,?,?,?,?)",
              (item["owner"], item["rfc_id"], now, kind, text))


def month_bounds(cfg, month):
    first = datetime.strptime(month, "%Y-%m").replace(tzinfo=cfg.clock.tz)
    following = first.replace(year=first.year + first.month // 12, month=first.month % 12 + 1)
    return first.timestamp(), following.timestamp()


def month_before(month):
    return f"{datetime.strptime(month, '%Y-%m') - timedelta(days=1):%Y-%m}"


def percent(good, total):
    """Rounded down, so 100% always means every email."""
    return None if not total else good * 100 // total


def tally(items):
    n = dict.fromkeys(STATES, 0)
    seconds = []
    for i in items:
        if i["state"] in n:
            n[i["state"]] += 1
            if i["ended"]:
                seconds.append(i["seconds"])
    n["total"] = sum(n.values())
    n["average"] = sum(seconds) / len(seconds) if seconds else None
    n["score"] = percent(n["ontime"], n["ontime"] + n["late"] + n["missed"])
    return n


def by_staff(items, everyone=()):
    """One line for each mailbox, the most missed first. everyone: (owner, company) to show even with no email."""
    groups = defaultdict(list, {k: [] for k in everyone})
    for i in items:
        groups[i["owner"], i["company"]].append(i)
    rows = [{"owner": k[0], "company": k[1], **tally(v)} for k, v in groups.items()]
    return sorted(rows, key=lambda r: (-r["missed"], -r["late"], 101 if r["score"] is None else r["score"],
                                       -r["total"], r["owner"]))


def dashboard(cfg, store, now, waits, month, kind, company=None):
    start, end = month_bounds(cfg, month)
    old_start = month_bounds(cfg, month_before(month))[0]
    today = datetime.fromtimestamp(now, cfg.clock.tz).date()
    monday = today - timedelta(days=today.weekday())
    marks = [datetime.combine(monday - timedelta(weeks=n), datetime.min.time(), cfg.clock.tz).timestamp()
             for n in range(WEEKS - 1, -2, -1)]
    found = choose(load(cfg, store, now, waits, min(old_start, marks[0])), company, kind)
    period = choose(found, since=start, until=end)
    boxes = [(r["name"], r["company"]) for r in store.query("SELECT name, company FROM status WHERE name LIKE '%@%'")
             if company in (None, r["company"])]
    before = {(r["owner"], r["company"]): r["score"]
              for r in by_staff(choose(found, since=old_start, until=start))}
    people = by_staff(period, boxes)
    for p in people:
        old = before.get((p["owner"], p["company"]))
        p["trend"] = None if old is None or p["score"] is None else p["score"] - old
    weeks = []
    for a, b in zip(marks, marks[1:]):
        t = tally(choose(found, since=a, until=b))
        weeks.append({"start": a, "missed": t["missed"], "late": t["late"]})
    return {"total": tally(period), "people": people, "weeks": weeks,
            "open": sorted((i for i in found if i["state"] == "missed"), key=lambda i: -i["over"])}


def report(cfg, store, now, waits, since, until, kind, company=None, owner=None):
    """Every email received in the dates, in the order of the report."""
    found = choose(load(cfg, store, now, waits, since, until), company, kind, owner, since, until)
    order = list(STATES)
    return sorted((i for i in found if i["state"] in STATES),
                  key=lambda i: (order.index(i["state"]), -i["over"] if not i["ended"] else -i["received"]))
