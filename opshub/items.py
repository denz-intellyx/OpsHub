"""Client emails as the web app shows them, and the on-time score."""
import hashlib
from collections import defaultdict
from datetime import datetime

from . import engine

CLOSED_DAYS = 30
TABS = ("missed", "wait", "ask", "closed")


def key(owner, rfc_id):
    return hashlib.sha256(f"{owner}\0{rfc_id}".encode()).hexdigest()[:20]


def load(cfg, store, now, waits=None):
    """Every open email, and the ones closed in the last 30 days."""
    waits = engine.conversations(store) if waits is None else waits
    asked = {(r["owner"], r["rfc_id"]): r for r in store.query("SELECT * FROM request")}
    since = now - CLOSED_DAYS * 86400
    missed = {(r["owner"], r["rfc_id"]): r for r in store.query(
        "SELECT * FROM missed WHERE (answered IS NULL AND dismissed IS NULL) "
        "OR COALESCE(answered, 0)>? OR COALESCE(dismissed, 0)>?", (since, since))}
    items = {}

    def add(row, received, state, ended=None, members=()):
        k = (row["owner"], row["rfc_id"])
        seconds = cfg.clock.elapsed(received, ended or now)
        if state == "open":
            state = "missed" if seconds >= cfg.limit_seconds or k in missed else "wait"
        ask = asked.get(k)
        waiting = ask is not None and ask["decided"] is None and state in ("missed", "wait")
        items[k] = {
            "key": key(*k), "owner": k[0], "rfc_id": k[1], "gmail_id": row["gmail_id"],
            "mailbox": row["mailbox"], "company": row["company"], "client": row["client"],
            "client_name": row["client_name"], "subject": row["subject"], "received": received,
            "ended": ended, "state": state,
            "tab": "ask" if waiting else state if state in ("missed", "wait") else "closed",
            "seconds": seconds, "over": seconds - cfg.limit_seconds,
            "due": cfg.clock.due(received, cfg.limit_seconds),
            "warned": missed[k]["warned"] if k in missed else None,
            "ask": ask, "members": set(members) | {k[0], row["mailbox"]},
        }

    for w in waits:
        m = w["first"]
        old = missed.get((m["owner"], m["rfc_id"]))
        if w["answered"] is None and not (old and (old["dismissed"] or old["answered"])):
            add(m, m["ts"], "open", members=[c[0] for c in w["copies"]])
    for k, r in missed.items():
        if k not in items:
            state = "removed" if r["dismissed"] else "late" if r["answered"] else "open"
            add(r, r["received"], state, r["dismissed"] or r["answered"])
    for r in store.query("SELECT * FROM ontime WHERE answered>?", (since,)):
        if (r["owner"], r["rfc_id"]) not in items:
            add(r, r["received"], "ontime", r["answered"])
    return sorted(items.values(), key=lambda i: (
        -i["ended"] if i["ended"] else 0, -i["over"] if not i["ended"] else 0))


def visible(items, user):
    """Staff see their own emails, and shared addresses they are a member of."""
    if user["role"] == "admin":
        return items
    return [i for i in items if user["email"] in i["members"]]


def history(store, item):
    k = (item["owner"], item["rfc_id"])
    lines = [(item["received"], f"{item['client_name'] or item['client']} wrote to {k[0]}")]
    if item["warned"]:
        lines.append((item["warned"], "Ops Hub posted a warning in Google Chat"))
    lines += [(r["ts"], r["text"]) for r in store.query(
        "SELECT * FROM item_event WHERE owner=? AND rfc_id=?", k)]
    ended = {"late": "Answered. Closed as late", "ontime": "Answered. Closed on time",
             "removed": "Removed, no reply needed"}.get(item["state"])
    if ended:
        lines.append((item["ended"], ended))
    return sorted(lines, key=lambda x: x[0])


def event(store, item, now, kind, text):
    store.run("INSERT INTO item_event VALUES (?,?,?,?,?)",
              (item["owner"], item["rfc_id"], now, kind, text))


def month_bounds(cfg, month):
    first = datetime.strptime(month, "%Y-%m").replace(tzinfo=cfg.clock.tz)
    following = first.replace(year=first.year + first.month // 12, month=first.month % 12 + 1)
    return first.timestamp(), following.timestamp()


def scores(cfg, store, month, company=None):
    """On-time score per mailbox, for client emails received in the month."""
    start, end = month_bounds(cfg, month)
    rows = defaultdict(lambda: {"ontime": 0, "late": 0, "missed": 0})
    for r in store.query("SELECT name, company FROM status WHERE name LIKE '%@%'"):
        rows[r["name"], r["company"]]
    for r in store.query("SELECT owner, company, COUNT(*) n FROM ontime WHERE received>=? AND "
                         "received<? GROUP BY owner, company", (start, end)):
        rows[r["owner"], r["company"]]["ontime"] = r["n"]
    for r in store.query("SELECT owner, company, answered IS NOT NULL late, COUNT(*) n FROM missed "
                         "WHERE dismissed IS NULL AND received>=? AND received<? "
                         "GROUP BY owner, company, late", (start, end)):
        rows[r["owner"], r["company"]]["late" if r["late"] else "missed"] = r["n"]
    out = []
    for (owner, name), n in rows.items():
        if company in (None, name):
            total = sum(n.values())
            out.append({"owner": owner, "company": name, **n, "total": total,
                        "score": percent(n["ontime"], total)})
    return sorted(out, key=lambda r: (r["score"] is None, r["score"] or 0, r["owner"]))


def percent(good, total):
    """Rounded down, so 100% always means every email."""
    return None if not total else good * 100 // total
