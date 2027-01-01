"""Scan mailboxes, then work out which client emails passed the limit unanswered."""
import json
import logging
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

from .classify import classify, same_client
from .google import GoogleError

log = logging.getLogger("opshub")
SKIPPED_KEEP_DAYS = 60
WORKERS = 2  # mailboxes read at the same time
STOP_AFTER_OLD = 5


def scan_mailbox(cfg, store, google, company, me, mailboxes, now):
    user = me[0]
    cutoff = now - cfg.lookback_days * 86400
    box = google.mailbox(user)
    seen = store.seen(user, cutoff - 30 * 86400)
    drafts = {i for page in box.pages("DRAFT") for i in page}
    old_in_a_row = 0
    for page in box.pages():
        for gmail_id in page:
            if gmail_id in drafts:
                continue
            ts = seen.get(gmail_id)
            if ts is None:
                try:
                    m = box.message(gmail_id)
                except GoogleError as e:
                    if e.status == 404:  # deleted since it was listed
                        continue
                    raise
                ts = int(m["internalDate"]) / 1000
                labels = m.get("labelIds", [])
                if ts >= cutoff and "DRAFT" not in labels:
                    record = classify(m.get("payload", {}).get("headers", []), labels, me,
                                      mailboxes, cfg.own_domains, cfg.ignore_senders,
                                      cfg.client_domains)
                    store.add(user, company.name, gmail_id, m["threadId"], ts, record)
            # Newest come first, so a run of old ones means the rest are older.
            old_in_a_row = old_in_a_row + 1 if ts < cutoff else 0
            if old_in_a_row == STOP_AFTER_OLD:
                return


def scan(cfg, store, google, now):
    """Read every mailbox. Returns the mailboxes that could not be read."""
    jobs, failed = [], set()
    for company in cfg.companies:
        name = f"{company.name} staff list"
        try:
            users = google.users(company)
            store.save_people({a: google.names.get(a) for me in users for a in me})
            store.set_status(name, company.name, now)
        except GoogleError as e:
            log.error("%s: %s", name, e)
            store.set_status(name, company.name, now, str(e))
            failed |= {r["name"] for r in
                       store.query("SELECT name FROM status WHERE company=?", (company.name,))}
            continue
        jobs += [(company, me) for me in users if me[0] not in company.exclude]
        # Forget the health of mailboxes that were removed, suspended or excluded.
        active = {name} | {me[0] for c, me in jobs if c is company}
        for r in store.query("SELECT name FROM status WHERE company=?", (company.name,)):
            if r["name"] not in active:
                store.run("DELETE FROM status WHERE name=?", (r["name"],))
    mailboxes = {a for _, me in jobs for a in me}

    def work(job):
        company, me = job
        try:
            scan_mailbox(cfg, store, google, company, me, mailboxes, now)
            store.set_status(me[0], company.name, now)
        except Exception as e:  # one bad mailbox must not stop the others
            log.error("%s: %s", me[0], e, exc_info=not isinstance(e, GoogleError))
            store.set_status(me[0], company.name, now, str(e) or type(e).__name__)
            return me[0]

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        failed |= {f for f in pool.map(work, jobs) if f}
    keep = max(SKIPPED_KEEP_DAYS, cfg.lookback_days + 1)
    store.run("DELETE FROM message WHERE kind='skip' AND ts<?", (now - keep * 86400,))
    log.info("scanned %d mailboxes, %d with errors", len(jobs), len(failed))
    return failed


def conversations(store):
    """One entry per wait: the client's first unanswered email up to our next reply.

    Only looks at client emails that are not settled yet, and replies newer than those.
    """
    pending = store.query("SELECT * FROM message WHERE kind='in' AND settled=0 ORDER BY ts, mailbox")
    if not pending:
        return []
    by_thread, by_ref = defaultdict(list), defaultdict(list)
    for r in store.query("SELECT mailbox, thread_id, ts, owner, parties, refs FROM message "
                         "WHERE kind='out' AND ts>?", (pending[0]["ts"],)):
        reply = (r["ts"], r["owner"], json.loads(r["parties"]))
        by_thread[r["mailbox"], r["thread_id"]].append(reply)
        for ref in json.loads(r["refs"]):
            by_ref[ref].append(reply)

    emails = {}
    for m in pending:
        # A shared address leaves one copy per member: treat them as one email.
        e = emails.setdefault((m["owner"], m["rfc_id"]), {"row": m, "copies": [], "answers": []})
        e["copies"].append((m["mailbox"], m["gmail_id"], m["ts"]))
        people = json.loads(m["parties"])
        e["answers"] += [
            (ts, who) for ts, who, sent_to in by_thread[m["mailbox"], m["thread_id"]] + by_ref[m["rfc_id"]]
            if ts > m["ts"] and any(same_client(p, s) for p in people for s in sent_to)]

    waits = {}
    for (owner, rfc_id), e in emails.items():
        refs = json.loads(e["row"]["refs"])
        answered, by = min(e["answers"], default=(None, None))
        wait = waits.setdefault((owner, refs[0] if refs else rfc_id, answered),
                                {"first": e["row"], "answered": answered, "by": by, "copies": []})
        wait["copies"] += e["copies"]
    return list(waits.values())


def evaluate(cfg, store, google, now, failed=frozenset()):
    """Update the missed list. Mailboxes that failed this scan are left as they were."""
    known = {(r["owner"], r["rfc_id"]): r for r in store.query("SELECT * FROM missed")}
    for w in conversations(store):
        m = w["first"]
        if failed.intersection(c[0] for c in w["copies"]):
            continue
        old = known.get((m["owner"], m["rfc_id"]))
        late = cfg.clock.elapsed(m["ts"], w["answered"] or now) >= cfg.limit_seconds
        if old:
            if not late and not old["reported"]:
                store.run("DELETE FROM missed WHERE id=? AND dismissed IS NULL", (old["id"],))
                old = None
            elif old["answered"] != w["answered"]:
                store.run("UPDATE missed SET answered=?, answered_by=? WHERE id=?",
                          (w["answered"], w["by"], old["id"]))
        elif late:
            if w["answered"] is None and _is_spam(google, m):
                store.run("UPDATE message SET kind='skip', client='', client_name='', subject='' "
                          "WHERE rfc_id=? AND owner=?", (m["rfc_id"], m["owner"]))
                continue
            store.run("""INSERT OR IGNORE INTO missed (owner, rfc_id, company, mailbox, gmail_id, client,
                         client_name, subject, received, answered, answered_by)
                         VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                      (m["owner"], m["rfc_id"], m["company"], m["mailbox"], m["gmail_id"],
                       m["client"], m["client_name"], m["subject"], m["ts"], w["answered"], w["by"]))
        if w["answered"] and not late and not old:
            store.run("INSERT OR IGNORE INTO ontime VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                      (m["owner"], m["rfc_id"], m["company"], m["mailbox"], m["gmail_id"],
                       m["client"], m["client_name"], m["subject"], m["ts"], w["answered"], w["by"]))
        # An unread mailbox could still hold an earlier reply, so wait for a full scan.
        if w["answered"] and not failed:
            store.settle([c[:2] for c in w["copies"]])


def dismiss(store, item_id, now):
    """Drop a missed email that needed no reply. A newer client email still counts."""
    rows = store.query("SELECT * FROM missed WHERE id=?", (item_id,))
    if not rows:
        return False
    shown = rows[0]["reported"] or now
    for w in conversations(store):
        if (w["first"]["owner"], w["first"]["rfc_id"]) == (rows[0]["owner"], rows[0]["rfc_id"]):
            store.settle([c[:2] for c in w["copies"] if c[2] <= shown])
    store.run("UPDATE missed SET dismissed=? WHERE id=?", (now, item_id))
    return True


def close(store, item, now, shown, answered, late):
    """Close one email by hand, before or after the limit.

    answered: someone replied from an address Ops Hub cannot see. Otherwise no reply was needed.
    shown: newer client emails than this were not on the screen, so they still count.
    """
    for w in conversations(store):
        if (w["first"]["owner"], w["first"]["rfc_id"]) == (item["owner"], item["rfc_id"]):
            store.settle([c[:2] for c in w["copies"] if c[2] <= shown])
    table = "ontime" if answered and not late else "missed"
    names = "owner, rfc_id, company, mailbox, gmail_id, client, client_name, subject, received"
    store.run(f"INSERT OR IGNORE INTO {table} ({names}) VALUES (?,?,?,?,?,?,?,?,?)",
              [item[n.strip()] for n in names.split(",")])
    column = "answered" if answered else "dismissed"
    store.run(f"UPDATE {table} SET {column}=? WHERE owner=? AND rfc_id=?",
              (now, item["owner"], item["rfc_id"]))


def _is_spam(google, m):
    """Staff may have moved it to spam after we first read it."""
    try:
        return "SPAM" in (google.mailbox(m["mailbox"]).labels(m["gmail_id"]) or [])
    except GoogleError as e:
        log.warning("could not recheck an email in %s: %s", m["mailbox"], e)
        return False
