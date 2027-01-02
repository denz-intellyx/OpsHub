"""Google Chat warning and the daily report email."""
import json
import re
import smtplib
from datetime import datetime
from email.message import EmailMessage
from html import escape

import requests

from .classify import kind

CHAT_BATCH = 20


def _when(cfg, ts):
    return datetime.fromtimestamp(ts, cfg.clock.tz).strftime("%b %d, %I:%M %p")


def _client(r):
    return f"{r['client_name']} ({r['client']})" if r["client_name"] else r["client"]


def _hours(cfg, r, now):
    return int(cfg.clock.elapsed(r["received"], r["answered"] or now) // 3600)


def _plain(text):
    """Outsiders write names and subjects: keep them from adding links or mentions."""
    return re.sub(r"[<>*_~`]", "", text)[:200]


def _clients(cfg, rows):
    """Warnings and the daily report are about clients, not suppliers."""
    return [r for r in rows if kind(r["client"], cfg.suppliers) == "client"]


def warn(cfg, store, now, post=requests.post):
    """Post new unanswered emails to each company's Chat space. Returns errors."""
    errors, names = [], store.people()
    for company in cfg.companies:
        if not company.chat_webhook:
            continue
        rows = _clients(cfg, store.query(
            """SELECT * FROM missed WHERE company=? AND warned IS NULL AND
               answered IS NULL AND dismissed IS NULL ORDER BY owner, received""", (company.name,)))
        for i in range(0, len(rows), CHAT_BATCH):
            batch = rows[i:i + CHAT_BATCH]
            lines = [f"*Client emails with no reply after {cfg.limit_seconds / 3600:g} office hours*"]
            lines += [f"• {_plain(names.get(r['owner'], r['owner']))}: {_plain(_client(r))}, \"{_plain(r['subject'] or 'no subject')}\", "
                      f"received {_when(cfg, r['received'])}" for r in batch]
            lines.append("Please reply to the client today.")
            try:
                ok = post(company.chat_webhook, json={"text": "\n".join(lines)}, timeout=30)
                problem = None if ok.ok else f"HTTP {ok.status_code}"
            except requests.RequestException as e:
                problem = type(e).__name__  # the full error would show the secret link
            if problem:
                errors.append(f"Google Chat warning for {company.name}: {problem}")
                break
            for r in batch:
                store.run("UPDATE missed SET warned=? WHERE id=?", (now, r["id"]))
    return errors


def remind(cfg, company, who, client, subject, received, post=requests.post):
    """Post one reminder in the company's Chat space. Returns an error or None."""
    text = (f"*Reminder for {_plain(who)}*\nPlease reply to {_plain(client)}, "
            f"\"{_plain(subject or 'no subject')}\", received {_when(cfg, received)}.")
    try:
        ok = post(company.chat_webhook, json={"text": text}, timeout=10)
        return None if ok.ok else f"HTTP {ok.status_code}"
    except requests.RequestException as e:
        return type(e).__name__  # the full error would show the secret link


def report_data(cfg, store, now):
    """What the daily report says, ready to show in the email or on the web page."""
    day, names = datetime.fromtimestamp(now, cfg.clock.tz), store.people()

    def rows(sql):
        out = []
        for r in _clients(cfg, store.query(f"SELECT * FROM missed WHERE {sql} AND dismissed IS NULL "
                                           "ORDER BY company, owner, received")):
            hours = _hours(cfg, r, now)
            out.append({"id": r["id"], "company": r["company"], "who": names.get(r["owner"], r["owner"]),
                        "client": _client(r), "subject": r["subject"] or "(no subject)",
                        "received": _when(cfg, r["received"]),
                        "status": f"Answered late, after {hours} office hours" if r["answered"]
                        else f"No reply, {hours} office hours"})
        return out

    return {
        "date": f"{day:%B} {day.day}, {day.year}",
        "limit": f"{cfg.limit_seconds / 3600:g}",
        "new": rows("reported IS NULL"),
        "earlier": rows("reported IS NOT NULL AND answered IS NULL"),
        "problems": [{"name": r["name"], "error": r["error"]} for r in store.query(
            "SELECT * FROM status WHERE error IS NOT NULL ORDER BY company, name")],
        "healthy": store.query("SELECT COUNT(*) n FROM status WHERE error IS NULL "
                               "AND name LIKE '%@%'")[0]["n"],
    }


def build_report(cfg, d):
    text = [f"What was missed today, {d['date']}", "",
            f"{len(d['new'])} new, {len(d['earlier'])} still unanswered from earlier days. "
            f"{d['healthy']} mailboxes checked.",
            f"Missed means no reply to the client within {d['limit']} office hours."]
    html = [f"<h2>{text[0]}</h2><p>{text[2]}<br>{text[3]}</p>"]
    if d["problems"] or not d["healthy"]:
        text += ["", "WARNING: this report is not complete. These could not be read:"]
        html.append("<p><b>Warning: this report is not complete. These could not be read:</b></p><ul>")
        for p in d["problems"]:
            text.append(f"- {p['name']}: {p['error']}")
            html.append(f"<li>{escape(p['name'])}: {escape(p['error'])}</li>")
        if not d["healthy"]:
            text.append("- No mailbox has been read.")
            html.append("<li>No mailbox has been read.</li>")
        html.append("</ul>")
    for title, rows in (("Missed today", d["new"]), ("Still unanswered from earlier", d["earlier"])):
        text += ["", f"{title} ({len(rows)})"]
        html.append(f"<h3>{title} ({len(rows)})</h3>")
        if not rows:
            text.append("None.")
            html.append("<p>None.</p>")
            continue
        html.append("<table border='1' cellpadding='6' style='border-collapse:collapse'><tr>"
                    "<th>ID</th><th>Company</th><th>Who</th><th>Client</th><th>Subject</th>"
                    "<th>Received</th><th>Status</th></tr>")
        for r in rows:
            cells = [str(r[k]) for k in
                     ("id", "company", "who", "client", "subject", "received", "status")]
            text.append("- #" + " | ".join(cells))
            html.append("<tr>" + "".join(f"<td>{escape(c)}</td>" for c in cells) + "</tr>")
        html.append("</table>")

    msg = EmailMessage()
    msg["Subject"] = text[0]
    msg["From"] = cfg.report_from
    msg["To"] = ", ".join(cfg.report_to)
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content("\n".join(text))
    msg.add_alternative("".join(html), subtype="html")
    return msg


def smtp_login(cfg):
    server = smtplib.SMTP_SSL(cfg.smtp_host, cfg.smtp_port, timeout=30)
    try:
        server.login(cfg.report_from, cfg.smtp_password)
    except Exception:
        server.close()
        raise
    return server


def send_report(cfg, store, now, connect=smtp_login):
    data = report_data(cfg, store, now)
    msg = build_report(cfg, data)
    with connect(cfg) as server:
        server.send_message(msg)
    # Record the day first: a repeated report is worse than a repeated line in it.
    day = datetime.fromtimestamp(now, cfg.clock.tz).date().isoformat()
    store.run("INSERT OR REPLACE INTO report VALUES (?,?)", (day, now))
    store.run("INSERT OR REPLACE INTO report_copy VALUES (?,?,?)", (day, now, json.dumps(data)))
    for r in data["new"]:
        store.run("UPDATE missed SET reported=? WHERE id=?", (now, r["id"]))


def report_due(cfg, store, now):
    local = datetime.fromtimestamp(now, cfg.clock.tz)
    return (cfg.clock.is_workday(local.date()) and local.time() >= cfg.report_time
            and not store.query("SELECT 1 FROM report WHERE day=?", (local.date().isoformat(),)))
