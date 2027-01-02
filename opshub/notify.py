"""Google Chat warning and the daily report email."""
import re
import smtplib
from datetime import datetime
from email.message import EmailMessage
from html import escape

import requests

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


def warn(cfg, store, now, post=requests.post):
    """Post new unanswered emails to each company's Chat space. Returns errors."""
    errors = []
    for company in cfg.companies:
        if not company.chat_webhook:
            continue
        rows = store.query("""SELECT * FROM missed WHERE company=? AND warned IS NULL AND
                              answered IS NULL AND dismissed IS NULL ORDER BY owner, received""",
                           (company.name,))
        for i in range(0, len(rows), CHAT_BATCH):
            batch = rows[i:i + CHAT_BATCH]
            lines = [f"*Client emails with no reply after {cfg.limit_seconds / 3600:g} office hours*"]
            lines += [f"• {r['owner']}: {_plain(_client(r))}, \"{_plain(r['subject'] or 'no subject')}\", "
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


def build_report(cfg, store, now):
    """Returns (message, ids newly reported)."""
    day = datetime.fromtimestamp(now, cfg.clock.tz)
    new = store.query("SELECT * FROM missed WHERE reported IS NULL AND dismissed IS NULL "
                      "ORDER BY company, owner, received")
    earlier = store.query("SELECT * FROM missed WHERE reported IS NOT NULL AND answered IS NULL "
                          "AND dismissed IS NULL ORDER BY company, owner, received")
    problems = store.query("SELECT * FROM status WHERE error IS NOT NULL ORDER BY company, name")
    healthy = store.query("SELECT COUNT(*) n FROM status WHERE error IS NULL "
                          "AND name LIKE '%@%'")[0]["n"]
    date = f"{day:%B} {day.day}, {day.year}"
    limit = f"{cfg.limit_seconds / 3600:g}"

    text = [f"Missed emails today, {date}", "",
            f"{len(new)} new, {len(earlier)} still unanswered from earlier days. "
            f"{healthy} mailboxes checked.",
            f"Missed means no reply to the client within {limit} office hours."]
    html = [f"<h2>{text[0]}</h2><p>{text[2]}<br>{text[3]}</p>"]
    if problems or not healthy:
        text += ["", "WARNING: this report is not complete. These could not be read:"]
        html.append("<p><b>Warning: this report is not complete. These could not be read:</b></p><ul>")
        for p in problems:
            text.append(f"- {p['name']}: {p['error']}")
            html.append(f"<li>{escape(p['name'])}: {escape(p['error'])}</li>")
        if not healthy:
            text.append("- No mailbox has been read.")
            html.append("<li>No mailbox has been read.</li>")
        html.append("</ul>")
    for title, rows in (("Missed today", new), ("Still unanswered from earlier", earlier)):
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
            hours = _hours(cfg, r, now)
            status = (f"Answered late, after {hours} office hours" if r["answered"]
                      else f"No reply, {hours} office hours")
            cells = [str(r["id"]), r["company"], r["owner"], _client(r),
                     r["subject"] or "(no subject)", _when(cfg, r["received"]), status]
            text.append("- #" + " | ".join(cells))
            html.append("<tr>" + "".join(f"<td>{escape(c)}</td>" for c in cells) + "</tr>")
        html.append("</table>")

    msg = EmailMessage()
    msg["Subject"] = f"Missed emails today - {date}"
    msg["From"] = cfg.report_from
    msg["To"] = ", ".join(cfg.report_to)
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content("\n".join(text))
    msg.add_alternative("".join(html), subtype="html")
    return msg, [r["id"] for r in new]


def smtp_login(cfg):
    server = smtplib.SMTP_SSL(cfg.smtp_host, cfg.smtp_port, timeout=30)
    try:
        server.login(cfg.report_from, cfg.smtp_password)
    except Exception:
        server.close()
        raise
    return server


def send_report(cfg, store, now, connect=smtp_login):
    msg, ids = build_report(cfg, store, now)
    with connect(cfg) as server:
        server.send_message(msg)
    # Record the day first: a repeated report is worse than a repeated line in it.
    day = datetime.fromtimestamp(now, cfg.clock.tz).date().isoformat()
    store.run("INSERT OR REPLACE INTO report VALUES (?,?)", (day, now))
    for i in ids:
        store.run("UPDATE missed SET reported=? WHERE id=?", (now, i))


def report_due(cfg, store, now):
    local = datetime.fromtimestamp(now, cfg.clock.tz)
    return (cfg.clock.is_workday(local.date()) and local.time() >= cfg.report_time
            and not store.query("SELECT 1 FROM report WHERE day=?", (local.date().isoformat(),)))
