"""Account emails. They wait in the database, so a slow mail server never slows a page."""
import logging
import smtplib
import threading
from email.message import EmailMessage
from html import escape
from pathlib import Path

log = logging.getLogger("opshub")
SCHEMA = """CREATE TABLE IF NOT EXISTS outbox (
  id INTEGER PRIMARY KEY, recipient TEXT, subject TEXT, text TEXT, link TEXT, button TEXT,
  tries INTEGER DEFAULT 0, next_try REAL, expires REAL);"""


class Mailer:
    def __init__(self, cfg, store, connect, app_name, logo=None):
        self.cfg, self.store, self.connect = cfg, store, connect
        self.app_name, self.logo = app_name, logo
        self.wake = threading.Event()
        with store.lock:
            store.db.executescript(SCHEMA)

    def send(self, to, subject, text, now, link="", button="", expires=86400):
        self.store.run("INSERT INTO outbox (recipient, subject, text, link, button, next_try, expires) "
                       "VALUES (?,?,?,?,?,?,?)", (to, subject, text, link, button, now, now + expires))
        self.wake.set()

    def message(self, r):
        m = EmailMessage()
        m["Subject"], m["From"], m["To"] = r["subject"], self.cfg.report_from, r["recipient"]
        m["Auto-Submitted"] = "auto-generated"
        m.set_content(r["text"] + (f"\n\n{r['button']}: {r['link']}" if r["link"] else "")
                      + f"\n\n{self.app_name}")
        button = (f"<p><a href='{escape(r['link'])}' style='display:inline-block;padding:12px 20px;"
                  f"border-radius:8px;background:#2B6AD0;color:#fff;font-weight:600;"
                  f"text-decoration:none'>{escape(r['button'])}</a></p>") if r["link"] else ""
        logo = ("<p style='background:#061E47;padding:16px;border-radius:8px'>"
                f"<img src='cid:logo' alt='{escape(self.app_name)}' width='150'></p>") if self.logo else ""
        body = "".join(f"<p>{escape(p)}</p>" for p in r["text"].split("\n\n"))
        m.add_alternative(f"<div style='font:16px/1.5 Arial,sans-serif;color:#383B3D;max-width:520px'>"
                          f"{logo}{body}{button}<p>{escape(self.app_name)}</p></div>", subtype="html")
        if self.logo:
            m.get_payload()[1].add_related(Path(self.logo).read_bytes(), "image", "png", cid="<logo>")
        return m

    def deliver(self, now):
        """Send what is due. Returns how many went out."""
        self.store.run("DELETE FROM outbox WHERE expires<?", (now,))
        rows = self.store.query("SELECT * FROM outbox WHERE next_try<=? ORDER BY id LIMIT 20", (now,))
        if not rows:
            return 0
        sent = 0
        try:
            with self.connect(self.cfg) as server:
                for r in rows:
                    try:
                        server.send_message(self.message(r))
                    except smtplib.SMTPRecipientsRefused:
                        log.warning("an account email was refused by the mail server")
                    self.store.run("DELETE FROM outbox WHERE id=?", (r["id"],))
                    sent += 1
        except (OSError, smtplib.SMTPException) as e:
            log.error("account emails not sent, will retry: %s", type(e).__name__)
            for r in rows[sent:]:
                self.store.run("UPDATE outbox SET tries=tries+1, next_try=? WHERE id=?",
                               (now + 60 * 2 ** min(r["tries"], 5), r["id"]))
        return sent

    def loop(self, clock):
        while True:
            self.wake.clear()
            try:
                self.deliver(clock())
            except Exception:
                log.exception("account emails failed, will retry")
            self.wake.wait(60)
