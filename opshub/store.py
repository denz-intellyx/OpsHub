"""SQLite storage. Holds headers of client emails and replies, never bodies."""
import json
import sqlite3
import threading
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS message (
  mailbox TEXT, gmail_id TEXT, thread_id TEXT, ts REAL, kind TEXT, company TEXT,
  owner TEXT, rfc_id TEXT, refs TEXT, client TEXT, client_name TEXT,
  parties TEXT, subject TEXT, PRIMARY KEY (mailbox, gmail_id));
CREATE TABLE IF NOT EXISTS missed (
  id INTEGER PRIMARY KEY, owner TEXT, rfc_id TEXT, company TEXT, mailbox TEXT,
  gmail_id TEXT, client TEXT, client_name TEXT, subject TEXT,
  received REAL, answered REAL, warned REAL, reported REAL,
  dismissed REAL, UNIQUE (owner, rfc_id));
CREATE TABLE IF NOT EXISTS status (
  name TEXT PRIMARY KEY, company TEXT, last_ok REAL, error TEXT);
CREATE TABLE IF NOT EXISTS report (day TEXT PRIMARY KEY, sent REAL);
"""


class Store:
    def __init__(self, path):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False, timeout=30)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        self.db.executescript(SCHEMA)

    def query(self, sql, args=()):
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def run(self, sql, args=()):
        with self.lock, self.db:
            return self.db.execute(sql, args).rowcount

    def seen(self, mailbox):
        return {r["gmail_id"]: r["ts"] for r in
                self.query("SELECT gmail_id, ts FROM message WHERE mailbox=?", (mailbox,))}

    def add(self, mailbox, company, gmail_id, thread_id, ts, r):
        self.run("INSERT OR IGNORE INTO message VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", (
            mailbox, gmail_id, thread_id, ts, r.kind, company, r.owner,
            r.rfc_id or gmail_id, json.dumps(r.refs), r.client, r.client_name,
            json.dumps(r.parties), r.subject))

    def set_status(self, name, company, now, error=None):
        self.run("""INSERT INTO status VALUES (?,?,?,?) ON CONFLICT(name) DO UPDATE SET
                    company=excluded.company, error=excluded.error,
                    last_ok=COALESCE(excluded.last_ok, last_ok)""",
                 (name, company, None if error else now, error))
