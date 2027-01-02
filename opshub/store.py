"""SQLite storage. Holds headers of client emails and replies, never bodies."""
import json
import sqlite3
import threading
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS message (
  mailbox TEXT, gmail_id TEXT, thread_id TEXT, ts REAL, kind TEXT, company TEXT,
  owner TEXT, rfc_id TEXT, refs TEXT, client TEXT, client_name TEXT,
  parties TEXT, subject TEXT, settled INTEGER DEFAULT 0, PRIMARY KEY (mailbox, gmail_id));
CREATE INDEX IF NOT EXISTS message_age ON message (mailbox, ts);
CREATE INDEX IF NOT EXISTS message_out ON message (ts) WHERE kind='out';
CREATE INDEX IF NOT EXISTS message_open ON message (ts) WHERE kind='in' AND settled=0;
CREATE TABLE IF NOT EXISTS missed (
  id INTEGER PRIMARY KEY, owner TEXT, rfc_id TEXT, company TEXT, mailbox TEXT,
  gmail_id TEXT, client TEXT, client_name TEXT, subject TEXT,
  received REAL, answered REAL, warned REAL, reported REAL,
  dismissed REAL, answered_by TEXT, UNIQUE (owner, rfc_id));
CREATE INDEX IF NOT EXISTS missed_received ON missed (received);
CREATE TABLE IF NOT EXISTS status (
  name TEXT PRIMARY KEY, company TEXT, last_ok REAL, error TEXT);
CREATE TABLE IF NOT EXISTS report (day TEXT PRIMARY KEY, sent REAL);
CREATE TABLE IF NOT EXISTS report_copy (day TEXT PRIMARY KEY, sent REAL, data TEXT);
CREATE TABLE IF NOT EXISTS ontime (
  owner TEXT, rfc_id TEXT, company TEXT, mailbox TEXT, gmail_id TEXT, client TEXT,
  client_name TEXT, subject TEXT, received REAL, answered REAL, answered_by TEXT,
  PRIMARY KEY (owner, rfc_id));
CREATE INDEX IF NOT EXISTS ontime_received ON ontime (received);
CREATE TABLE IF NOT EXISTS person (email TEXT PRIMARY KEY, name TEXT);
CREATE TABLE IF NOT EXISTS item_event (owner TEXT, rfc_id TEXT, ts REAL, kind TEXT, text TEXT);
CREATE INDEX IF NOT EXISTS item_event_of ON item_event (owner, rfc_id);
CREATE TABLE IF NOT EXISTS setting (name TEXT PRIMARY KEY, value TEXT);
"""


class Store:
    def __init__(self, path):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False, timeout=30)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        # Fewer disk writes. A crash can lose the last scan, which is then read again.
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.executescript(SCHEMA)

    def query(self, sql, args=()):
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def run(self, sql, args=()):
        with self.lock, self.db:
            return self.db.execute(sql, args).rowcount

    def seen(self, mailbox, since=0):
        return {r["gmail_id"]: r["ts"] for r in
                self.query("SELECT gmail_id, ts FROM message WHERE mailbox=? AND ts>=?",
                           (mailbox, since))}

    def add(self, mailbox, company, gmail_id, thread_id, ts, r):
        self.run("INSERT OR IGNORE INTO message VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,0)", (
            mailbox, gmail_id, thread_id, ts, r.kind, company, r.owner,
            r.rfc_id or gmail_id, json.dumps(r.refs), r.client, r.client_name,
            json.dumps(r.parties), r.subject))

    def settings(self):
        """Values saved on the Settings page. They win over config.toml."""
        return {r["name"]: json.loads(r["value"]) for r in self.query("SELECT * FROM setting")}

    def save_settings(self, values):
        with self.lock, self.db:
            self.db.executemany("INSERT OR REPLACE INTO setting VALUES (?,?)",
                                [(k, json.dumps(v)) for k, v in values.items()])

    def people(self):
        """Full names from Google, by address."""
        return {r["email"]: r["name"] for r in self.query("SELECT * FROM person")}

    def save_people(self, names):
        with self.lock, self.db:
            self.db.executemany("INSERT OR REPLACE INTO person VALUES (?,?)",
                                [(k, v) for k, v in names.items() if v])

    def settle(self, emails):
        """Mark client emails as finished, so later checks do not look at them again."""
        with self.lock, self.db:
            self.db.executemany("UPDATE message SET settled=1 WHERE mailbox=? AND gmail_id=?", emails)

    def set_status(self, name, company, now, error=None):
        self.run("""INSERT INTO status VALUES (?,?,?,?) ON CONFLICT(name) DO UPDATE SET
                    company=excluded.company, error=excluded.error,
                    last_ok=COALESCE(excluded.last_ok, last_ok)""",
                 (name, company, None if error else now, error))
