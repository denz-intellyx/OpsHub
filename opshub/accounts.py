"""People, passwords, 2FA, sessions and the activity record."""
import base64
import hashlib
import hmac
import re
import secrets
import threading

import pyotp
import requests
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.fernet import Fernet

SCHEMA = """
CREATE TABLE IF NOT EXISTS user (
  id INTEGER PRIMARY KEY, full_name TEXT, email TEXT UNIQUE COLLATE NOCASE,
  username TEXT UNIQUE COLLATE NOCASE, password_hash TEXT, status TEXT, role TEXT DEFAULT 'user',
  email_verified_at REAL, approved_by TEXT, approved_at REAL, totp_secret_enc BLOB,
  totp_enabled_at REAL, totp_last_step INTEGER DEFAULT 0, failed_attempts INTEGER DEFAULT 0,
  locked_until REAL DEFAULT 0, created_at REAL);
CREATE TABLE IF NOT EXISTS recovery_code (user_id INTEGER, code_hash TEXT, used_at REAL);
CREATE TABLE IF NOT EXISTS session (
  id_hash TEXT PRIMARY KEY, user_id INTEGER, stage TEXT, created_at REAL, expires_at REAL,
  mfa_at REAL, ip TEXT, user_agent TEXT);
CREATE TABLE IF NOT EXISTS token (
  hash TEXT PRIMARY KEY, user_id INTEGER, kind TEXT, created_at REAL, expires_at REAL);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY, ts REAL, actor TEXT, action TEXT, target TEXT, ip TEXT);
CREATE TABLE IF NOT EXISTS attempt (kind TEXT, who TEXT, ts REAL);
CREATE INDEX IF NOT EXISTS attempt_who ON attempt (kind, who, ts);
"""
MAX_FAILED, LOCK_SECONDS = 5, 15 * 60
STAGE_SECONDS = 10 * 60          # time to finish the 2FA step after the password
FRESH_SECONDS = 15 * 60          # administrator changes need a code this recent
TOKEN_SECONDS = {"verify": 24 * 3600, "reset": 30 * 60, "setup": 3600}
MIN_PASSWORD, MAX_PASSWORD = 12, 128
WEAK = re.compile(r"password|qwerty|letmein|welcome|admin123|iloveyou|123456|abcdef")


class Accounts:
    def __init__(self, store, secret, session_seconds, breached=None):
        self.store, self.session_seconds = store, session_seconds
        self.key = hashlib.sha256(b"opshub mac " + secret.encode()).digest()
        self.box = Fernet(base64.urlsafe_b64encode(
            hashlib.sha256(b"opshub totp " + secret.encode()).digest()))
        self.hasher = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)
        self.hashing = threading.Semaphore(1)  # keeps memory use low when many sign in at once
        self.dummy = self.hasher.hash(secrets.token_hex(16))
        self.breached = breached or in_breach_list
        with store.lock:
            store.db.executescript(SCHEMA)

    # Small helpers

    def mac(self, value):
        return hmac.new(self.key, value.encode(), "sha256").hexdigest()

    def one(self, sql, args=()):
        rows = self.store.query(sql, args)
        return rows[0] if rows else None

    def user(self, user_id):
        return self.one("SELECT * FROM user WHERE id=?", (user_id,))

    def find(self, login):
        login = login.strip()
        column = "email" if "@" in login else "username"
        return self.one(f"SELECT * FROM user WHERE {column}=?", (login,))

    def audit(self, now, actor, action, target="", ip=""):
        self.store.run("INSERT INTO audit_log (ts, actor, action, target, ip) VALUES (?,?,?,?,?)",
                       (now, actor, action, target, ip))

    def allow(self, kind, who, limit, seconds, now):
        """True while fewer than limit attempts happened. Counts this one."""
        self.store.run("DELETE FROM attempt WHERE ts<?", (now - 86400,))
        n = self.one("SELECT COUNT(*) n FROM attempt WHERE kind=? AND who=? AND ts>?",
                     (kind, who, now - seconds))["n"]
        if n >= limit:
            return False
        self.store.run("INSERT INTO attempt VALUES (?,?,?)", (kind, who, now))
        return True

    # Passwords

    def hash(self, password):
        with self.hashing:
            return self.hasher.hash(password)

    def password_ok(self, user, password):
        """Takes the same time when the user does not exist."""
        stored = user["password_hash"] if user else None
        with self.hashing:
            try:
                return self.hasher.verify(stored or self.dummy, password[:MAX_PASSWORD]) and bool(stored)
            except (VerificationError, InvalidHashError):
                return False

    def password_problem(self, password, *personal):
        if len(password) < MIN_PASSWORD:
            return f"Please use at least {MIN_PASSWORD} characters. A short sentence works well."
        if len(password) > MAX_PASSWORD:
            return f"Please use {MAX_PASSWORD} characters or fewer."
        low = password.lower()
        parts = [p for x in personal for p in re.split(r"[^a-z0-9]+", x.lower()) if len(p) > 3]
        if WEAK.search(low) or len(set(low)) < 6 or any(p in low for p in parts):
            return "That password is easy to guess. Please avoid your name, your email and common words."
        if self.breached(password):
            return "That password appeared in a known data leak. Please choose another one."
        return None

    def set_password(self, user_id, password):
        self.store.run("UPDATE user SET password_hash=? WHERE id=?", (self.hash(password), user_id))

    # Failed tries, shared by the password and the 2FA step

    def locked(self, user, now):
        return bool(user) and user["locked_until"] > now

    def failed(self, user, now, ip):
        """Returns True when this failure locked the account."""
        self.store.run("UPDATE user SET failed_attempts=failed_attempts+1 WHERE id=?", (user["id"],))
        self.audit(now, user["email"], "failed sign-in", ip=ip)
        if self.user(user["id"])["failed_attempts"] < MAX_FAILED:
            return False
        self.store.run("UPDATE user SET failed_attempts=0, locked_until=? WHERE id=?",
                       (now + LOCK_SECONDS, user["id"]))
        self.store.run("DELETE FROM session WHERE user_id=? AND stage<>'full'", (user["id"],))
        self.audit(now, user["email"], "sign-in paused for 15 minutes", ip=ip)
        return True

    # One-time links

    def new_token(self, user_id, kind, now):
        token = secrets.token_urlsafe(32)
        self.store.run("DELETE FROM token WHERE (user_id=? AND kind=?) OR expires_at<?",
                       (user_id, kind, now))
        self.store.run("INSERT INTO token VALUES (?,?,?,?,?)",
                       (self.mac(token), user_id, kind, now, now + TOKEN_SECONDS[kind]))
        return token

    def token_user(self, token, kinds, now):
        r = self.one("SELECT * FROM token WHERE hash=? AND expires_at>?", (self.mac(token), now))
        return (self.user(r["user_id"]), r["kind"]) if r and r["kind"] in kinds else (None, None)

    def use_token(self, token, now):
        """True for exactly one caller."""
        return self.store.run("DELETE FROM token WHERE hash=? AND expires_at>?",
                              (self.mac(token), now)) == 1

    # Sessions: the browser holds a random value, the database only its hash

    def start_session(self, user_id, stage, now, ip, agent):
        value = secrets.token_urlsafe(32)
        seconds = self.session_seconds if stage == "full" else STAGE_SECONDS
        self.store.run("DELETE FROM session WHERE expires_at<?", (now,))
        self.store.run("INSERT INTO session VALUES (?,?,?,?,?,?,?,?)",
                       (self.mac(value), user_id, stage, now, now + seconds,
                        now if stage == "full" else None, ip, agent[:200]))
        return value

    def session(self, value, now):
        """(session, user) or (None, None). The user's status is checked every time."""
        s = self.one("SELECT * FROM session WHERE id_hash=? AND expires_at>?", (self.mac(value), now))
        user = self.user(s["user_id"]) if s else None
        wanted = {"full": "active", "code": "active", "enroll": "approved_needs_2fa"}
        if not user or user["status"] != wanted[s["stage"]]:
            return None, None
        return s, user

    def end_session(self, value):
        self.store.run("DELETE FROM session WHERE id_hash=?", (self.mac(value),))

    def end_all(self, user_id, keep=""):
        self.store.run("DELETE FROM session WHERE user_id=? AND id_hash<>?",
                       (user_id, self.mac(keep) if keep else ""))

    def confirm_again(self, session, now):
        self.store.run("UPDATE session SET mfa_at=? WHERE id_hash=?", (now, session["id_hash"]))

    # 2FA

    def enroll_secret(self, user):
        """The secret shown as a QR code. It stays the same until it is confirmed."""
        if user["totp_secret_enc"]:
            return self.box.decrypt(user["totp_secret_enc"]).decode()
        secret = pyotp.random_base32()
        self.store.run("UPDATE user SET totp_secret_enc=?, totp_last_step=0 WHERE id=?",
                       (self.box.encrypt(secret.encode()), user["id"]))
        return secret

    def code_ok(self, user, code, now):
        """Accepts one time step either way. A used code never works again."""
        code = re.sub(r"\s", "", code)
        if not re.fullmatch(r"[0-9]{6}", code) or not user["totp_secret_enc"]:
            return False
        totp = pyotp.TOTP(self.box.decrypt(user["totp_secret_enc"]).decode())
        for step in (int(now // 30) + d for d in (-1, 0, 1)):
            if hmac.compare_digest(totp.at(step * 30), code):
                return self.store.run("UPDATE user SET totp_last_step=? WHERE id=? AND totp_last_step<?",
                                      (step, user["id"], step)) == 1
        return False

    def recovery_ok(self, user, code, now):
        clean = re.sub(r"[^A-Z0-9]", "", code.upper())
        return self.store.run("UPDATE recovery_code SET used_at=? WHERE rowid=(SELECT rowid FROM "
                              "recovery_code WHERE user_id=? AND code_hash=? AND used_at IS NULL "
                              "LIMIT 1) AND used_at IS NULL",
                              (now, user["id"], self.mac(clean))) == 1

    def new_recovery_codes(self, user_id):
        codes = [pyotp.random_base32()[:12] for _ in range(10)]
        self.store.run("DELETE FROM recovery_code WHERE user_id=?", (user_id,))
        for c in codes:
            self.store.run("INSERT INTO recovery_code VALUES (?,?,NULL)", (user_id, self.mac(c)))
        return [f"{c[:4]}-{c[4:8]}-{c[8:]}" for c in codes]

    def reset_2fa(self, user_id):
        self.store.run("UPDATE user SET totp_secret_enc=NULL, totp_enabled_at=NULL, "
                       "status=CASE status WHEN 'active' THEN 'approved_needs_2fa' ELSE status END "
                       "WHERE id=?", (user_id,))
        self.store.run("DELETE FROM recovery_code WHERE user_id=?", (user_id,))
        self.end_all(user_id)

    # The first administrator

    def ensure_admin(self, email, now):
        """Creates the administrator without a password. Returns the user when setup is not done."""
        email = email.lower()
        u = self.one("SELECT * FROM user WHERE email=?", (email,))
        if u and u["password_hash"] and u["email_verified_at"]:
            if u["role"] != "admin":
                self.store.run("UPDATE user SET role='admin' WHERE id=?", (u["id"],))
                self.audit(now, "system", "made administrator", email)
            return None
        if u and u["role"] != "admin":  # someone registered it but never proved it is theirs
            self.store.run("DELETE FROM user WHERE id=?", (u["id"],))
            u = None
        if not u:
            self.store.run("INSERT INTO user (full_name, email, username, status, role, created_at) "
                           "VALUES ('Administrator',?,?,'pending_email','admin',?)", (email, email, now))
            u = self.one("SELECT * FROM user WHERE email=?", (email,))
        return u


def in_breach_list(password):
    """Asks haveibeenpwned.com with the first 5 characters of a hash, never the password."""
    digest = hashlib.sha1(password.encode(), usedforsecurity=False).hexdigest().upper()
    try:
        r = requests.get(f"https://api.pwnedpasswords.com/range/{digest[:5]}",
                         headers={"Add-Padding": "true"}, timeout=3)
        r.raise_for_status()
    except requests.RequestException:
        return False  # the check is an extra: sign-up still works when it is down
    return any(line.startswith(digest[5:] + ":") and not line.strip().endswith(":0")
               for line in r.text.splitlines())
