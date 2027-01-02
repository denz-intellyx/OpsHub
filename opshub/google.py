"""Read-only Google client. It can see headers and labels, never email bodies."""
import random
import time

import requests
from google.auth.exceptions import GoogleAuthError
from google.auth.transport.requests import AuthorizedSession
from google.oauth2 import service_account

from .classify import HEADERS

GMAIL = "https://gmail.googleapis.com/gmail/v1/users/me"
DIRECTORY = "https://admin.googleapis.com/admin/directory/v1/users"
GMAIL_SCOPE = "https://www.googleapis.com/auth/gmail.metadata"
DIRECTORY_SCOPE = "https://www.googleapis.com/auth/admin.directory.user.readonly"
RATE_REASONS = {"rateLimitExceeded", "userRateLimitExceeded"}


class GoogleError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class Google:
    def __init__(self, key_file, gap=0.25, sleep=time.sleep):
        try:
            self.base = service_account.Credentials.from_service_account_file(key_file)
        except (OSError, ValueError) as e:
            raise GoogleError(f"cannot use the Google key file: {e}") from e
        self.gap, self.sleep = gap, sleep
        self.names = {}  # address: full name, filled by users()

    def session(self, user, scope):
        return AuthorizedSession(self.base.with_scopes([scope]).with_subject(user))

    def _get(self, session, url, params):
        for attempt in range(6):
            try:
                r = session.get(url, params=params, timeout=30)
            except GoogleAuthError as e:
                raise GoogleError(f"Google refused access: {e}") from e
            except requests.RequestException as e:
                error, retry = GoogleError(f"network error: {type(e).__name__}"), True
            else:
                if r.ok:
                    return r.json()
                try:
                    body = r.json()["error"]
                    reasons = {x.get("reason") for x in body.get("errors", [])}
                    message = body.get("message", "")
                except (ValueError, KeyError, TypeError, AttributeError):
                    reasons, message = set(), ""
                error = GoogleError(f"HTTP {r.status_code} {message}".strip(), r.status_code)
                retry = r.status_code in (429, 500, 502, 503, 504) or (
                    r.status_code == 403 and reasons & RATE_REASONS)
            if not retry or attempt == 5:
                raise error
            self.sleep(2 ** attempt + random.random())

    def users(self, company):
        """[[primary, alias, ...], ...] for active staff with a mailbox."""
        session = self.session(company.admin, DIRECTORY_SCOPE)
        params = {
            "customer": "my_customer", "maxResults": 500,
            "fields": "nextPageToken,users(primaryEmail,name(fullName),aliases,suspended,archived,isMailboxSetup)",
        }
        found = []
        while True:
            page = self._get(session, DIRECTORY, params)
            for u in page.get("users", []):
                if u.get("suspended") or u.get("archived") or not u.get("isMailboxSetup", True):
                    continue
                me = [a.lower() for a in [u["primaryEmail"], *u.get("aliases", [])]]
                found.append(me)
                self.names.update(dict.fromkeys(me, u.get("name", {}).get("fullName", "")))
            if not page.get("nextPageToken"):
                return found
            params["pageToken"] = page["nextPageToken"]

    def mailbox(self, user):
        return Mailbox(self, self.session(user, GMAIL_SCOPE))


class Mailbox:
    def __init__(self, google, session):
        self.google, self.session = google, session

    def pages(self, label=None):
        """Pages of message ids, newest first. Spam and trash are left out."""
        # The gmail.metadata permission does not allow searching with "q".
        params = {"maxResults": 500}
        if label:
            params["labelIds"] = label
        while True:
            page = self.google._get(self.session, f"{GMAIL}/messages", params)
            yield [m["id"] for m in page.get("messages", [])]
            if not page.get("nextPageToken"):
                return
            params["pageToken"] = page["nextPageToken"]

    def message(self, message_id):
        self.google.sleep(self.google.gap)  # stays under Google's per-user quota
        return self.google._get(self.session, f"{GMAIL}/messages/{message_id}",
                                {"format": "metadata", "metadataHeaders": HEADERS})

    def labels(self, message_id):
        """Current labels, or None when the message was permanently deleted."""
        try:
            return self.google._get(self.session, f"{GMAIL}/messages/{message_id}",
                                    {"format": "minimal"}).get("labelIds", [])
        except GoogleError as e:
            if e.status == 404:
                return None
            raise
