"""Decides from headers alone what a message is: client email, reply, or neither."""
import re
from dataclasses import dataclass
from email.errors import HeaderParseError
from email.header import decode_header, make_header
from email.utils import getaddresses

HEADERS = [
    "From", "To", "Cc", "Reply-To", "Subject", "Message-ID", "In-Reply-To",
    "References", "Auto-Submitted", "Precedence", "List-Id", "List-Unsubscribe",
    "X-Autoreply", "X-Original-From", "X-Original-Sender", "Sender", "Content-Class",
]
BULK_LABELS = {"SPAM", "CATEGORY_PROMOTIONS", "CATEGORY_SOCIAL", "CATEGORY_FORUMS"}
ROBOTS = re.compile(
    r"^(no[-_.]?reply|do[-_.]?not[-_.]?reply|mailer-daemon|postmaster|bounces?|"
    r"notifications?|alerts?)([-_.+].*)?$|[-_.+](no[-_.]?reply|donotreply)$"
)
# People at these providers share a domain without sharing a company.
FREE_MAIL = {
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.com.ph", "ymail.com",
    "outlook.com", "hotmail.com", "live.com", "msn.com", "icloud.com", "me.com",
    "aol.com", "proton.me", "protonmail.com", "zoho.com", "gmx.com",
}


@dataclass
class Record:
    kind: str  # "in" (needs an answer), "out" (our reply) or "skip"
    owner: str = ""  # in: who must answer; out: who wrote it
    rfc_id: str = ""
    refs: tuple = ()
    client: str = ""
    client_name: str = ""
    parties: tuple = ()  # in: addresses that may be answered; out: external recipients
    subject: str = ""


SKIP = Record("skip")


def domain(address: str) -> str:
    return address.rpartition("@")[2]


def _decode(value: str) -> str:
    if "=?" not in value:
        return value
    try:
        return str(make_header(decode_header(value)))
    except (HeaderParseError, LookupError, UnicodeError):
        return value


def addresses(value: str) -> list:
    """(name, address) pairs; falls back to <...> when the header is malformed."""
    pairs = [(n, a.lower()) for n, a in getaddresses([value]) if "@" in a]
    if not pairs:
        pairs = [("", a.lower()) for a in re.findall(r"<([^<>\s]+@[^<>\s]+)>", value)]
    return [(" ".join(_decode(n).split()), a) for n, a in pairs]


def matches(address: str, rules) -> bool:
    """A rule is a full address or a domain; a domain also covers its subdomains."""
    d = domain(address)
    return address in rules or any(d == r or d.endswith("." + r) for r in rules)


def kind(address: str, suppliers) -> str:
    return "supplier" if matches(address, suppliers) else "client"


def same_client(a: str, b: str) -> bool:
    return a == b or (domain(a) == domain(b) and domain(a) not in FREE_MAIL)


def classify(headers, labels, me, mailboxes, own_domains,
             ignore=frozenset(), clients=frozenset()) -> Record:
    """me: primary address and aliases, primary first. mailboxes: every staff address."""
    h = {}
    for item in headers:
        h.setdefault(item["name"].lower(), item["value"])
    sender = addresses(h.get("from", ""))
    if not sender or set(labels) & BULK_LABELS:
        return SKIP
    if h.get("auto-submitted", "no").split(";")[0].strip().lower() != "no" or "x-autoreply" in h:
        return SKIP  # includes our own vacation replies: they are not an answer

    def own(address):
        return matches(address, own_domains)

    to = [a for _, a in addresses(h.get("to", ""))]
    cc = [a for _, a in addresses(h.get("cc", ""))]
    name, address = sender[0]

    # Google Groups adds list headers to every email, and may rewrite From to
    # the group's own address. Neither makes a client email a newsletter.
    list_id = h.get("list-id", "").lower().rstrip("> ")
    via_own_group = any(list_id.endswith("." + d) for d in own_domains)
    if via_own_group and own(address):
        original = addresses(h.get("x-original-from", "")) or addresses(h.get("x-original-sender", ""))
        if original and not own(original[0][1]):
            address = original[0][1]
            name = original[0][0] or name

    rfc_id = h.get("message-id", "").strip()
    refs = tuple(dict.fromkeys(re.findall(
        r"<[^<>\s]+>", h.get("references", "") + " " + h.get("in-reply-to", ""))))

    if own(address):
        external = tuple(a for a in to + cc if not own(a))
        return Record("out", address, rfc_id=rfc_id, refs=refs, parties=external) if external else SKIP

    if not via_own_group and (
        "list-id" in h or "list-unsubscribe" in h
        or h.get("precedence", "").strip().lower() in {"bulk", "list", "junk"}
    ):
        return SKIP
    if "calendar-notification@google.com" in h.get("sender", "").lower() \
            or "calendarmessage" in h.get("content-class", "").lower():
        return SKIP  # meeting invites and their answers
    if ROBOTS.search(address.rpartition("@")[0]) or matches(address, ignore):
        return SKIP
    if clients and not matches(address, clients):
        return SKIP

    if any(a in me for a in to):
        owner = me[0]
    else:  # a shared address such as sales@, delivered to its members
        shared = [a for a in to if own(a) and a not in mailboxes]
        if not shared:
            return SKIP  # only copied, or another colleague's email
        owner = shared[0]
    reply_to = [a for _, a in addresses(h.get("reply-to", "")) if not own(a)]
    return Record("in", owner, rfc_id, refs, address, name,
                  tuple(dict.fromkeys([address, *reply_to])),
                  " ".join(_decode(h.get("subject", "")).split()))
