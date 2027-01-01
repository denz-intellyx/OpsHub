# Ops Hub

Connects the operations apps and mailboxes. It runs as its own Docker app.

## Module 1: missed-email KPI

Every 15 minutes, Ops Hub reads email **headers only** (never the body) in every staff mailbox of each company.
It lists the client emails that got no reply within 24 office hours (Mon to Fri, 8 AM to 6 PM, holidays excluded).

- **Warning:** a Google Chat message when an email reaches the limit.
- **Daily report:** one email at 6 PM on working days with who missed what. If a mailbox could not be read, the report says so.
- It never sends anything from a staff mailbox.

### What counts

| Case | Result |
|---|---|
| External person writes **To** a staff member | Needs a reply |
| External person writes to a shared address such as sales@ | Needs one reply from anyone, listed under that address |
| Supplier or partner, as set in Settings | Kept on its own list, with no Chat warning or daily report |
| Staff member is only in Cc | Not counted |
| Newsletters, no-reply senders, automatic emails, calendar invites, spam | Not counted |
| A colleague replies to the client | Counts as answered |
| Internal reply, forward to a supplier, or vacation auto-reply | Not an answer |
| Reply after 24 office hours | Still missed, shown as answered late |
| Several emails in one conversation | One item, timed from the first unanswered one |

**Known limit:** the app cannot read the text, so a last "Thank you" from a client counts as waiting for a reply.
Remove it with `dismiss` and its ID from the report.

### Setup on the VPS

1. In Google Cloud, enable **Gmail API** and **Admin SDK API**. Create a JSON key for the service account.
   If Google blocks key creation, the organization policy `iam.disableServiceAccountKeyCreation` is on.
2. In **each** company's Google Admin, authorize the service account's Client ID for:
   `https://www.googleapis.com/auth/gmail.metadata` and
   `https://www.googleapis.com/auth/admin.directory.user.readonly`
3. For the sender mailbox, turn on 2-Step Verification and create an App Password.
4. In each company's Chat space, open **Apps & integrations**, add a webhook, and copy its link.
5. On the VPS:

   ```sh
   git clone <this repository> /opt/opshub && cd /opt/opshub
   cp config.example.toml config.toml   # companies, admins, report addresses
   cp .env.example .env                 # App Password and webhook links
   mkdir secrets                        # put the key here as google-key.json
   chown 10001 config.toml secrets/google-key.json
   chmod 600 .env secrets/google-key.json

   mkdir brand                          # logos, see "Web app"
   docker compose build
   docker compose run --rm worker check     # tests every connection, sends nothing
   docker compose run --rm worker scan      # reads the mailboxes, sends nothing
   docker compose run --rm worker preview   # shows the report, sends nothing
   docker compose up -d                     # starts the schedule, warnings and report
   ```

The key can read headers in every mailbox. Keep it on the VPS only.
`config.toml`, `.env`, `secrets/` and the database are ignored by Git.

### Resource use

`docker-compose.yml` caps the reader at 256 MB and half a CPU core, and the web app at 192 MB and a quarter core.
In a test with 40 mailboxes, a year of history and 1,000 new emails per mailbox, the reader peaked at 115 MB.
A routine check then used about 0.2 seconds of CPU. The first read is slowed on purpose and can take an hour or more.
In a test with 20,000 emails in a year, with four reports made at once, the web app peaked at 143 MB.
One report can hold 20,000 emails. Above that, the app asks for fewer days.
See the live use with `docker stats opshub-worker-1 opshub-web-1`.

### Daily use

```sh
docker compose exec worker python -m opshub preview      # report as it stands now
docker compose exec worker python -m opshub dismiss 12   # item 12 needed no reply
docker compose logs --tail 50 worker
```

## Web app

One login only: the owner's. Staff never sign in. They still get the Google Chat warnings.

| Page | What for |
|---|---|
| Dashboard | Who misses emails, totals, scores and trend, and every email with no reply yet. Clients, or suppliers and partners |
| Emails | The emails of one person or of all. Remind in Chat, write to the client, close an email, move a sender to suppliers |
| Reports | Choose dates, company, staff and status, then download Excel (full list) or PDF (summary). Past daily emails |
| Mailboxes | Proof that every mailbox is read |
| Settings | Office hours, limit, holidays, suppliers, senders to ignore, the sign-in and its activity record |

On-time score = answered on time / (on time + late + still missed). Removed emails do not count.
Values saved on the Settings page win over `config.toml`.

**Mark as answered** is for a reply written as a new email, because Gmail does not link it to the client's email.
A late email stays late.

### Setup

1. Fill in the web part of `.env`. `OPSHUB_URL` must be the real https address.
2. Put logos made for a dark background in `brand/`: `logo-1.png` (shown everywhere), more `logo-*.png` (sign-in page),
   and `icon.png` (square, 512 px). Logos stay out of GitHub. Without them the app shows its name.
3. Point the front web server at the web app, on its own address. For Caddy:

   ```
   opshub.example.com {
       reverse_proxy 127.0.0.1:3400
   }
   ```

   If Caddy runs in Docker, set `WEB_BIND` to a Docker bridge address that only containers can reach, and use that address here.
4. `docker compose up -d`. The address in `ADMIN_EMAIL` gets an email with a setup link that works for 1 hour.
   For a new link: `docker compose exec web python -m opshub admin-link`

### Sign-in and security

- There is no registration page. The first sign-in sets up an authenticator app and shows 10 recovery codes once.
- **Lost phone:** use a recovery code. Without one: `docker compose exec web python -m opshub reset-2fa`
- **Change the owner:** change `ADMIN_EMAIL` and run `docker compose up -d`. The old login is removed, and the new address gets a setup link.
- **Change the session time:** `SESSION_TIMEOUT_MINUTES` (default 45). It counts from sign-in and is not extended.
- 5 wrong tries pause sign-in for 15 minutes. The settings need a 2FA code from the last 15 minutes.
- New passwords are checked against known leaks at haveibeenpwned.com. Only the first 5 characters of a hash are sent.
- **Backup:** `docker compose exec web python -c "import sqlite3; sqlite3.connect('/data/opshub.db').execute(\"VACUUM INTO '/data/backup.db'\")"`,
  then `docker compose cp web:/data/backup.db .`. Keep `.env` in a safe place too, because 2FA needs `OPSHUB_SECRET`.

### Tests

```sh
pip install -r requirements.txt pytest
python -m pytest
```
