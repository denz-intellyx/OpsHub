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
| Staff member is only in Cc | Not counted |
| Newsletters, no-reply senders, automatic emails, spam | Not counted |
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

   docker compose build
   docker compose run --rm worker check     # tests every connection, sends nothing
   docker compose run --rm worker scan      # reads the mailboxes, sends nothing
   docker compose run --rm worker preview   # shows the report, sends nothing
   docker compose up -d                     # starts the schedule, warnings and report
   ```

The key can read headers in every mailbox. Keep it on the VPS only.
`config.toml`, `.env`, `secrets/` and the database are ignored by Git.

### Resource use

`docker-compose.yml` caps the app at 256 MB of memory and half a CPU core.
In a test with 40 mailboxes, a year of history and 1,000 new emails per mailbox, it peaked at 115 MB.
A routine check then used about 0.2 seconds of CPU. The first read is slowed on purpose and can take an hour or more.
See the live use with `docker stats opshub-worker-1`.

### Daily use

```sh
docker compose exec worker python -m opshub preview      # report as it stands now
docker compose exec worker python -m opshub dismiss 12   # item 12 needed no reply
docker compose logs --tail 50 worker
```

### Tests

```sh
pip install -r requirements.txt pytest
python -m pytest
```
