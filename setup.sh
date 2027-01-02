#!/usr/bin/env bash
# First setup of Ops Hub on the VPS. Safe to run again: it keeps what is already filled in.
# It only touches this folder and the Compose project "opshub".
set -euo pipefail
cd "$(dirname "$0")"
umask 077

stop() { echo; echo "STOP  $*" >&2; exit 1; }
saved() { [ -f .env ] && sed -n "s/^$1=//p" .env | tail -n 1 || true; }
save() { # name, value
  touch .env
  { grep -v "^$1=" .env || true; printf '%s=%s\n' "$1" "$2"; } > .env.new
  mv .env.new .env
}
ask() { # name, question, "secret" or "", "need" or "skip"
  local value="${!1:-$(saved "$1")}"
  while [ -z "$value" ]; do
    if [ "$3" = secret ]; then read -rsp "$2: " value; echo; else read -rp "$2: " value; fi
    [ -n "$value" ] || [ "$4" = need ] || break
  done
  save "$1" "$value"
}

docker compose version > /dev/null 2>&1 || stop "Docker Compose is not available to this user."
[ -f config.toml ] || stop "config.toml is missing. Copy config.example.toml and fill it in."
[ -f secrets/google-key.json ] || stop "secrets/google-key.json is missing. Put the Google key file there."
grep -q '"private_key"' secrets/google-key.json || stop "secrets/google-key.json is not a service account key."
mkdir -p brand

echo "Paste each value and press Enter. Secrets do not show on the screen."
ask OPSHUB_URL "Web address, for example https://opshub.example.com" "" need
case "$(saved OPSHUB_URL)" in https://*) ;; *) save OPSHUB_URL ""; stop "The web address must start with https://" ;; esac
ask ADMIN_EMAIL "Email of the only login" "" need
ask OPSHUB_SMTP_PASSWORD "App Password of the sender mailbox" secret need
save OPSHUB_SMTP_PASSWORD "$(saved OPSHUB_SMTP_PASSWORD | tr -d ' ')"
for name in $(sed -n 's/^chat_webhook_env *= *"\([A-Z0-9_]*\)".*/\1/p' config.toml); do
  ask "$name" "Google Chat link for $name (Enter to skip)" secret skip
done
[ -n "$(saved OPSHUB_SECRET)" ] || save OPSHUB_SECRET "$(openssl rand -hex 32)"
[ -n "$(saved SESSION_TIMEOUT_MINUTES)" ] || save SESSION_TIMEOUT_MINUTES 45
save WEB_BIND "${WEB_BIND:-$(saved WEB_BIND)}"
[ -n "$(saved WEB_BIND)" ] || save WEB_BIND 127.0.0.1
save WEB_PORT "${WEB_PORT:-$(saved WEB_PORT)}"
[ -n "$(saved WEB_PORT)" ] || save WEB_PORT 3400

# The app runs as user 10001, not as root.
chown 10001 config.toml secrets/google-key.json
chmod 600 .env config.toml secrets/google-key.json
chmod 755 brand
find brand -type f -exec chmod 644 {} +

docker compose build
echo
echo "Testing every connection. This sends nothing."
docker compose run --rm worker check || stop "Nothing was started. Fix the lines marked FAIL, then run this again. To type a value again, delete its line in .env first."

echo
read -rp "All connections work. Start Ops Hub now? This turns on Chat warnings and the daily email. (yes/no) " answer
[ "$answer" = yes ] || stop "Nothing was started. Run this again when you are ready."
docker compose up -d
echo
echo "Ops Hub is running. Point the front web server at $(saved WEB_BIND):$(saved WEB_PORT), then open $(saved OPSHUB_URL)"
echo "For a new setup link: docker compose exec web python -m opshub admin-link"
