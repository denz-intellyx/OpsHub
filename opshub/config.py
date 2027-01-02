"""Settings come from config.toml. Secrets come from environment variables."""
import os
import tomllib
from dataclasses import dataclass, replace
from datetime import date, time
from pathlib import Path
from zoneinfo import ZoneInfo

from .hours import OfficeClock

DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Company:
    name: str
    admin: str
    domains: frozenset
    exclude: frozenset
    chat_webhook: str


@dataclass(frozen=True)
class Config:
    companies: tuple
    clock: OfficeClock
    limit_seconds: float
    scan_minutes: int
    lookback_days: int
    report_time: time
    report_from: str
    report_to: tuple
    smtp_host: str
    smtp_port: int
    smtp_password: str
    ignore_senders: frozenset
    suppliers: frozenset
    client_domains: frozenset
    key_file: str
    db_path: str

    @property
    def own_domains(self) -> frozenset:
        return frozenset().union(*(c.domains for c in self.companies))


def _lower(values) -> frozenset:
    if isinstance(values, str):
        raise ConfigError(f"expected a list, got the text {values!r}")
    return frozenset(v.strip().lower() for v in values)


def load(path=None, env=None) -> Config:
    env = os.environ if env is None else env
    path = Path(path or env.get("OPSHUB_CONFIG", "config.toml"))
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
        office, email, report = raw["office"], raw.get("email", {}), raw["report"]
        companies = tuple(
            Company(
                name=c["name"],
                admin=c["admin"].lower(),
                domains=_lower(c["domains"]),
                exclude=_lower(c.get("exclude", [])),
                chat_webhook=env.get(c.get("chat_webhook_env", ""), ""),
            )
            for c in raw["company"]
        )
        config = Config(
            companies=companies,
            clock=OfficeClock(
                tz=ZoneInfo(office["timezone"]),
                start=time.fromisoformat(office["start"]),
                end=time.fromisoformat(office["end"]),
                weekdays=frozenset(DAYS.index(d.lower()) for d in office["days"]),
                holidays=frozenset(
                    d if isinstance(d, date) else date.fromisoformat(d)
                    for d in office.get("holidays", [])
                ),
            ),
            limit_seconds=float(office.get("limit_hours", 24)) * 3600,
            scan_minutes=int(email.get("scan_minutes", 15)),
            lookback_days=int(email.get("lookback_days", 7)),
            report_time=time.fromisoformat(report["time"]),
            report_from=report["from"],
            report_to=tuple(report["to"]),
            smtp_host=report.get("smtp_host", "smtp.gmail.com"),
            smtp_port=int(report.get("smtp_port", 465)),
            smtp_password=env.get("OPSHUB_SMTP_PASSWORD", ""),
            ignore_senders=_lower(email.get("ignore_senders", [])),
            suppliers=_lower(email.get("suppliers", [])),
            client_domains=_lower(email.get("client_domains", [])),
            key_file=env.get("OPSHUB_GOOGLE_KEY", "secrets/google-key.json"),
            db_path=env.get("OPSHUB_DB", "data/opshub.db"),
        )
    except FileNotFoundError:
        raise ConfigError(f"{path} not found. Copy config.example.toml first.") from None
    except (KeyError, ValueError, TypeError) as e:
        raise ConfigError(f"{path}: {type(e).__name__}: {e}") from e
    return validate(config)


def validate(config) -> Config:
    companies = config.companies
    if not companies or any(not c.domains for c in companies):
        raise ConfigError("every company needs at least one domain")
    if len({c.name for c in companies}) != len(companies):
        raise ConfigError("company names must be unique")
    if config.clock.start >= config.clock.end or config.scan_minutes < 1:
        raise ConfigError("office hours or scan_minutes are not valid")
    if config.lookback_days < 1:
        raise ConfigError("lookback_days must be at least 1")
    if not config.clock.weekdays or config.limit_seconds <= 0:
        raise ConfigError("choose at least one office day and a limit above zero")
    return config


def with_settings(config, saved) -> Config:
    """config.toml plus the values saved on the Settings page."""
    if not saved:
        return config
    c = config.clock
    try:
        return validate(replace(
            config,
            clock=replace(
                c,
                start=time.fromisoformat(saved["start"]) if "start" in saved else c.start,
                end=time.fromisoformat(saved["end"]) if "end" in saved else c.end,
                weekdays=frozenset(saved.get("weekdays", c.weekdays)),
                holidays=frozenset(date.fromisoformat(d) for d in saved["holidays"])
                if "holidays" in saved else c.holidays,
            ),
            limit_seconds=float(saved.get("limit_hours", config.limit_seconds / 3600)) * 3600,
            report_time=time.fromisoformat(saved["report_time"])
            if "report_time" in saved else config.report_time,
            report_to=tuple(saved.get("report_to", config.report_to)),
            ignore_senders=_lower(saved["ignore_senders"])
            if "ignore_senders" in saved else config.ignore_senders,
            suppliers=_lower(saved["suppliers"]) if "suppliers" in saved else config.suppliers,
        ))
    except (ValueError, TypeError) as e:
        raise ConfigError(f"saved settings: {e}") from e
