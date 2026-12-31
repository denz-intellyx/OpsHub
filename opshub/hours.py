"""Office-hours clock: only time inside working hours counts."""
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta
from zoneinfo import ZoneInfo


@dataclass(frozen=True)
class OfficeClock:
    tz: ZoneInfo
    start: time
    end: time
    weekdays: frozenset = frozenset({0, 1, 2, 3, 4})
    holidays: frozenset = field(default_factory=frozenset)

    def is_workday(self, day: date) -> bool:
        return day.weekday() in self.weekdays and day not in self.holidays

    def elapsed(self, start_ts: float, end_ts: float) -> float:
        """Office seconds between two Unix timestamps."""
        if end_ts <= start_ts:
            return 0.0
        day = datetime.fromtimestamp(start_ts, self.tz).date()
        last = datetime.fromtimestamp(end_ts, self.tz).date()
        total = 0.0
        while day <= last:
            if self.is_workday(day):
                opens = datetime.combine(day, self.start, self.tz).timestamp()
                closes = datetime.combine(day, self.end, self.tz).timestamp()
                total += max(0.0, min(end_ts, closes) - max(start_ts, opens))
            day += timedelta(days=1)
        return total

    def due(self, start_ts: float, seconds: float):
        """When this many office seconds have passed. None if not within two years."""
        day, left = datetime.fromtimestamp(start_ts, self.tz).date(), seconds
        for _ in range(730):
            if self.is_workday(day):
                opens = max(start_ts, datetime.combine(day, self.start, self.tz).timestamp())
                open_for = datetime.combine(day, self.end, self.tz).timestamp() - opens
                if open_for >= left:
                    return opens + left
                left -= max(0.0, open_for)
            day += timedelta(days=1)
        return None
