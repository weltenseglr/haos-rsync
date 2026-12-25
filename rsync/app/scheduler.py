"""Cron parsing and in-process scheduled transfer runner."""

from __future__ import annotations

import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .models import TransferJob, ValidationError

LOGGER = logging.getLogger("guided_rsync.scheduler")

if TYPE_CHECKING:
    from .services import AppService


def validate_timezone(timezone: str) -> ZoneInfo:
    """Return a configured IANA timezone or a user-facing validation error."""
    try:
        return ZoneInfo(timezone)
    except (ZoneInfoNotFoundError, ValueError) as err:
        raise ValidationError("Choose a valid timezone.") from err


class CronExpression:
    """Validate and match standard five-field cron expressions."""

    def __init__(self, expression: str) -> None:
        fields = expression.split()
        if len(fields) != 5:
            raise ValidationError("Cron schedule must have five fields: minute hour day month weekday.")
        ranges = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))
        self.fields = tuple(
            self._parse_field(field, low, high) for field, (low, high) in zip(fields, ranges, strict=True)
        )
        self.any_day = fields[2] == "*"
        self.any_weekday = fields[4] == "*"

    @staticmethod
    def _parse_field(field: str, minimum: int, maximum: int) -> frozenset[int]:
        values: set[int] = set()
        for item in field.split(","):
            base, slash, step_text = item.partition("/")
            try:
                step = int(step_text) if slash else 1
            except ValueError as err:
                raise ValidationError("Cron step must be a positive number.") from err
            if step < 1:
                raise ValidationError("Cron step must be a positive number.")
            if base == "*":
                start, end = minimum, maximum
            elif "-" in base:
                pieces = base.split("-", maxsplit=1)
                try:
                    start, end = int(pieces[0]), int(pieces[1])
                except ValueError as err:
                    raise ValidationError("Cron ranges must contain numbers.") from err
            else:
                try:
                    start = int(base)
                    end = maximum if slash else start
                except ValueError as err:
                    raise ValidationError("Cron fields must contain numbers, ranges, lists, or '*'.") from err
            if start < minimum or end > maximum or start > end:
                raise ValidationError(f"Cron values must be between {minimum} and {maximum}.")
            values.update(range(start, end + 1, step))
        if not values:
            raise ValidationError("Cron field cannot be empty.")
        return frozenset(values)

    def matches(self, value: datetime) -> bool:
        minute, hour, day, month, weekday = self.fields
        cron_weekday = (value.weekday() + 1) % 7
        weekday_match = cron_weekday in weekday or (cron_weekday == 0 and 7 in weekday)
        if not (value.minute in minute and value.hour in hour and value.month in month):
            return False
        day_match = value.day in day
        if self.any_day or self.any_weekday:
            return day_match and weekday_match
        return day_match or weekday_match


def upcoming_runs(expression: str, timezone: str, count: int = 5) -> list[str]:
    cron = CronExpression(expression)
    zone = validate_timezone(timezone)
    current = datetime.now(UTC).replace(second=0, microsecond=0) + timedelta(minutes=1)
    found: list[str] = []
    for _ in range(60 * 24 * 366):
        local_time = current.astimezone(zone)
        if cron.matches(local_time):
            found.append(local_time.isoformat())
            if len(found) == count:
                return found
        current += timedelta(minutes=1)
    raise ValidationError("Could not find upcoming runs for this schedule within a year.")


class Scheduler:
    """Run persisted cron jobs once per matching local minute."""

    def __init__(self, service: AppService) -> None:
        self.service = service
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="rsync-scheduler", daemon=True)
        self._pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="rsync-job")
        self._last_runs: set[tuple[str, str]] = set()

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=3)
        self._pool.shutdown(wait=False, cancel_futures=True)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._check_jobs()
            except Exception:
                LOGGER.exception("Scheduler tick failed")
            self._stop.wait(5)

    def _check_jobs(self) -> None:
        state = self.service.store.read()
        now_utc = datetime.now(UTC)
        for raw in state.get("jobs", []):
            if not raw.get("enabled", True) or not raw.get("schedule"):
                continue
            job = TransferJob.from_mapping(raw)
            try:
                zone = ZoneInfo(job.timezone)
            except ZoneInfoNotFoundError, ValueError:
                LOGGER.warning("Ignoring schedule with invalid timezone for job %s", job.id)
                continue
            local_now = now_utc.astimezone(zone)
            if not CronExpression(job.schedule or "").matches(local_now):
                continue
            key = (job.id, local_now.strftime("%Y-%m-%dT%H:%M%z"))
            if key not in self._last_runs and not self._already_recorded(job.id, local_now):
                self._last_runs.add(key)
                self._pool.submit(self.service.run_job, job.id)
        if len(self._last_runs) > 500:
            cutoff = now_utc.timestamp() - 3 * 24 * 60 * 60
            self._last_runs = {item for item in self._last_runs if self._key_recent(item, cutoff)}

    @staticmethod
    def _key_recent(item: tuple[str, str], cutoff: float) -> bool:
        try:
            return datetime.strptime(item[1], "%Y-%m-%dT%H:%M%z").timestamp() > cutoff
        except ValueError:
            return False

    def _already_recorded(self, job_id: str, scheduled_time: datetime) -> bool:
        for record in self.service.store.read().get("runs", [])[-100:]:
            if record.get("job_id") != job_id:
                continue
            try:
                recorded = datetime.fromisoformat(record["started_at"]).astimezone(scheduled_time.tzinfo)
            except KeyError, TypeError, ValueError:
                continue
            if recorded.strftime("%Y-%m-%dT%H:%M%z") == scheduled_time.strftime("%Y-%m-%dT%H:%M%z"):
                return True
        return False
