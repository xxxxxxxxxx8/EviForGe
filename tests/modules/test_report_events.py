from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

from eviforge.modules.reports import MOST_EVENTS, closest

DAY = datetime(2026, 3, 14, tzinfo=timezone.utc)


class Time(str):
    """A time that counts how often it is compared with another one."""

    work = 0

    def __getitem__(self, part) -> Time:
        return Time(str.__getitem__(self, part))

    def __lt__(self, other) -> bool:
        Time.work += 1
        return str.__lt__(self, other)

    def __le__(self, other) -> bool:
        Time.work += 1
        return str.__le__(self, other)

    def __gt__(self, other) -> bool:
        Time.work += 1
        return str.__gt__(self, other)

    def __ge__(self, other) -> bool:
        Time.work += 1
        return str.__ge__(self, other)


def after(seconds: float) -> str:
    return (DAY + timedelta(seconds=seconds)).isoformat()


def test_only_events_around_a_finding_are_printed() -> None:
    lucky = random.Random(3)
    events = [{"time": time} for time in sorted(after(lucky.randrange(100 * 86400)) for _ in range(4_000))]
    findings = [{"time": None}, {"time": "some day"}, *({"time": after(lucky.randrange(86_400_000) / 10)} for _ in range(30))]
    dates = [datetime.fromisoformat(item["time"]) for item in findings[2:]]
    near = [event for event in events if any(abs(datetime.fromisoformat(event["time"]) - date) <= timedelta(minutes=10) for date in dates)]
    assert 0 < len(near) < MOST_EVENTS
    assert closest(events, findings) == near


def test_a_large_case_is_not_compared_piece_by_piece() -> None:
    # Events and findings a year apart, so that no event is near and every one has to be looked at.
    events = [{"time": Time(after(60 * number))} for number in range(5_000)]
    findings = [{"time": after(366 * 86400 + 60 * number)} for number in range(2_000)]
    Time.work = 0
    assert closest(events, findings) == events[:MOST_EVENTS]
    assert Time.work < len(events) * 20


def test_a_small_case_is_printed_completely() -> None:
    events = [{"time": after(number)} for number in range(MOST_EVENTS)]
    assert closest(events, []) == events
