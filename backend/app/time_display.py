"""库内时间为 naive UTC；展示与统计桶按 Asia/Shanghai 换算。"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

try:
    from zoneinfo import ZoneInfo

    TZ_CN = ZoneInfo("Asia/Shanghai")
except Exception:  # pragma: no cover
    TZ_CN = timezone(timedelta(hours=8))

TZ_UTC = timezone.utc


def naive_utc_to_shanghai(dt: datetime) -> datetime:
    if dt.tzinfo is not None:
        return dt.astimezone(TZ_CN)
    return dt.replace(tzinfo=TZ_UTC).astimezone(TZ_CN)


def local_hour_bucket(dt: datetime) -> str:
    return naive_utc_to_shanghai(dt).strftime("%H:00")


def local_month_day_bucket(dt: datetime) -> str:
    return naive_utc_to_shanghai(dt).strftime("%m-%d")
