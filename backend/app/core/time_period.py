"""Périodes calendaires locales au site (décisions D2, D5, D9).

Toutes les bornes sont calculées côté serveur dans le fuseau du site, puis
renvoyées en UTC naïf (format stocké dans ``IntrusionsAlerts.timestamp``).
La borne de fin est exclusive : ``[00:00, 24:00)`` en heure locale.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Any, Dict, Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from app.core.config import settings

DEFAULT_SITE_TIMEZONE = "Africa/Lubumbashi"
ALLOWED_PERIODS = ("today", "yesterday", "week", "month")
MAX_RANGE_DAYS = 366


class PeriodError(ValueError):
    """Erreur de paramètre de période, convertible en HTTPException."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class PeriodBounds:
    """Bornes d'une période exprimée en heure locale du site."""

    date_from: str
    date_to: str
    timezone: str
    start_utc: datetime
    end_utc: datetime

    def to_dict(self) -> Dict[str, Any]:
        return {
            "date_from": self.date_from,
            "date_to": self.date_to,
            "timezone": self.timezone,
            "period_start": self.start_utc.isoformat(),
            "period_end": self.end_utc.isoformat(),
        }


def get_zone(name: Optional[str]) -> ZoneInfo:
    try:
        return ZoneInfo((name or DEFAULT_SITE_TIMEZONE).strip() or DEFAULT_SITE_TIMEZONE)
    except (ZoneInfoNotFoundError, ValueError):
        return ZoneInfo(DEFAULT_SITE_TIMEZONE)


def site_timezone_name(db: Any = None) -> str:
    """Fuseau du site : celui de la table ``sites`` si elle existe, sinon le défaut."""
    if db is not None:
        try:
            from app.db.models import Site  # import tardif : la table peut ne pas exister

            row = db.query(Site).order_by(Site.id.asc()).first()
            if row is not None and getattr(row, "timezone", None):
                get_zone(row.timezone)
                return str(row.timezone).strip()
        except Exception:
            pass
    return getattr(settings, "SITE_TIMEZONE", DEFAULT_SITE_TIMEZONE) or DEFAULT_SITE_TIMEZONE


def local_now(tz_name: str, now_utc: Optional[datetime] = None) -> datetime:
    if now_utc is None:
        now_utc = datetime.now(timezone.utc)
    if now_utc.tzinfo is None:
        now_utc = now_utc.replace(tzinfo=timezone.utc)
    return now_utc.astimezone(get_zone(tz_name))


def local_today(tz_name: str, now_utc: Optional[datetime] = None) -> date:
    return local_now(tz_name, now_utc).date()


def to_utc_naive(local_dt: datetime, tz_name: str) -> datetime:
    """Convertit une heure locale naïve du site en UTC naïf."""
    aware = local_dt.replace(tzinfo=get_zone(tz_name))
    return aware.astimezone(timezone.utc).replace(tzinfo=None)


def day_bounds_utc(tz_name: str, day: date) -> tuple[datetime, datetime]:
    """Bornes UTC naïves [00:00, 24:00) du jour local ``day``."""
    start_local = datetime(day.year, day.month, day.day, 0, 0, 0)
    end_local = start_local + timedelta(days=1)
    return to_utc_naive(start_local, tz_name), to_utc_naive(end_local, tz_name)


def parse_local_date(value: str, field_name: str = "date") -> date:
    raw = (value or "").strip()
    if not raw:
        raise PeriodError(f"Paramètre '{field_name}' vide.", 422)
    # Accepte uniquement YYYY-MM-DD (pas d'heure, pas de fuseau).
    if len(raw) != 10:
        raise PeriodError(
            f"Paramètre '{field_name}' invalide (format AAAA-MM-JJ attendu).", 422
        )
    try:
        return date.fromisoformat(raw)
    except ValueError:
        raise PeriodError(
            f"Paramètre '{field_name}' invalide (format AAAA-MM-JJ attendu).", 422
        )


def resolve_period(
    db: Any = None,
    date_value: Optional[str] = None,
    period: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    now_utc: Optional[datetime] = None,
    default_today: bool = False,
) -> Optional[PeriodBounds]:
    """Résout une période optionnelle.

    Priorité : ``date`` > ``from``/``to`` > ``period``. Fournir deux familles
    de paramètres différentes est refusé (422). Sans aucun paramètre, renvoie
    ``None`` sauf si ``default_today=True`` (jour local courant).
    """
    given = [bool(date_value), bool(period), bool(date_from), bool(date_to)]
    if sum(given) > 1:
        if given[0] and (given[1] or given[2] or given[3]):
            raise PeriodError(
                "Paramètres de période incompatibles : utilisez soit 'date', "
                "soit 'period', soit 'from'/'to'.",
                422,
            )
        if given[1] and (given[2] or given[3]):
            raise PeriodError(
                "Paramètres de période incompatibles : 'period' ne se combine "
                "pas avec 'from'/'to'.",
                422,
            )
        if given[3] and not given[2]:
            raise PeriodError("Le paramètre 'to' exige le paramètre 'from'.", 422)

    if not any(given):
        if not default_today:
            return None
        date_value = None
        period = "today"

    tz_name = site_timezone_name(db)
    today = local_today(tz_name, now_utc)

    if date_value:
        try:
            day = parse_local_date(date_value, "date")
        except PeriodError:
            raise
        if day > today:
            raise PeriodError("La date ne peut pas être dans le futur.", 400)
        start, end = day_bounds_utc(tz_name, day)
        return PeriodBounds(day.isoformat(), day.isoformat(), tz_name, start, end)

    if period:
        value = str(period).strip().lower()
        if value not in ALLOWED_PERIODS:
            raise PeriodError(
                f"Paramètre 'period' invalide (valeurs : {', '.join(ALLOWED_PERIODS)}).",
                422,
            )
        if value == "today":
            first, last = today, today
        elif value == "yesterday":
            first = last = today - timedelta(days=1)
        elif value == "week":
            first = today - timedelta(days=today.weekday())  # lundi
            last = first + timedelta(days=6)  # dimanche
        else:  # month
            first = today.replace(day=1)
            if first.month == 12:
                next_first = date(first.year + 1, 1, 1)
            else:
                next_first = date(first.year, first.month + 1, 1)
            last = next_first - timedelta(days=1)
        start, _ = day_bounds_utc(tz_name, first)
        _, end = day_bounds_utc(tz_name, last)
        return PeriodBounds(first.isoformat(), last.isoformat(), tz_name, start, end)

    # from / to
    first_day = parse_local_date(date_from, "from")
    last_day = parse_local_date(date_to, "to") if date_to else first_day
    if first_day > last_day:
        raise PeriodError(
            "La date de début doit précéder ou égaler la date de fin.", 422
        )
    if first_day > today:
        raise PeriodError("La date de début ne peut pas être dans le futur.", 400)
    if last_day > today:
        raise PeriodError("La date de fin ne peut pas être dans le futur.", 400)
    if (last_day - first_day).days + 1 > MAX_RANGE_DAYS:
        raise PeriodError(
            f"La période ne peut pas dépasser {MAX_RANGE_DAYS} jours.", 400
        )
    start, _ = day_bounds_utc(tz_name, first_day)
    _, end = day_bounds_utc(tz_name, last_day)
    return PeriodBounds(
        first_day.isoformat(), last_day.isoformat(), tz_name, start, end
    )
