from __future__ import annotations

import logging

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.interval import IntervalTrigger

from app.alerter import DriftAlerter
from app.config import get_settings
from app.database import SessionLocal
from app.services import run_all_enabled_scans

logger = logging.getLogger(__name__)


def create_scheduler(alerter: DriftAlerter) -> BackgroundScheduler:
    """Create a configured APScheduler BackgroundScheduler for periodic scans."""
    settings = get_settings()
    scheduler = BackgroundScheduler(timezone="UTC")

    def _scheduled_scan_job() -> None:
        logger.info("Starting scheduled attack-surface scan for all enabled targets")
        db = SessionLocal()
        try:
            results = run_all_enabled_scans(db, alerter)
            logger.info("Scheduled scan finished: %d target(s) scanned", len(results))
        except Exception:
            logger.exception("Scheduled scan job encountered an unexpected error")
        finally:
            db.close()

    if settings.enable_scheduler and settings.scan_interval_minutes > 0:
        scheduler.add_job(
            _scheduled_scan_job,
            trigger=IntervalTrigger(minutes=settings.scan_interval_minutes),
            id="scan_all_enabled_targets",
            replace_existing=True,
            max_instances=1,
            coalesce=True,
        )

    return scheduler
