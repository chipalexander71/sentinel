"""
Sentinel Scheduler — Cron-style task scheduling for background jobs.

Wraps APScheduler to provide a simple interface for scheduling recurring tasks
like scans, baseline checks, threat feed updates, and data pruning.

Usage:
    scheduler = Scheduler()
    scheduler.add_cron_job("daily_scan", scan_function, hour=2, minute=0)
    scheduler.add_interval_job("process_check", check_processes, seconds=30)
    scheduler.start()
"""

import logging
from typing import Callable, Any

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger
from apscheduler.events import EVENT_JOB_ERROR, EVENT_JOB_EXECUTED

logger = logging.getLogger("sentinel.scheduler")


class Scheduler:
    """
    Background task scheduler for Sentinel.

    All jobs run in a thread pool and don't block the main application.
    """

    def __init__(self, max_workers: int = 4):
        self._scheduler = BackgroundScheduler(
            executors={"default": {"type": "threadpool", "max_workers": max_workers}},
            job_defaults={"coalesce": True, "max_instances": 1},
        )
        self._scheduler.add_listener(self._on_job_event, EVENT_JOB_EXECUTED | EVENT_JOB_ERROR)

    def _on_job_event(self, event) -> None:
        """Log job execution results."""
        if event.exception:
            logger.error(
                "Scheduled job '%s' failed: %s",
                event.job_id,
                event.exception,
                exc_info=True,
            )
        else:
            logger.debug("Scheduled job '%s' completed successfully.", event.job_id)

    def add_cron_job(
        self,
        job_id: str,
        func: Callable,
        cron_expr: str | None = None,
        **cron_kwargs: Any,
    ) -> None:
        """
        Add a cron-scheduled job.

        Args:
            job_id:     Unique identifier for the job.
            func:       The function to execute.
            cron_expr:  Cron expression string (e.g., "0 2 * * *").
                        If provided, cron_kwargs are ignored.
            **cron_kwargs: APScheduler CronTrigger kwargs
                          (hour, minute, day_of_week, etc.)
        """
        if cron_expr:
            trigger = CronTrigger.from_crontab(cron_expr)
        else:
            trigger = CronTrigger(**cron_kwargs)

        self._scheduler.add_job(func, trigger, id=job_id, replace_existing=True)
        logger.info("Cron job added: '%s'", job_id)

    def add_interval_job(
        self,
        job_id: str,
        func: Callable,
        seconds: int | None = None,
        minutes: int | None = None,
        hours: int | None = None,
    ) -> None:
        """
        Add an interval-scheduled job.

        Args:
            job_id:  Unique identifier.
            func:    The function to execute.
            seconds/minutes/hours: Interval duration.
        """
        kwargs = {}
        if seconds:
            kwargs["seconds"] = seconds
        if minutes:
            kwargs["minutes"] = minutes
        if hours:
            kwargs["hours"] = hours

        trigger = IntervalTrigger(**kwargs)
        self._scheduler.add_job(func, trigger, id=job_id, replace_existing=True)
        logger.info("Interval job added: '%s' (every %s)", job_id, kwargs)

    def remove_job(self, job_id: str) -> None:
        """Remove a scheduled job."""
        try:
            self._scheduler.remove_job(job_id)
            logger.info("Job removed: '%s'", job_id)
        except Exception:
            logger.warning("Job '%s' not found for removal.", job_id)

    def get_jobs(self) -> list[dict]:
        """List all scheduled jobs with their next run time."""
        jobs = []
        for job in self._scheduler.get_jobs():
            jobs.append({
                "id": job.id,
                "name": job.name,
                "next_run": str(job.next_run_time) if job.next_run_time else None,
                "trigger": str(job.trigger),
            })
        return jobs

    def start(self) -> None:
        """Start the scheduler."""
        if not self._scheduler.running:
            self._scheduler.start()
            logger.info("Scheduler started with %d jobs.", len(self._scheduler.get_jobs()))

    def shutdown(self) -> None:
        """Gracefully shutdown the scheduler."""
        if self._scheduler.running:
            self._scheduler.shutdown(wait=True)
            logger.info("Scheduler shut down.")
