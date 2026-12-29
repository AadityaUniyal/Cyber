"""Celery application (docs/adr/0003-celery-redis-job-queue.md).

Start a worker locally with:
    uv run celery -A packsentinel_worker.celery_app worker -Q fetch,analyze --loglevel=INFO

The sandbox host consumes only the ``dynamic`` queue.
"""

from celery import Celery
from kombu.entity import Queue

from packsentinel_core.config import get_settings

QUEUE_FETCH = "fetch"
QUEUE_ANALYZE = "analyze"
QUEUE_DYNAMIC = "dynamic"


def create_celery() -> Celery:
    settings = get_settings()
    app = Celery("packsentinel", broker=settings.redis_url, backend=settings.redis_url)
    app.conf.update(
        task_queues=[Queue(QUEUE_FETCH), Queue(QUEUE_ANALYZE), Queue(QUEUE_DYNAMIC)],
        task_default_queue=QUEUE_ANALYZE,
        task_routes={
            "packsentinel.ingest": {"queue": QUEUE_FETCH},
            "packsentinel.analyze": {"queue": QUEUE_ANALYZE},
            "packsentinel.dynamic": {"queue": QUEUE_DYNAMIC},
            "packsentinel.osv_check": {"queue": QUEUE_FETCH},
        },
        # Re-deliver a task if a worker dies mid-job; tasks must therefore be idempotent.
        task_acks_late=True,
        task_reject_on_worker_lost=True,
        worker_prefetch_multiplier=1,
        # Hard ceiling so a pathological package cannot pin a worker forever (threat model T4).
        task_time_limit=300,
        task_soft_time_limit=240,
        # JSON only: pickle would let anyone who can write to Redis execute code in workers.
        task_serializer="json",
        result_serializer="json",
        accept_content=["json"],
        result_expires=3600,
        broker_connection_retry_on_startup=True,
    )
    if settings.osv_check_minutes:
        app.conf.beat_schedule = {
            "osv-check": {
                "task": "packsentinel.osv_check",
                "schedule": settings.osv_check_minutes * 60.0,
                "options": {"queue": QUEUE_FETCH},
            }
        }
    app.autodiscover_tasks(["packsentinel_worker"])
    return app


celery_app = create_celery()
