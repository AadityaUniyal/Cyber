"""Celery tasks. Real analysis tasks arrive in M2-M4; ``ping`` proves the wiring works."""

from packsentinel_worker.celery_app import celery_app


@celery_app.task(name="packsentinel.ping")  # type: ignore[untyped-decorator]
def ping() -> str:
    return "pong"
