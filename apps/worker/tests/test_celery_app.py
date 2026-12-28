from packsentinel_worker.celery_app import celery_app
from packsentinel_worker.tasks import ping


def test_ping_task_runs_eagerly() -> None:
    celery_app.conf.task_always_eager = True
    try:
        assert ping.delay().get(timeout=1) == "pong"
    finally:
        celery_app.conf.task_always_eager = False


def test_declares_the_three_queues() -> None:
    names = {queue.name for queue in celery_app.conf.task_queues}
    assert names == {"fetch", "analyze", "dynamic"}


def test_refuses_pickle_serialization() -> None:
    assert celery_app.conf.accept_content == ["json"]
    assert celery_app.conf.task_serializer == "json"


def test_late_ack_for_crash_safety() -> None:
    assert celery_app.conf.task_acks_late is True


def test_routes_pipeline_steps_to_their_queues() -> None:
    routes = celery_app.conf.task_routes
    assert routes["packsentinel.ingest"] == {"queue": "fetch"}
    assert routes["packsentinel.analyze"] == {"queue": "analyze"}
