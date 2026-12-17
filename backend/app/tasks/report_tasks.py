"""Celery background tasks for scheduled enterprise report generation."""

from flask import current_app

from app.extensions import celery_app
from app.services.reporting_service import execute_report_schedule


@celery_app.task(name="reports.execute_schedule")
def execute_report_schedule_task(schedule_id: int, actor_id: int) -> dict:
    """Execute a scheduled enterprise report asynchronously."""
    execution = execute_report_schedule(schedule_id, actor_id)
    return {
        "execution_id": execution.id,
        "status": execution.status,
        "report_id": execution.report_id,
    }


def dispatch_scheduled_report(schedule_id: int, actor_id: int) -> dict:
    """Dispatch scheduled report execution via Celery or eagerly in test mode."""
    if current_app.config.get("CELERY_TASK_ALWAYS_EAGER"):
        return execute_report_schedule_task(schedule_id, actor_id)
    async_res = execute_report_schedule_task.delay(schedule_id, actor_id)
    return {"task_id": async_res.id, "status": "queued"}
