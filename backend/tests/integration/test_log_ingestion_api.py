"""Integration tests for log sources, ingestion, uploads, deduplication, and explorer APIs."""

import io

from app.extensions import db
from app.models.rbac import Role
from app.models.user import User
from app.tasks.ingestion_tasks import process_ingestion_batch_task
from app.utils.security import hash_password

STRONG_PW = "ShieldPhase3!2026#Sec"


def _create_user(email: str, username: str, role_name: str) -> User:
    role = Role.query.filter_by(name=role_name).first()
    user = User(
        email=email,
        username=username,
        full_name=role_name,
        password_hash=hash_password(STRONG_PW),
        roles=[role],
    )
    db.session.add(user)
    db.session.commit()
    return user


def _auth_headers(client, email: str) -> dict[str, str]:
    res = client.post("/api/v1/auth/login", json={"email": email, "password": STRONG_PW})
    return {"Authorization": f"Bearer {res.get_json()['data']['access_token']}"}


def test_log_source_crud_and_rbac(client, app):
    """Security engineer can CRUD log sources; viewer is forbidden from write."""
    with app.app_context():
        _create_user("eng@cs.local", "eng1", "security_engineer")
        _create_user("viewer@cs.local", "viewer1", "viewer")

    eng_h = _auth_headers(client, "eng@cs.local")
    viewer_h = _auth_headers(client, "viewer@cs.local")

    # Viewer cannot create source
    forb = client.post(
        "/api/v1/sources",
        headers=viewer_h,
        json={"name": "v-src", "source_type": "application", "parser_type": "json"},
    )
    assert forb.status_code == 403

    # Engineer creates source
    create_res = client.post(
        "/api/v1/sources",
        headers=eng_h,
        json={
            "name": "prod-api-logs",
            "source_type": "application",
            "parser_type": "json",
            "description": "Production API JSON logs",
        },
    )
    assert create_res.status_code == 201
    src = create_res.get_json()["data"]["source"]
    assert src["ingest_key"].startswith("cs_src_")
    src_id = src["id"]

    # List & update
    assert client.get("/api/v1/sources", headers=viewer_h).status_code == 200
    patch_res = client.patch(
        f"/api/v1/sources/{src_id}",
        headers=eng_h,
        json={"description": "Updated description"},
    )
    assert patch_res.status_code == 200

    # Deactivate
    del_res = client.delete(f"/api/v1/sources/{src_id}", headers=eng_h)
    assert del_res.status_code == 200
    assert del_res.get_json()["data"]["source"]["is_active"] is False


def test_rest_ingest_idempotency_dedup_and_source_key(client, app):
    """X-Source-Key ingestion normalizes, deduplicates events, and tracks parsing errors."""
    with app.app_context():
        _create_user("eng@cs.local", "eng1", "security_engineer")

    eng_h = _auth_headers(client, "eng@cs.local")
    src = client.post(
        "/api/v1/sources",
        headers=eng_h,
        json={"name": "fw-json", "source_type": "network_security", "parser_type": "json"},
    ).get_json()["data"]["source"]

    events = [
        {
            "timestamp": "2026-12-17T10:00:00Z",
            "hostname": "fw-01",
            "source_ip": "198.51.100.5",
            "event_category": "network",
            "event_action": "deny",
            "severity": "high",
        },
        {
            "timestamp": "2026-12-17T10:00:00Z",
            "hostname": "fw-01",
            "source_ip": "198.51.100.5",
            "event_category": "network",
            "event_action": "deny",
            "severity": "high",
        },  # duplicate within batch
        "not-valid-json",  # parsing error
    ]

    res = client.post(
        "/api/v1/logs/ingest",
        headers={"X-Source-Key": src["ingest_key"]},
        json={"source_id": 99999, "idempotency_key": "batch-001", "events": events},
    )
    assert res.status_code == 202
    batch = res.get_json()["data"]["batch"]
    assert batch["source_id"] == src["id"]  # never trusted client source_id
    assert batch["status"] == "completed_with_errors"
    assert batch["parsed_records"] == 1
    assert batch["duplicate_records"] == 1
    assert batch["failed_records"] == 1

    # Idempotency replay
    replay = client.post(
        "/api/v1/logs/ingest",
        headers={"X-Source-Key": src["ingest_key"]},
        json={"idempotency_key": "batch-001", "events": events},
    )
    assert replay.status_code == 200
    assert replay.get_json()["data"]["idempotent_replay"] is True

    # Inspect parsing errors, events, and stats
    err_res = client.get(f"/api/v1/logs/batches/{batch['id']}/errors", headers=eng_h)
    assert err_res.status_code == 200
    assert len(err_res.get_json()["data"]["errors"]) == 1

    ev_res = client.get("/api/v1/logs?severity=high", headers=eng_h)
    assert ev_res.status_code == 200
    ev_list = ev_res.get_json()["data"]["events"]
    assert len(ev_list) == 1

    detail_res = client.get(f"/api/v1/logs/{ev_list[0]['id']}", headers=eng_h)
    assert detail_res.status_code == 200

    stats_res = client.get("/api/v1/logs/stats", headers=eng_h)
    assert stats_res.status_code == 200
    assert stats_res.get_json()["data"]["total_events"] == 1


def test_file_upload_security_and_celery_task(client, app):
    """File upload rejects path traversal/bad extensions and processes valid .log files."""
    with app.app_context():
        _create_user("analyst@cs.local", "analyst1", "security_analyst")
        _create_user("eng@cs.local", "eng1", "security_engineer")

    eng_h = _auth_headers(client, "eng@cs.local")
    analyst_h = _auth_headers(client, "analyst@cs.local")

    src_id = client.post(
        "/api/v1/sources",
        headers=eng_h,
        json={"name": "linux-ssh", "source_type": "authentication", "parser_type": "linux_auth"},
    ).get_json()["data"]["source"]["id"]

    # Reject disallowed .exe extension
    bad_ext = client.post(
        "/api/v1/logs/upload",
        headers=analyst_h,
        data={"source_id": str(src_id), "file": (io.BytesIO(b"abc"), "../../evil.exe")},
        content_type="multipart/form-data",
    )
    assert bad_ext.status_code == 400

    # Valid .log upload with path traversal prefix stripped safely
    log_content = (
        b"Dec 17 12:00:00 ssh-01 sshd[10]: Accepted publickey for ops "
        b"from 192.0.2.50 port 2222 ssh2\n"
    )
    ok_res = client.post(
        "/api/v1/logs/upload",
        headers=analyst_h,
        data={"source_id": str(src_id), "file": (io.BytesIO(log_content), "../../auth.log")},
        content_type="multipart/form-data",
    )
    assert ok_res.status_code == 202
    batch = ok_res.get_json()["data"]["batch"]
    assert batch["original_filename"] == "auth.log"
    assert batch["parsed_records"] == 1

    # Direct Celery task invocation (retry-safe)
    with app.app_context():
        task_res = process_ingestion_batch_task.run(batch["id"])
        assert task_res["batch_id"] == batch["id"]
        assert task_res["duplicate_records"] == 1
