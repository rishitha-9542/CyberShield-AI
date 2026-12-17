"""Unit tests for the /api/v1/health endpoint and security headers."""


def test_health_endpoint_returns_healthy(client):
    """Health check returns 200 and standard success envelope."""
    response = client.get("/api/v1/health")
    assert response.status_code == 200

    body = response.get_json()
    assert body["success"] is True
    assert body["error"] is None
    assert body["data"]["service"] == "cybershield-ai-api"
    assert body["data"]["status"] == "healthy"
    assert body["data"]["dependencies"]["database"] == "up"
    assert body["data"]["dependencies"]["redis"] == "skipped_in_test"


def test_security_headers_present(client):
    """Defensive HTTP security headers are attached to responses."""
    response = client.get("/api/v1/health")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"


def test_404_returns_standard_error_envelope(client):
    """Unknown routes return standardized JSON 404 envelope."""
    response = client.get("/api/v1/nonexistent-route")
    assert response.status_code == 404
    body = response.get_json()
    assert body["success"] is False
    assert body["error"]["code"] == "NOT_FOUND"
