"""Unit tests for Phase 8 PR #21 production config and container hardening."""

from pathlib import Path

import pytest

from app.config import ProductionConfig

REPO_ROOT = Path(__file__).resolve().parents[3]


def _valid_prod_cfg() -> dict:
    return {
        "DEBUG": False,
        "TESTING": False,
        "SECRET_KEY": "a" * 48,
        "JWT_SECRET_KEY": "b" * 48,
        "MFA_ENCRYPTION_KEY": "c" * 44,
        "SQLALCHEMY_DATABASE_URI": "mysql+pymysql://user:pass@mysql:3306/cybershield_prod",
        "CORS_ORIGINS": ["https://soc.example.com"],
    }


def test_production_config_accepts_hardened_settings():
    """Valid production config passes startup validation."""
    ProductionConfig.validate(_valid_prod_cfg())


@pytest.mark.parametrize(
    "override",
    [
        {"DEBUG": True},
        {"TESTING": True},
        {"SECRET_KEY": "dev-insecure-secret-key-change-me"},
        {"JWT_SECRET_KEY": "short"},
        {"MFA_ENCRYPTION_KEY": ""},
        {"SQLALCHEMY_DATABASE_URI": "sqlite:///local.db"},
        {"CORS_ORIGINS": ["*"]},
    ],
)
def test_production_config_rejects_insecure_values(override):
    """Insecure production settings fail fast."""
    cfg = _valid_prod_cfg()
    cfg.update(override)
    with pytest.raises(RuntimeError):
        ProductionConfig.validate(cfg)


def test_production_docker_and_compose_hardening():
    """Verify non-root user, healthchecks, and internal DB/Redis isolation."""
    backend_df = (REPO_ROOT / "backend" / "Dockerfile").read_text(encoding="utf-8")
    assert "USER cybershield" in backend_df
    assert "HEALTHCHECK" in backend_df

    frontend_df = (REPO_ROOT / "frontend" / "Dockerfile").read_text(encoding="utf-8")
    assert "HEALTHCHECK" in frontend_df

    compose_prod = (REPO_ROOT / "docker-compose.prod.yml").read_text(encoding="utf-8")
    assert "internal: true" in compose_prod
    assert "celery_beat:" in compose_prod
    assert "REDISCLI_AUTH" in compose_prod
    assert "3306:3306" not in compose_prod
    assert "6379:6379" not in compose_prod

    reqs = (REPO_ROOT / "backend" / "requirements.txt").read_text(encoding="utf-8")
    assert "redis>=6.1.0" in reqs
