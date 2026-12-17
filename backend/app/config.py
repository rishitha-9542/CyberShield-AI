"""Application configuration classes for CyberShield AI."""

import os
from datetime import timedelta


class BaseConfig:
    """Base configuration shared across environments."""

    SECRET_KEY = os.getenv("SECRET_KEY", "dev-insecure-secret-key-change-me")
    JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "dev-insecure-jwt-key-change-me")
    MFA_ENCRYPTION_KEY = os.getenv("MFA_ENCRYPTION_KEY", "")
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(minutes=15)
    JWT_REFRESH_TOKEN_EXPIRES = timedelta(days=7)
    JWT_MFA_CHALLENGE_EXPIRES = timedelta(minutes=5)
    AUTH_RATE_LIMIT_MAX = int(os.getenv("AUTH_RATE_LIMIT_MAX", "10"))
    AUTH_RATE_LIMIT_WINDOW_SECONDS = int(os.getenv("AUTH_RATE_LIMIT_WINDOW_SECONDS", "60"))
    MAX_FAILED_LOGIN_ATTEMPTS = int(os.getenv("MAX_FAILED_LOGIN_ATTEMPTS", "5"))
    ACCOUNT_LOCKOUT_MINUTES = int(os.getenv("ACCOUNT_LOCKOUT_MINUTES", "15"))

    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_pre_ping": True,
        "pool_recycle": 1800,
    }

    REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    CELERY_BROKER_URL = os.getenv("CELERY_BROKER_URL", "redis://localhost:6379/1")
    CELERY_RESULT_BACKEND = os.getenv("CELERY_RESULT_BACKEND", "redis://localhost:6379/2")

    CORS_ORIGINS = [
        origin.strip()
        for origin in os.getenv("CORS_ORIGINS", "http://localhost:5173").split(",")
        if origin.strip()
    ]
    MODEL_REGISTRY_DIR = os.getenv("MODEL_REGISTRY_DIR", "./models_store")
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MB upload cap
    MAX_LOG_UPLOAD_BYTES = int(os.getenv("MAX_LOG_UPLOAD_BYTES", str(5 * 1024 * 1024)))
    MAX_BATCH_EVENTS = int(os.getenv("MAX_BATCH_EVENTS", "1000"))
    CELERY_TASK_ALWAYS_EAGER = os.getenv("CELERY_TASK_ALWAYS_EAGER", "false").lower() == "true"


class DevelopmentConfig(BaseConfig):
    """Local development configuration."""

    DEBUG = True
    SQLALCHEMY_DATABASE_URI = os.getenv(
        "DATABASE_URL",
        "mysql+pymysql://cybershield:cybershield_dev@localhost:3306/cybershield_db",
    )


class TestingConfig(BaseConfig):
    """Isolated unit/integration test configuration."""

    TESTING = True
    SQLALCHEMY_DATABASE_URI = os.getenv("TEST_DATABASE_URL", "sqlite:///:memory:")
    SQLALCHEMY_ENGINE_OPTIONS = {}
    REDIS_URL = os.getenv("TEST_REDIS_URL", "redis://localhost:6379/15")
    CELERY_TASK_ALWAYS_EAGER = True


class ProductionConfig(BaseConfig):
    """Production hardened configuration."""

    DEBUG = False
    TESTING = False
    SQLALCHEMY_DATABASE_URI = os.getenv("DATABASE_URL", "")
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"

    @classmethod
    def validate(cls, cfg: dict) -> None:
        """Fail fast if production configuration contains insecure defaults."""
        if cfg.get("DEBUG"):
            raise RuntimeError("DEBUG must be False in production")
        if cfg.get("TESTING"):
            raise RuntimeError("TESTING must be False in production")

        for key_name in ("SECRET_KEY", "JWT_SECRET_KEY"):
            val = str(cfg.get(key_name) or "")
            if len(val) < 32 or "dev-insecure" in val or "change-me" in val:
                raise RuntimeError(
                    f"{key_name} must be a strong secret (>= 32 chars) in production"
                )

        mfa_key = str(cfg.get("MFA_ENCRYPTION_KEY") or "")
        if len(mfa_key) < 32:
            raise RuntimeError("MFA_ENCRYPTION_KEY must be configured in production")

        db_uri = str(cfg.get("SQLALCHEMY_DATABASE_URI") or "")
        if not db_uri or db_uri.startswith("sqlite"):
            raise RuntimeError("Production DATABASE_URL must point to a non-SQLite database")

        cors_origins = cfg.get("CORS_ORIGINS") or []
        if not cors_origins or "*" in cors_origins:
            raise RuntimeError("CORS_ORIGINS must specify explicit origins (not '*') in production")


CONFIG_MAP = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}
