"""User account model with Argon2id password hash and TOTP MFA fields."""

from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, Integer, JSON, String, LargeBinary
from sqlalchemy.orm import relationship

from app.extensions import db
from app.models.rbac import user_roles


class User(db.Model):
    """Platform user account."""

    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    full_name = Column(String(120), nullable=False, default="")
    password_hash = Column(String(255), nullable=False)
    is_active = Column(Boolean, nullable=False, default=True)

    mfa_enabled = Column(Boolean, nullable=False, default=False)
    mfa_secret_enc = Column(LargeBinary(512), nullable=True)
    mfa_recovery_codes_hash = Column(JSON, nullable=True)

    failed_login_attempts = Column(Integer, nullable=False, default=0)
    locked_until = Column(DateTime(timezone=True), nullable=True)
    last_login_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    roles = relationship("Role", secondary=user_roles, lazy="joined")

    def get_role_names(self) -> list[str]:
        """Return sorted list of assigned role names."""
        return sorted({role.name for role in self.roles})

    def get_permission_codes(self) -> list[str]:
        """Return sorted list of effective permission codes across all roles."""
        perms = {perm.code for role in self.roles for perm in role.permissions}
        return sorted(perms)
