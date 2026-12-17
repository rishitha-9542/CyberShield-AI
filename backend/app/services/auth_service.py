"""Authentication, token rotation, and MFA service logic."""

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import pyotp
from flask import current_app, request

from app.extensions import db
from app.models.rbac import Role
from app.models.token import RefreshToken, RevokedAccessToken
from app.models.user import User
from app.services.audit_service import record_audit_event
from app.services.rbac_seed import seed_rbac
from app.utils.security import (
    create_jwt_token,
    decode_jwt_token,
    decrypt_mfa_secret,
    encrypt_mfa_secret,
    generate_recovery_codes,
    hash_password,
    hash_token,
    validate_password_strength,
    verify_password,
)


def serialize_user(user: User) -> dict[str, Any]:
    """Serialize a User model safely without any secret fields."""
    return {
        "id": user.id,
        "email": user.email,
        "username": user.username,
        "full_name": user.full_name,
        "is_active": user.is_active,
        "mfa_enabled": user.mfa_enabled,
        "roles": user.get_role_names(),
        "permissions": user.get_permission_codes(),
        "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
        "created_at": user.created_at.isoformat() if user.created_at else None,
    }


def _issue_token_pair(user: User, family_id: str | None = None) -> dict[str, Any]:
    """Issue a new JWT access token and persisted refresh token."""
    fam_id = family_id or str(uuid.uuid4())
    access_token, _, _ = create_jwt_token(
        user_id=user.id,
        token_type="access",
        expires_delta=current_app.config["JWT_ACCESS_TOKEN_EXPIRES"],
        extra_claims={
            "roles": user.get_role_names(),
            "permissions": user.get_permission_codes(),
        },
    )
    refresh_token, refresh_jti, refresh_exp = create_jwt_token(
        user_id=user.id,
        token_type="refresh",
        expires_delta=current_app.config["JWT_REFRESH_TOKEN_EXPIRES"],
        extra_claims={"family_id": fam_id},
    )

    ip_addr = request.remote_addr if request else None
    ua = (request.headers.get("User-Agent") or "")[:255] if request else None

    db.session.add(
        RefreshToken(
            user_id=user.id,
            jti=refresh_jti,
            token_hash=hash_token(refresh_token),
            family_id=fam_id,
            expires_at=refresh_exp,
            ip_address=ip_addr,
            user_agent=ua,
        )
    )
    db.session.commit()
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "Bearer",
        "expires_in": int(current_app.config["JWT_ACCESS_TOKEN_EXPIRES"].total_seconds()),
        "user": serialize_user(user),
    }


def register_user(
    data: dict[str, Any]
) -> tuple[dict[str, Any] | None, tuple[str, str, int] | None]:
    """Register a new user with the default 'viewer' role."""
    seed_rbac()
    email = data["email"].strip().lower()
    username = data["username"].strip()
    password = data["password"]

    pw_errors = validate_password_strength(password, username=username, email=email)
    if pw_errors:
        return None, ("WEAK_PASSWORD", " ".join(pw_errors), 400)

    if User.query.filter((User.email == email) | (User.username == username)).first():
        return None, ("CONFLICT", "An account with that email or username already exists", 409)

    viewer_role = Role.query.filter_by(name="viewer").first()
    user = User(
        email=email,
        username=username,
        full_name=data.get("full_name", "").strip(),
        password_hash=hash_password(password),
        roles=[viewer_role] if viewer_role else [],
    )
    db.session.add(user)
    db.session.commit()

    record_audit_event(
        event_type="auth.register",
        outcome="success",
        actor_id=user.id,
        actor_email=user.email,
        resource_type="user",
        resource_id=user.id,
    )
    return serialize_user(user), None


def _verify_user_mfa(user: User, totp_code: str | None, recovery_code: str | None) -> bool:
    """Verify either a 6-digit TOTP code or consume a single-use recovery code."""
    if totp_code and user.mfa_secret_enc:
        secret = decrypt_mfa_secret(user.mfa_secret_enc)
        if pyotp.TOTP(secret).verify(totp_code.strip(), valid_window=1):
            return True

    if recovery_code and user.mfa_recovery_codes_hash:
        hashed = hash_token(recovery_code.strip())
        codes = list(user.mfa_recovery_codes_hash)
        if hashed in codes:
            codes.remove(hashed)
            user.mfa_recovery_codes_hash = codes
            db.session.commit()
            return True
    return False


def authenticate_user(
    data: dict[str, Any]
) -> tuple[dict[str, Any] | None, tuple[str, str, int] | None]:
    """Authenticate email/password, enforce lockout, and handle MFA challenge."""
    email = data["email"].strip().lower()
    password = data["password"]
    user = User.query.filter_by(email=email).first()
    now = datetime.now(timezone.utc)

    if user and user.locked_until:
        locked_until = (
            user.locked_until
            if user.locked_until.tzinfo
            else user.locked_until.replace(tzinfo=timezone.utc)
        )
        if locked_until > now:
            record_audit_event(
                event_type="auth.login.locked",
                outcome="failure",
                actor_id=user.id,
                actor_email=email,
            )
            return None, (
                "ACCOUNT_LOCKED",
                "Account temporarily locked due to failed attempts",
                423,
            )

    if not user or not verify_password(user.password_hash, password):
        if user:
            user.failed_login_attempts += 1
            if user.failed_login_attempts >= current_app.config["MAX_FAILED_LOGIN_ATTEMPTS"]:
                user.locked_until = now + timedelta(
                    minutes=current_app.config["ACCOUNT_LOCKOUT_MINUTES"]
                )
            db.session.commit()
        record_audit_event(
            event_type="auth.login.failed",
            outcome="failure",
            actor_id=user.id if user else None,
            actor_email=email,
        )
        return None, ("INVALID_CREDENTIALS", "Invalid email or password", 401)

    if not user.is_active:
        record_audit_event(
            event_type="auth.login.inactive",
            outcome="failure",
            actor_id=user.id,
            actor_email=email,
        )
        return None, ("ACCOUNT_DISABLED", "Account is disabled", 403)

    if user.mfa_enabled:
        totp_code = data.get("totp_code")
        recovery_code = data.get("recovery_code")
        if not totp_code and not recovery_code:
            mfa_token, _, _ = create_jwt_token(
                user_id=user.id,
                token_type="mfa_challenge",
                expires_delta=current_app.config["JWT_MFA_CHALLENGE_EXPIRES"],
            )
            return {"mfa_required": True, "mfa_token": mfa_token}, None
        if not _verify_user_mfa(user, totp_code, recovery_code):
            record_audit_event(
                event_type="auth.mfa.failed",
                outcome="failure",
                actor_id=user.id,
                actor_email=user.email,
            )
            return None, ("INVALID_MFA_CODE", "Invalid MFA verification code", 401)

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    db.session.commit()

    tokens = _issue_token_pair(user)
    record_audit_event(
        event_type="auth.login.success",
        outcome="success",
        actor_id=user.id,
        actor_email=user.email,
    )
    return {"mfa_required": False, **tokens}, None


def complete_mfa_challenge(
    data: dict[str, Any]
) -> tuple[dict[str, Any] | None, tuple[str, str, int] | None]:
    """Verify MFA challenge JWT and TOTP/recovery code to complete login."""
    try:
        payload = decode_jwt_token(data["mfa_token"], expected_type="mfa_challenge")
    except Exception:
        return None, ("INVALID_MFA_TOKEN", "Invalid or expired MFA challenge token", 401)

    user = db.session.get(User, int(payload["sub"]))
    if not user or not user.is_active or not user.mfa_enabled:
        return None, ("UNAUTHORIZED", "Invalid MFA challenge state", 401)

    if not _verify_user_mfa(user, data.get("totp_code"), data.get("recovery_code")):
        record_audit_event(
            event_type="auth.mfa.failed",
            outcome="failure",
            actor_id=user.id,
            actor_email=user.email,
        )
        return None, ("INVALID_MFA_CODE", "Invalid MFA verification code", 401)

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = datetime.now(timezone.utc)
    db.session.commit()

    tokens = _issue_token_pair(user)
    record_audit_event(
        event_type="auth.login.success",
        outcome="success",
        actor_id=user.id,
        actor_email=user.email,
        details={"mfa": True},
    )
    return {"mfa_required": False, **tokens}, None


def rotate_refresh_token(
    raw_refresh: str,
) -> tuple[dict[str, Any] | None, tuple[str, str, int] | None]:
    """Rotate a valid refresh token and detect token reuse across its family."""
    try:
        payload = decode_jwt_token(raw_refresh, expected_type="refresh")
    except Exception:
        return None, ("INVALID_REFRESH_TOKEN", "Invalid or expired refresh token", 401)

    token_rec = RefreshToken.query.filter_by(token_hash=hash_token(raw_refresh)).first()
    if not token_rec:
        return None, ("INVALID_REFRESH_TOKEN", "Refresh token not recognized", 401)

    now = datetime.now(timezone.utc)
    if token_rec.revoked_at is not None:
        # Reuse detected: revoke entire token family immediately
        RefreshToken.query.filter_by(family_id=token_rec.family_id, revoked_at=None).update(
            {"revoked_at": now}
        )
        db.session.commit()
        record_audit_event(
            event_type="auth.token.reuse_detected",
            outcome="failure",
            actor_id=token_rec.user_id,
            details={"family_id": token_rec.family_id},
        )
        return None, (
            "TOKEN_REUSE_DETECTED",
            "Refresh token reuse detected; session family revoked",
            401,
        )

    user = db.session.get(User, int(payload["sub"]))
    if not user or not user.is_active:
        return None, ("UNAUTHORIZED", "Account inactive", 401)

    new_pair = _issue_token_pair(user, family_id=token_rec.family_id)
    token_rec.revoked_at = now
    db.session.commit()

    record_audit_event(
        event_type="auth.token.refresh",
        outcome="success",
        actor_id=user.id,
        actor_email=user.email,
    )
    return new_pair, None


def logout_user(user: User, access_payload: dict[str, Any], raw_refresh: str | None) -> None:
    """Revoke the current access token and optional refresh token."""
    now = datetime.now(timezone.utc)
    jti = access_payload.get("jti")
    exp_ts = access_payload.get("exp")
    if jti and not RevokedAccessToken.query.filter_by(jti=jti).first():
        db.session.add(
            RevokedAccessToken(
                jti=jti,
                user_id=user.id,
                expires_at=datetime.fromtimestamp(exp_ts, tz=timezone.utc) if exp_ts else now,
            )
        )

    if raw_refresh:
        token_rec = RefreshToken.query.filter_by(
            token_hash=hash_token(raw_refresh),
            user_id=user.id,
        ).first()
        if token_rec and token_rec.revoked_at is None:
            token_rec.revoked_at = now

    db.session.commit()
    record_audit_event(
        event_type="auth.logout",
        outcome="success",
        actor_id=user.id,
        actor_email=user.email,
    )


def enroll_mfa(user: User) -> dict[str, Any]:
    """Generate a new encrypted TOTP secret and single-use recovery codes."""
    secret = pyotp.random_base32()
    plain_recovery, hashed_recovery = generate_recovery_codes()

    user.mfa_secret_enc = encrypt_mfa_secret(secret)
    user.mfa_recovery_codes_hash = hashed_recovery
    user.mfa_enabled = False
    db.session.commit()

    uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name="CyberShield AI")
    record_audit_event(
        event_type="auth.mfa.enrolled",
        outcome="success",
        actor_id=user.id,
        actor_email=user.email,
    )
    return {
        "secret": secret,
        "provisioning_uri": uri,
        "recovery_codes": plain_recovery,
    }


def verify_mfa_enrollment(user: User, totp_code: str) -> bool:
    """Verify TOTP code to activate MFA on the user account."""
    if not user.mfa_secret_enc:
        return False
    secret = decrypt_mfa_secret(user.mfa_secret_enc)
    if not pyotp.TOTP(secret).verify(totp_code.strip(), valid_window=1):
        return False
    user.mfa_enabled = True
    db.session.commit()
    record_audit_event(
        event_type="auth.mfa.verified",
        outcome="success",
        actor_id=user.id,
        actor_email=user.email,
    )
    return True


def disable_mfa(
    user: User, password: str, totp_code: str | None, recovery_code: str | None
) -> tuple[bool, str]:
    """Disable MFA after verifying password and a valid TOTP or recovery code."""
    if not verify_password(user.password_hash, password):
        return False, "Invalid password"
    if user.mfa_enabled and not _verify_user_mfa(user, totp_code, recovery_code):
        return False, "Invalid MFA code"
    user.mfa_enabled = False
    user.mfa_secret_enc = None
    user.mfa_recovery_codes_hash = None
    db.session.commit()
    record_audit_event(
        event_type="auth.mfa.disabled",
        outcome="success",
        actor_id=user.id,
        actor_email=user.email,
    )
    return True, ""
