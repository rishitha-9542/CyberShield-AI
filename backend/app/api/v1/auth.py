"""Authentication and MFA REST API endpoints."""

from flask import Blueprint, current_app, g, request
from marshmallow import ValidationError

from app.schemas.auth import (
    LoginSchema,
    LogoutSchema,
    MfaChallengeSchema,
    MfaDisableSchema,
    MfaVerifySchema,
    RefreshTokenSchema,
    RegisterSchema,
)
from app.services.auth_service import (
    authenticate_user,
    complete_mfa_challenge,
    disable_mfa,
    enroll_mfa,
    logout_user,
    register_user,
    rotate_refresh_token,
    verify_mfa_enrollment,
)
from app.utils.auth_decorators import require_auth
from app.utils.rate_limiter import check_rate_limit
from app.utils.responses import error_response, success_response

auth_bp = Blueprint("auth", __name__, url_prefix="/auth")


def _parse_json(schema_cls):
    payload = request.get_json(silent=True)
    if payload is None:
        return None, error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        return schema_cls().load(payload), None
    except ValidationError as exc:
        return None, error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)


@auth_bp.post("/register")
def register():
    """Register a new viewer account."""
    data, err = _parse_json(RegisterSchema)
    if err:
        return err

    user_data, svc_err = register_user(data)
    if svc_err:
        code, msg, status = svc_err
        return error_response(code, msg, status)
    return success_response(data={"user": user_data}, status_code=201)


@auth_bp.post("/login")
def login():
    """Authenticate user with rate-limiting and optional MFA."""
    ip = request.remote_addr or "unknown"
    allowed, retry_after = check_rate_limit(
        key=f"login:{ip}",
        max_requests=current_app.config["AUTH_RATE_LIMIT_MAX"],
        window_seconds=current_app.config["AUTH_RATE_LIMIT_WINDOW_SECONDS"],
    )
    if not allowed:
        return error_response(
            "RATE_LIMITED",
            f"Too many login attempts. Retry after {retry_after} seconds.",
            429,
        )

    data, err = _parse_json(LoginSchema)
    if err:
        return err

    result, svc_err = authenticate_user(data)
    if svc_err:
        code, msg, status = svc_err
        return error_response(code, msg, status)
    return success_response(data=result, status_code=200)


@auth_bp.post("/mfa/challenge")
def mfa_challenge():
    """Complete login using an MFA challenge token and TOTP/recovery code."""
    ip = request.remote_addr or "unknown"
    allowed, retry_after = check_rate_limit(
        key=f"mfa:{ip}",
        max_requests=current_app.config["AUTH_RATE_LIMIT_MAX"],
        window_seconds=current_app.config["AUTH_RATE_LIMIT_WINDOW_SECONDS"],
    )
    if not allowed:
        return error_response("RATE_LIMITED", f"Retry after {retry_after} seconds.", 429)

    data, err = _parse_json(MfaChallengeSchema)
    if err:
        return err

    result, svc_err = complete_mfa_challenge(data)
    if svc_err:
        code, msg, status = svc_err
        return error_response(code, msg, status)
    return success_response(data=result, status_code=200)


@auth_bp.post("/refresh")
def refresh():
    """Rotate refresh token and return a new token pair."""
    data, err = _parse_json(RefreshTokenSchema)
    if err:
        return err

    result, svc_err = rotate_refresh_token(data["refresh_token"])
    if svc_err:
        code, msg, status = svc_err
        return error_response(code, msg, status)
    return success_response(data=result, status_code=200)


@auth_bp.post("/logout")
@require_auth
def logout():
    """Revoke the active access token and optional refresh token."""
    payload = request.get_json(silent=True) or {}
    try:
        data = LogoutSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    logout_user(g.current_user, g.access_token_payload, data.get("refresh_token"))
    return success_response(data={"logged_out": True}, status_code=200)


@auth_bp.post("/mfa/enroll")
@require_auth
def mfa_enroll():
    """Begin TOTP MFA enrollment for the authenticated user."""
    enrollment = enroll_mfa(g.current_user)
    return success_response(data=enrollment, status_code=200)


@auth_bp.post("/mfa/verify")
@require_auth
def mfa_verify():
    """Verify TOTP code and enable MFA."""
    data, err = _parse_json(MfaVerifySchema)
    if err:
        return err

    if not verify_mfa_enrollment(g.current_user, data["totp_code"]):
        return error_response("INVALID_MFA_CODE", "Invalid TOTP verification code", 400)
    return success_response(data={"mfa_enabled": True}, status_code=200)


@auth_bp.post("/mfa/disable")
@require_auth
def mfa_disable():
    """Disable MFA after confirming password and MFA code."""
    data, err = _parse_json(MfaDisableSchema)
    if err:
        return err

    ok, msg = disable_mfa(
        g.current_user,
        data["password"],
        data.get("totp_code"),
        data.get("recovery_code"),
    )
    if not ok:
        return error_response("MFA_DISABLE_FAILED", msg, 400)
    return success_response(data={"mfa_enabled": False}, status_code=200)
