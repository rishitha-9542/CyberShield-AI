"""Authentication and RBAC authorization decorators."""

from functools import wraps
import jwt
from flask import g, request

from app.extensions import db
from app.models.token import RevokedAccessToken
from app.models.user import User
from app.utils.responses import error_response
from app.utils.security import decode_jwt_token


def require_auth(fn):
    """Validate Bearer JWT access token, revocation state, and active user status."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return error_response("UNAUTHORIZED", "Missing or invalid authorization header", 401)

        token = auth_header.split(" ", 1)[1].strip()
        if not token:
            return error_response("UNAUTHORIZED", "Missing access token", 401)

        try:
            payload = decode_jwt_token(token, expected_type="access")
        except jwt.ExpiredSignatureError:
            return error_response("TOKEN_EXPIRED", "Access token has expired", 401)
        except jwt.InvalidTokenError:
            return error_response("UNAUTHORIZED", "Invalid access token", 401)

        jti = payload.get("jti")
        if jti and db.session.query(RevokedAccessToken.id).filter_by(jti=jti).first():
            return error_response("TOKEN_REVOKED", "Access token has been revoked", 401)

        user_id = payload.get("sub")
        user = db.session.get(User, int(user_id)) if user_id else None
        if not user or not user.is_active:
            return error_response("UNAUTHORIZED", "Account is inactive or not found", 401)

        g.current_user = user
        g.access_token_payload = payload
        return fn(*args, **kwargs)

    return wrapper


def require_permissions(*required_perms: str):
    """Require authentication and all specified permission codes."""

    def decorator(fn):
        @wraps(fn)
        @require_auth
        def wrapper(*args, **kwargs):
            user_perms = set(g.current_user.get_permission_codes())
            missing = [perm for perm in required_perms if perm not in user_perms]
            if missing:
                return error_response(
                    "FORBIDDEN",
                    "Insufficient permissions to perform this action",
                    403,
                )
            return fn(*args, **kwargs)

        return wrapper

    return decorator


def require_roles(*required_roles: str):
    """Require authentication and at least one of the specified roles."""

    def decorator(fn):
        @wraps(fn)
        @require_auth
        def wrapper(*args, **kwargs):
            user_roles = set(g.current_user.get_role_names())
            if not user_roles.intersection(required_roles):
                return error_response(
                    "FORBIDDEN",
                    "Role not authorized for this resource",
                    403,
                )
            return fn(*args, **kwargs)

        return wrapper

    return decorator
