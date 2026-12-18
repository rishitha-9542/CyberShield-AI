"""User profile and administration REST API endpoints."""

import csv
import io
import json

from flask import Blueprint, Response, g, request
from marshmallow import ValidationError

from app.extensions import db
from app.models.rbac import Role
from app.models.user import User
from app.services.audit_service import record_audit_event
from app.services.auth_service import serialize_user
from app.schemas.auth import AdminCreateUserSchema, AdminUpdateUserSchema, ProfileUpdateSchema
from app.utils.auth_decorators import require_auth, require_permissions
from app.utils.responses import error_response, success_response
from app.utils.security import hash_password, validate_password_strength, verify_password

users_bp = Blueprint("users", __name__, url_prefix="/users")


@users_bp.get("/me")
@require_auth
def get_me():
    """Return the authenticated user's profile, roles, and permissions."""
    return success_response(data={"user": serialize_user(g.current_user)}, status_code=200)


@users_bp.patch("/me")
@require_auth
def update_me():
    """Update the authenticated user's full_name or password."""
    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = ProfileUpdateSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    user: User = g.current_user
    if data.get("full_name") is not None:
        user.full_name = data["full_name"].strip()

    if data.get("new_password"):
        if not data.get("current_password") or not verify_password(
            user.password_hash, data["current_password"]
        ):
            return error_response("INVALID_PASSWORD", "Current password is incorrect", 400)
        pw_errors = validate_password_strength(
            data["new_password"], username=user.username, email=user.email
        )
        if pw_errors:
            return error_response("WEAK_PASSWORD", " ".join(pw_errors), 400)
        user.password_hash = hash_password(data["new_password"])
        record_audit_event(
            event_type="user.password.changed",
            outcome="success",
            actor_id=user.id,
            actor_email=user.email,
            resource_type="user",
            resource_id=user.id,
        )

    db.session.commit()
    return success_response(data={"user": serialize_user(user)}, status_code=200)


@users_bp.get("")
@require_permissions("users:read")
def list_users():
    """List users with pagination."""
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", 25, type=int)))
    pagination = User.query.order_by(User.id.asc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    return success_response(
        data={"users": [serialize_user(u) for u in pagination.items]},
        meta={"page": page, "per_page": per_page, "total": pagination.total},
        status_code=200,
    )


def _safe_csv_cell(value: object) -> str:
    """Neutralize spreadsheet formula prefixes in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


@users_bp.get("/export")
@require_permissions("users:read")
def export_users():
    """Export user directory (without secrets) as CSV or JSON."""
    export_format = (request.args.get("format", "csv") or "csv").lower()
    if export_format not in {"csv", "json"}:
        return error_response("VALIDATION_ERROR", "format must be csv or json", 400)

    limit = min(5000, max(1, request.args.get("limit", 1000, type=int)))
    users = User.query.order_by(User.id.asc()).limit(limit).all()
    serialized = [serialize_user(u) for u in users]

    record_audit_event(
        event_type="users.exported",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="user",
        details={"format": export_format, "count": len(serialized)},
    )

    if export_format == "json":
        return Response(
            json.dumps({"users": serialized, "count": len(serialized)}, indent=2),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=users.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["id", "email", "username", "full_name", "is_active", "mfa_enabled", "roles"])
    for item in serialized:
        writer.writerow(
            [
                _safe_csv_cell(item.get("id")),
                _safe_csv_cell(item.get("email")),
                _safe_csv_cell(item.get("username")),
                _safe_csv_cell(item.get("full_name")),
                _safe_csv_cell(item.get("is_active")),
                _safe_csv_cell(item.get("mfa_enabled")),
                _safe_csv_cell(",".join(item.get("roles") or [])),
            ]
        )
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=users.csv"},
    )


@users_bp.post("")
@require_permissions("users:write")
def create_user():
    """Create a user account and assign RBAC roles."""
    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = AdminCreateUserSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    email = data["email"].strip().lower()
    username = data["username"].strip()
    pw_errors = validate_password_strength(data["password"], username=username, email=email)
    if pw_errors:
        return error_response("WEAK_PASSWORD", " ".join(pw_errors), 400)

    if User.query.filter((User.email == email) | (User.username == username)).first():
        return error_response("CONFLICT", "Email or username already exists", 409)

    roles = Role.query.filter(Role.name.in_(data["roles"])).all()
    if len(roles) != len(set(data["roles"])):
        return error_response("INVALID_ROLE", "One or more specified roles do not exist", 400)

    user = User(
        email=email,
        username=username,
        full_name=data.get("full_name", "").strip(),
        password_hash=hash_password(data["password"]),
        is_active=data["is_active"],
        roles=roles,
    )
    db.session.add(user)
    db.session.commit()

    record_audit_event(
        event_type="user.created",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="user",
        resource_id=user.id,
        details={"roles": user.get_role_names()},
    )
    return success_response(data={"user": serialize_user(user)}, status_code=201)


@users_bp.get("/<int:user_id>")
@require_permissions("users:read")
def get_user(user_id: int):
    """Retrieve a single user by ID."""
    user = db.session.get(User, user_id)
    if not user:
        return error_response("NOT_FOUND", "User not found", 404)
    return success_response(data={"user": serialize_user(user)}, status_code=200)


@users_bp.patch("/<int:user_id>")
@require_permissions("users:write")
def update_user(user_id: int):
    """Update a user's active status, full_name, or assigned roles."""
    user = db.session.get(User, user_id)
    if not user:
        return error_response("NOT_FOUND", "User not found", 404)

    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = AdminUpdateUserSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    if data.get("full_name") is not None:
        user.full_name = data["full_name"].strip()
    if data.get("is_active") is not None:
        user.is_active = data["is_active"]
    if data.get("roles") is not None:
        roles = Role.query.filter(Role.name.in_(data["roles"])).all()
        if len(roles) != len(set(data["roles"])):
            return error_response("INVALID_ROLE", "One or more specified roles do not exist", 400)
        user.roles = roles

    db.session.commit()
    record_audit_event(
        event_type="user.updated",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="user",
        resource_id=user.id,
        details={"is_active": user.is_active, "roles": user.get_role_names()},
    )
    return success_response(data={"user": serialize_user(user)}, status_code=200)
