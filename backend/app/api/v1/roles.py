"""Role and permission administration REST API endpoints."""

from flask import Blueprint, g, request
from marshmallow import ValidationError

from app.extensions import db
from app.models.rbac import Permission, Role
from app.schemas.auth import CreateRoleSchema, UpdateRolePermissionsSchema
from app.services.audit_service import record_audit_event
from app.utils.auth_decorators import require_permissions
from app.utils.responses import error_response, success_response

roles_bp = Blueprint("roles", __name__, url_prefix="/roles")


def _serialize_role(role: Role) -> dict:
    return {
        "id": role.id,
        "name": role.name,
        "description": role.description,
        "is_system": role.is_system,
        "permissions": sorted(p.code for p in role.permissions),
    }


@roles_bp.get("")
@require_permissions("roles:read")
def list_roles():
    """List all RBAC roles and their permissions."""
    roles = Role.query.order_by(Role.id.asc()).all()
    perms = Permission.query.order_by(Permission.code.asc()).all()
    return success_response(
        data={
            "roles": [_serialize_role(r) for r in roles],
            "permissions": [
                {"id": p.id, "code": p.code, "description": p.description} for p in perms
            ],
        },
        status_code=200,
    )


@roles_bp.post("")
@require_permissions("roles:write")
def create_role():
    """Create a new custom RBAC role."""
    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = CreateRoleSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    if Role.query.filter_by(name=data["name"]).first():
        return error_response("CONFLICT", "Role name already exists", 409)

    perms = Permission.query.filter(Permission.code.in_(data["permissions"])).all()
    if len(perms) != len(set(data["permissions"])):
        return error_response("INVALID_PERMISSION", "One or more permission codes are invalid", 400)

    role = Role(
        name=data["name"],
        description=data["description"],
        is_system=False,
        permissions=perms,
    )
    db.session.add(role)
    db.session.commit()

    record_audit_event(
        event_type="role.created",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="role",
        resource_id=role.id,
        details={"name": role.name, "permissions": data["permissions"]},
    )
    return success_response(data={"role": _serialize_role(role)}, status_code=201)


@roles_bp.patch("/<int:role_id>/permissions")
@require_permissions("roles:write")
def update_role_permissions(role_id: int):
    """Assign permissions to an existing role."""
    role = db.session.get(Role, role_id)
    if not role:
        return error_response("NOT_FOUND", "Role not found", 404)

    payload = request.get_json(silent=True)
    if payload is None:
        return error_response("INVALID_JSON", "Request body must be valid JSON", 400)
    try:
        data = UpdateRolePermissionsSchema().load(payload)
    except ValidationError as exc:
        return error_response("VALIDATION_ERROR", "Validation failed", 400, exc.messages)

    perms = Permission.query.filter(Permission.code.in_(data["permissions"])).all()
    if len(perms) != len(set(data["permissions"])):
        return error_response("INVALID_PERMISSION", "One or more permission codes are invalid", 400)

    role.permissions = perms
    db.session.commit()

    record_audit_event(
        event_type="role.permissions.updated",
        outcome="success",
        actor_id=g.current_user.id,
        actor_email=g.current_user.email,
        resource_type="role",
        resource_id=role.id,
        details={"name": role.name, "permissions": sorted(p.code for p in perms)},
    )
    return success_response(data={"role": _serialize_role(role)}, status_code=200)
