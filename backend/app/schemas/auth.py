"""Marshmallow schemas for Phase 2 authentication, user, and RBAC endpoints."""

from marshmallow import Schema, fields, validate


class RegisterSchema(Schema):
    """Schema for public user registration."""

    email = fields.Email(required=True)
    username = fields.Str(
        required=True,
        validate=[
            validate.Length(min=3, max=64),
            validate.Regexp(
                r"^[a-zA-Z0-9_.-]+$", error="Username may only contain letters, digits, _, ., -"
            ),
        ],
    )
    full_name = fields.Str(load_default="", validate=validate.Length(max=120))
    password = fields.Str(required=True, validate=validate.Length(min=12, max=128))


class LoginSchema(Schema):
    """Schema for user login."""

    email = fields.Email(required=True)
    password = fields.Str(required=True, validate=validate.Length(min=1, max=128))
    totp_code = fields.Str(
        load_default=None, allow_none=True, validate=validate.Length(min=6, max=8)
    )
    recovery_code = fields.Str(
        load_default=None, allow_none=True, validate=validate.Length(min=6, max=32)
    )


class MfaChallengeSchema(Schema):
    """Schema for completing an MFA login challenge."""

    mfa_token = fields.Str(required=True)
    totp_code = fields.Str(
        load_default=None, allow_none=True, validate=validate.Length(min=6, max=8)
    )
    recovery_code = fields.Str(
        load_default=None, allow_none=True, validate=validate.Length(min=6, max=32)
    )


class RefreshTokenSchema(Schema):
    """Schema for refreshing access tokens."""

    refresh_token = fields.Str(required=True)


class LogoutSchema(Schema):
    """Schema for logging out and revoking tokens."""

    refresh_token = fields.Str(load_default=None, allow_none=True)


class MfaVerifySchema(Schema):
    """Schema for verifying TOTP enrollment."""

    totp_code = fields.Str(
        required=True, validate=validate.Regexp(r"^\d{6}$", error="Must be a 6-digit code")
    )


class MfaDisableSchema(Schema):
    """Schema for disabling MFA."""

    password = fields.Str(required=True)
    totp_code = fields.Str(load_default=None, allow_none=True)
    recovery_code = fields.Str(load_default=None, allow_none=True)


class ProfileUpdateSchema(Schema):
    """Schema for updating the current user's profile."""

    full_name = fields.Str(load_default=None, allow_none=True, validate=validate.Length(max=120))
    current_password = fields.Str(load_default=None, allow_none=True)
    new_password = fields.Str(
        load_default=None, allow_none=True, validate=validate.Length(min=12, max=128)
    )


class AdminCreateUserSchema(Schema):
    """Schema for admin user creation."""

    email = fields.Email(required=True)
    username = fields.Str(
        required=True,
        validate=[
            validate.Length(min=3, max=64),
            validate.Regexp(r"^[a-zA-Z0-9_.-]+$"),
        ],
    )
    full_name = fields.Str(load_default="", validate=validate.Length(max=120))
    password = fields.Str(required=True, validate=validate.Length(min=12, max=128))
    roles = fields.List(fields.Str(), load_default=lambda: ["viewer"])
    is_active = fields.Bool(load_default=True)


class AdminUpdateUserSchema(Schema):
    """Schema for admin user updates."""

    full_name = fields.Str(load_default=None, allow_none=True, validate=validate.Length(max=120))
    is_active = fields.Bool(load_default=None, allow_none=True)
    roles = fields.List(fields.Str(), load_default=None, allow_none=True)


class CreateRoleSchema(Schema):
    """Schema for creating a custom RBAC role."""

    name = fields.Str(
        required=True,
        validate=[
            validate.Length(min=2, max=64),
            validate.Regexp(
                r"^[a-z0-9_]+$", error="Role name must be lowercase alphanumeric/underscore"
            ),
        ],
    )
    description = fields.Str(load_default="", validate=validate.Length(max=255))
    permissions = fields.List(fields.Str(), load_default=list)


class UpdateRolePermissionsSchema(Schema):
    """Schema for updating permissions assigned to a role."""

    permissions = fields.List(fields.Str(), required=True)
