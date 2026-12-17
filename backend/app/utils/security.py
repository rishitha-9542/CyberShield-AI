"""Cryptographic, password, JWT, and MFA security utilities."""

import base64
import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.fernet import Fernet
from flask import current_app

_PASSWORD_HASHER = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)
_SPECIAL_CHARS = set("!@#$%^&*()-_=+[]{}|;:,.<>?/~`")


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _PASSWORD_HASHER.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify a plaintext password against an Argon2id hash."""
    try:
        return _PASSWORD_HASHER.verify(password_hash, password)
    except VerifyMismatchError:
        return False


def validate_password_strength(password: str, username: str = "", email: str = "") -> list[str]:
    """Return a list of password policy violations, or an empty list if valid."""
    errors: list[str] = []
    if len(password) < 12:
        errors.append("Password must be at least 12 characters long.")
    if not any(ch.isupper() for ch in password):
        errors.append("Password must contain at least one uppercase letter.")
    if not any(ch.islower() for ch in password):
        errors.append("Password must contain at least one lowercase letter.")
    if not any(ch.isdigit() for ch in password):
        errors.append("Password must contain at least one digit.")
    if not any(ch in _SPECIAL_CHARS for ch in password):
        errors.append("Password must contain at least one special character.")

    lowered = password.lower()
    if username and len(username) >= 3 and username.lower() in lowered:
        errors.append("Password must not contain your username.")
    local_part = email.split("@")[0].lower() if "@" in email else ""
    if local_part and len(local_part) >= 3 and local_part in lowered:
        errors.append("Password must not contain your email address.")
    return errors


def hash_token(raw_token: str) -> str:
    """Compute a deterministic SHA-256 hex digest for tokens and recovery codes."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _get_fernet() -> Fernet:
    """Derive a Fernet cipher from MFA_ENCRYPTION_KEY or SECRET_KEY."""
    configured = current_app.config.get("MFA_ENCRYPTION_KEY", "")
    if configured:
        try:
            return Fernet(configured.encode("utf-8"))
        except Exception:
            digest = hashlib.sha256(configured.encode("utf-8")).digest()
            return Fernet(base64.urlsafe_b64encode(digest))
    fallback = current_app.config["SECRET_KEY"]
    digest = hashlib.sha256(fallback.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_mfa_secret(secret: str) -> bytes:
    """Encrypt a TOTP base32 secret for at-rest storage."""
    return _get_fernet().encrypt(secret.encode("utf-8"))


def decrypt_mfa_secret(token: bytes) -> str:
    """Decrypt a stored TOTP base32 secret."""
    return _get_fernet().decrypt(token).decode("utf-8")


def generate_recovery_codes(count: int = 8) -> tuple[list[str], list[str]]:
    """Generate single-use MFA recovery codes and their SHA-256 hashes."""
    plain_codes = [f"{secrets.token_hex(4)}-{secrets.token_hex(4)}" for _ in range(count)]
    hashed_codes = [hash_token(code) for code in plain_codes]
    return plain_codes, hashed_codes


def create_jwt_token(
    user_id: int,
    token_type: str,
    expires_delta: timedelta,
    extra_claims: dict[str, Any] | None = None,
) -> tuple[str, str, datetime]:
    """Create a signed JWT token and return (encoded_jwt, jti, expires_at)."""
    now = datetime.now(timezone.utc)
    expires_at = now + expires_delta
    jti = str(uuid.uuid4())
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "jti": jti,
        "type": token_type,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    if extra_claims:
        payload.update(extra_claims)

    encoded = jwt.encode(
        payload,
        current_app.config["JWT_SECRET_KEY"],
        algorithm="HS256",
    )
    return encoded, jti, expires_at


def decode_jwt_token(token: str, expected_type: str | None = None) -> dict[str, Any]:
    """Decode and validate a JWT token, optionally enforcing its 'type' claim."""
    payload = jwt.decode(
        token,
        current_app.config["JWT_SECRET_KEY"],
        algorithms=["HS256"],
    )
    if expected_type and payload.get("type") != expected_type:
        raise jwt.InvalidTokenError("Unexpected token type")
    return payload
