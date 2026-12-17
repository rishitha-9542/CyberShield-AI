"""Unit tests for password hashing, complexity validation, JWT, and MFA crypto."""

from datetime import timedelta
import jwt
import pytest

from app.utils.security import (
    create_jwt_token,
    decode_jwt_token,
    decrypt_mfa_secret,
    encrypt_mfa_secret,
    hash_password,
    validate_password_strength,
    verify_password,
)


def test_argon2id_password_hashing_and_verification():
    """Plaintext passwords are never stored and Argon2id verification works."""
    raw = "S3cure!CyberShield#2026"
    hashed = hash_password(raw)
    assert hashed.startswith("$argon2id$")
    assert raw not in hashed
    assert verify_password(hashed, raw) is True
    assert verify_password(hashed, "WrongPassword!123") is False


def test_password_complexity_validation():
    """Weak passwords and passwords containing username/email are rejected."""
    assert validate_password_strength("short") != []
    assert validate_password_strength("alllowercase123!") != []
    assert validate_password_strength("ALLUPPERCASE123!") != []
    assert validate_password_strength("NoDigitsHere!Abc") != []
    assert validate_password_strength("NoSpecialChar123Ab") != []
    assert validate_password_strength("AliceSuperSecret!12", username="alice") != []
    assert (
        validate_password_strength("Analyst!2026#Secure", username="bob", email="bob@cs.io") == []
    )


def test_jwt_expiration_and_type_enforcement(app):
    """Expired JWTs and mismatched token types raise InvalidTokenError."""
    with app.app_context():
        expired_token, _, _ = create_jwt_token(1, "access", timedelta(seconds=-5))
        with pytest.raises(jwt.ExpiredSignatureError):
            decode_jwt_token(expired_token, expected_type="access")

        refresh_token, _, _ = create_jwt_token(1, "refresh", timedelta(minutes=5))
        with pytest.raises(jwt.InvalidTokenError):
            decode_jwt_token(refresh_token, expected_type="access")


def test_mfa_secret_encryption_roundtrip(app):
    """TOTP secrets are encrypted at rest and decrypt cleanly."""
    with app.app_context():
        secret = "JBSWY3DPEHPK3PXP"
        encrypted = encrypt_mfa_secret(secret)
        assert secret.encode() not in encrypted
        assert decrypt_mfa_secret(encrypted) == secret
