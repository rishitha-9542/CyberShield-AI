"""Integration tests for registration, login, JWT rotation, revocation, and MFA."""

import pyotp

STRONG_PW = "CyberShield!2026#Sec"


def _register(client, email="analyst@cs.local", username="analyst1", password=STRONG_PW):
    return client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "username": username,
            "full_name": "SOC Analyst",
            "password": password,
        },
    )


def _login(client, email="analyst@cs.local", password=STRONG_PW):
    return client.post("/api/v1/auth/login", json={"email": email, "password": password})


def test_registration_and_duplicate_conflict(client):
    """Valid registration succeeds with viewer role; duplicate email returns 409."""
    res = _register(client)
    assert res.status_code == 201
    user = res.get_json()["data"]["user"]
    assert user["roles"] == ["viewer"]
    assert "password" not in user

    dup = _register(client)
    assert dup.status_code == 409


def test_weak_password_registration_rejected(client):
    """Weak passwords fail validation with 400."""
    res = _register(client, password="weakpassword123")
    assert res.status_code == 400


def test_login_refresh_rotation_reuse_detection_and_logout(client):
    """Login issues tokens; refresh rotates and detects reuse; logout revokes access."""
    _register(client)
    login_res = _login(client)
    assert login_res.status_code == 200
    data = login_res.get_json()["data"]
    access_1 = data["access_token"]
    refresh_1 = data["refresh_token"]

    # Rotate refresh token
    ref_res = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_1})
    assert ref_res.status_code == 200
    ref_data = ref_res.get_json()["data"]
    access_2 = ref_data["access_token"]
    refresh_2 = ref_data["refresh_token"]
    assert refresh_2 != refresh_1

    # Reusing refresh_1 triggers family revocation
    reuse_res = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_1})
    assert reuse_res.status_code == 401
    assert reuse_res.get_json()["error"]["code"] == "TOKEN_REUSE_DETECTED"

    # refresh_2 is also revoked as part of the compromised family
    revoked_fam_res = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh_2})
    assert revoked_fam_res.status_code == 401

    # Logout revokes access_2 immediately
    logout_res = client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {access_2}"},
        json={},
    )
    assert logout_res.status_code == 200

    me_res = client.get("/api/v1/users/me", headers={"Authorization": f"Bearer {access_2}"})
    assert me_res.status_code == 401
    assert me_res.get_json()["error"]["code"] == "TOKEN_REVOKED"

    # Original access_1 still works until its own logout/expiry
    me_1 = client.get("/api/v1/users/me", headers={"Authorization": f"Bearer {access_1}"})
    assert me_1.status_code == 200


def test_failed_login_lockout_and_rate_limit(client, app):
    """Repeated failed logins lock the account and trigger rate limiting."""
    _register(client)
    for _ in range(5):
        res = _login(client, password="WrongPassword!999")
        assert res.status_code == 401

    locked = _login(client, password=STRONG_PW)
    assert locked.status_code == 423
    assert locked.get_json()["error"]["code"] == "ACCOUNT_LOCKED"

    # Exhaust remaining rate limit (10 total per minute)
    for _ in range(4):
        _login(client, password="WrongPassword!999")
    limited = _login(client, password="WrongPassword!999")
    assert limited.status_code == 429


def test_mfa_enrollment_challenge_recovery_and_disable(client):
    """Full TOTP MFA lifecycle: enroll, verify, challenge login, recovery code, disable."""
    _register(client)
    login_data = _login(client).get_json()["data"]
    headers = {"Authorization": f"Bearer {login_data['access_token']}"}

    # Enroll MFA
    enroll_res = client.post("/api/v1/auth/mfa/enroll", headers=headers)
    assert enroll_res.status_code == 200
    enroll_data = enroll_res.get_json()["data"]
    secret = enroll_data["secret"]
    recovery_codes = enroll_data["recovery_codes"]
    assert len(recovery_codes) == 8

    # Verify with valid TOTP
    totp = pyotp.TOTP(secret).now()
    verify_res = client.post("/api/v1/auth/mfa/verify", headers=headers, json={"totp_code": totp})
    assert verify_res.status_code == 200
    assert verify_res.get_json()["data"]["mfa_enabled"] is True

    # Login now requires MFA challenge
    chal_login = _login(client).get_json()["data"]
    assert chal_login["mfa_required"] is True
    mfa_token = chal_login["mfa_token"]

    # Complete challenge with single-use recovery code
    chal_res = client.post(
        "/api/v1/auth/mfa/challenge",
        json={"mfa_token": mfa_token, "recovery_code": recovery_codes[0]},
    )
    assert chal_res.status_code == 200
    new_headers = {"Authorization": f"Bearer {chal_res.get_json()['data']['access_token']}"}

    # Reusing same recovery code fails
    chal_login_2 = _login(client).get_json()["data"]
    reuse_rec = client.post(
        "/api/v1/auth/mfa/challenge",
        json={"mfa_token": chal_login_2["mfa_token"], "recovery_code": recovery_codes[0]},
    )
    assert reuse_rec.status_code == 401

    # Disable MFA
    disable_res = client.post(
        "/api/v1/auth/mfa/disable",
        headers=new_headers,
        json={"password": STRONG_PW, "totp_code": pyotp.TOTP(secret).now()},
    )
    assert disable_res.status_code == 200
    assert disable_res.get_json()["data"]["mfa_enabled"] is False
