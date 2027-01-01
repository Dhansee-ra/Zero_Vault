"""Tests for user registration, login, JWT expiry, refresh rotation, CSRF, and key backups."""

from datetime import timedelta

import pytest
from httpx import AsyncClient

from app.core.security import create_access_token
from tests.conftest import generate_test_rsa_bundle


@pytest.mark.asyncio
async def test_register_login_profile_and_key_backup(client: AsyncClient):
    keys = generate_test_rsa_bundle()
    reg_resp = await client.post(
        "/api/v1/auth/register",
        json={
            "username": "alice_sec",
            "email": "Alice@Example.com",
            "password": "StrongPassword!2026",
            "keys": keys,
        },
    )
    assert reg_resp.status_code == 201
    data = reg_resp.json()
    assert data["user"]["email"] == "alice@example.com"
    assert data["user"]["has_vault_keys"] is True
    assert "zv_refresh_token" in client.cookies
    assert "zv_csrf_token" in client.cookies

    token = data["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Verify /auth/me
    me_resp = await client.get("/api/v1/auth/me", headers=headers)
    assert me_resp.status_code == 200
    assert me_resp.json()["username"] == "alice_sec"

    # Verify encrypted private key backup retrieval
    backup_resp = await client.get("/api/v1/keys/backup", headers=headers)
    assert backup_resp.status_code == 200
    assert backup_resp.json()["public_key_fingerprint"] == keys["public_key_fingerprint"]
    assert backup_resp.json()["encrypted_private_key"] == keys["encrypted_private_key"]

    # Lookup public key by email
    pub_resp = await client.get(
        "/api/v1/users/lookup/public-key",
        params={"email": "alice@example.com"},
        headers=headers,
    )
    assert pub_resp.status_code == 200
    assert pub_resp.json()["public_key"] == keys["public_key"]


@pytest.mark.asyncio
async def test_invalid_login_and_expired_jwt_rejected(client: AsyncClient):
    await client.post(
        "/api/v1/auth/register",
        json={
            "username": "bob_user",
            "email": "bob@example.com",
            "password": "StrongPassword!2026",
        },
    )

    bad_login = await client.post(
        "/api/v1/auth/login",
        json={"email": "bob@example.com", "password": "WrongPassword!"},
    )
    assert bad_login.status_code == 401

    good_login = await client.post(
        "/api/v1/auth/login",
        json={"email": "bob@example.com", "password": "StrongPassword!2026"},
    )
    assert good_login.status_code == 200
    user_id = good_login.json()["user"]["id"]

    expired_token = create_access_token(
        user_id=user_id,
        role="user",
        email="bob@example.com",
        expires_delta=timedelta(seconds=-10),
    )
    me_resp = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {expired_token}"},
    )
    assert me_resp.status_code == 401


@pytest.mark.asyncio
async def test_refresh_rotation_csrf_and_reuse_detection(client: AsyncClient):
    await client.post(
        "/api/v1/auth/register",
        json={
            "username": "carol_user",
            "email": "carol@example.com",
            "password": "StrongPassword!2026",
        },
    )
    old_refresh = client.cookies.get("zv_refresh_token")
    csrf = client.cookies.get("zv_csrf_token")
    assert old_refresh and csrf

    # Missing CSRF header must be blocked
    no_csrf = await client.post("/api/v1/auth/refresh")
    assert no_csrf.status_code == 403

    # Valid refresh rotates token
    ok_refresh = await client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf})
    assert ok_refresh.status_code == 200
    new_refresh = client.cookies.get("zv_refresh_token")
    new_csrf = client.cookies.get("zv_csrf_token")
    assert new_refresh != old_refresh

    # Replay of old refresh token must fail AND revoke the rotated token family
    client.cookies.set("zv_refresh_token", old_refresh)
    replay = await client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": new_csrf})
    assert replay.status_code == 401

    client.cookies.set("zv_refresh_token", new_refresh)
    after_revocation = await client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": new_csrf})
    assert after_revocation.status_code == 401


@pytest.mark.asyncio
async def test_change_password_preserves_vault_keys(client: AsyncClient):
    keys = generate_test_rsa_bundle()
    reg = await client.post(
        "/api/v1/auth/register",
        json={
            "username": "dave_user",
            "email": "dave@example.com",
            "password": "OldPassword!2026",
            "keys": keys,
        },
    )
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    chg = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": "OldPassword!2026", "new_password": "NewPassword!2026"},
        headers=headers,
    )
    assert chg.status_code == 200

    # Login with new password still accesses intact encrypted key backup
    login_resp = await client.post(
        "/api/v1/auth/login",
        json={"email": "dave@example.com", "password": "NewPassword!2026"},
    )
    assert login_resp.status_code == 200
    new_headers = {"Authorization": f"Bearer {login_resp.json()['access_token']}"}
    backup = await client.get("/api/v1/keys/backup", headers=new_headers)
    assert backup.status_code == 200
    assert backup.json()["encrypted_private_key"] == keys["encrypted_private_key"]
