"""Tests for tamper-evident SHA-256 audit log chain, concurrent writes, checkpoints, and admin RBAC."""

import asyncio

import pytest
from httpx import AsyncClient
from sqlalchemy import select, update

from app.models.audit import AuditLog
from app.models.user import User
from app.services.audit_service import (
    append_audit_log,
    create_audit_checkpoint,
    verify_audit_chain,
)


@pytest.mark.asyncio
async def test_audit_chain_concurrent_writes_and_tamper_detection(client: AsyncClient, test_env: dict):
    reg = await client.post(
        "/api/v1/auth/register",
        json={
            "username": "audit_user",
            "email": "audit@example.com",
            "password": "StrongPassword!2026",
        },
    )
    assert reg.status_code == 201
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    session_factory = test_env["session_factory"]

    async def write_one(idx: int) -> None:
        async with session_factory() as db:
            await append_audit_log(
                db,
                action="CONCURRENT_TEST_EVENT",
                metadata={"index": idx},
            )
            await db.commit()

    # Fire 12 concurrent audit writes
    await asyncio.gather(*(write_one(i) for i in range(12)))

    # Verify chain via API
    verify_resp = await client.get("/api/v1/audit/verify", headers=headers)
    assert verify_resp.status_code == 200
    vdata = verify_resp.json()
    assert vdata["valid"] is True
    assert vdata["total_records"] >= 13

    # Create external checkpoint
    async with session_factory() as db:
        cp = await create_audit_checkpoint(db)
        await db.commit()
        assert cp is not None

    # Tamper with a middle audit record's metadata directly in DB
    async with session_factory() as db:
        target = (
            await db.execute(select(AuditLog).where(AuditLog.sequence_number == 3))
        ).scalar_one()
        await db.execute(
            update(AuditLog)
            .where(AuditLog.id == target.id)
            .values(event_metadata={"tampered": True})
        )
        await db.commit()

        tamper_check = await verify_audit_chain(db)
        assert tamper_check.valid is False
        assert tamper_check.first_broken_sequence == 3


@pytest.mark.asyncio
async def test_admin_rbac_and_zero_knowledge_view(client: AsyncClient, test_env: dict):
    reg = await client.post(
        "/api/v1/auth/register",
        json={
            "username": "normal_user",
            "email": "normal@example.com",
            "password": "StrongPassword!2026",
        },
    )
    user_headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    # Normal user is denied admin overview
    denied = await client.get("/api/v1/admin/overview", headers=user_headers)
    assert denied.status_code == 403

    # Promote user to admin directly in DB and re-login
    session_factory = test_env["session_factory"]
    async with session_factory() as db:
        await db.execute(
            update(User).where(User.email == "normal@example.com").values(role="admin")
        )
        await db.commit()

    login_resp = await client.post(
        "/api/v1/auth/login",
        json={"email": "normal@example.com", "password": "StrongPassword!2026"},
    )
    admin_headers = {"Authorization": f"Bearer {login_resp.json()['access_token']}"}

    overview = await client.get("/api/v1/admin/overview", headers=admin_headers)
    assert overview.status_code == 200
    assert "CANNOT decrypt" in overview.json()["zero_knowledge_guarantee"]
    assert overview.json()["audit_integrity"]["valid"] is True

    cp_resp = await client.post("/api/v1/audit/checkpoint", headers=admin_headers)
    assert cp_resp.status_code == 201
