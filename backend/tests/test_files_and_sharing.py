"""Tests for direct S3 presigned uploads, downloads, authorization, sharing, revocation, and quotas."""

import base64
from datetime import timedelta

import httpx
import pytest
from httpx import AsyncClient

from app.database.base import utc_now
from tests.conftest import generate_test_rsa_bundle


async def _register_user(client: AsyncClient, username: str, email: str) -> dict:
    keys = generate_test_rsa_bundle()
    resp = await client.post(
        "/api/v1/auth/register",
        json={
            "username": username,
            "email": email,
            "password": "StrongPassword!2026",
            "keys": keys,
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    return {
        "user": data["user"],
        "headers": {"Authorization": f"Bearer {data['access_token']}"},
        "keys": keys,
    }


async def _upload_sample_file(client: AsyncClient, headers: dict, ciphertext: bytes) -> dict:
    init_resp = await client.post(
        "/api/v1/files/upload/initiate",
        json={
            "encrypted_file_size": len(ciphertext),
            "encrypted_filename": base64.b64encode(b"enc-filename-blob").decode("ascii"),
            "filename_nonce": base64.b64encode(b"fn-nonce-12b").decode("ascii"),
            "encrypted_metadata": base64.b64encode(b"enc-metadata-blob").decode("ascii"),
            "metadata_nonce": base64.b64encode(b"md-nonce-12b").decode("ascii"),
            "encryption_nonce": base64.b64encode(b"bd-nonce-12b").decode("ascii"),
            "encryption_version": "ZV1",
        },
        headers=headers,
    )
    assert init_resp.status_code == 201
    init_data = init_resp.json()

    # Upload directly to Moto S3 server using presigned PUT URL (bypassing FastAPI!)
    async with httpx.AsyncClient() as s3_http:
        put_resp = await s3_http.put(
            init_data["presigned_upload_url"],
            content=ciphertext,
            headers={"Content-Type": "application/octet-stream"},
        )
        assert put_resp.status_code in (200, 204)

    comp_resp = await client.post(
        "/api/v1/files/upload/complete",
        json={
            "file_id": init_data["file_id"],
            "upload_session_id": init_data["upload_session_id"],
            "encrypted_aes_key": base64.b64encode(b"rsa-wrapped-aes-key-owner-384-bytes").decode("ascii"),
            "recipient_key_version": 1,
        },
        headers=headers,
    )
    assert comp_resp.status_code == 200
    return comp_resp.json()


@pytest.mark.asyncio
async def test_upload_download_cross_user_auth_and_sharing_lifecycle(client: AsyncClient):
    alice = await _register_user(client, "alice_share", "alice.share@example.com")
    bob = await _register_user(client, "bob_share", "bob.share@example.com")
    eve = await _register_user(client, "eve_attacker", "eve@example.com")

    ciphertext = b"\x89ZERO_VAULT_CIPHERTEXT_PAYLOAD_1234567890" * 16
    uploaded = await _upload_sample_file(client, alice["headers"], ciphertext)
    file_id = uploaded["id"]

    # Unauthorized user Eve cannot read metadata or request download URL
    eve_get = await client.get(f"/api/v1/files/{file_id}", headers=eve["headers"])
    assert eve_get.status_code == 403
    eve_dl = await client.get(f"/api/v1/files/{file_id}/download", headers=eve["headers"])
    assert eve_dl.status_code == 403

    # Alice shares file with Bob
    bob_wrapped_key = base64.b64encode(b"rsa-wrapped-aes-key-for-bob").decode("ascii")
    share_resp = await client.post(
        f"/api/v1/files/{file_id}/share",
        json={
            "recipient_email": "bob.share@example.com",
            "encrypted_aes_key": bob_wrapped_key,
            "recipient_key_version": 1,
            "permission": "read",
        },
        headers=alice["headers"],
    )
    assert share_resp.status_code == 201

    # Bob sees file in /shared/with-me and downloads exact ciphertext from S3 presigned URL
    shared_with_bob = await client.get("/api/v1/shared/with-me", headers=bob["headers"])
    assert shared_with_bob.status_code == 200
    assert len(shared_with_bob.json()) == 1
    assert shared_with_bob.json()[0]["file"]["id"] == file_id

    bob_dl = await client.get(f"/api/v1/files/{file_id}/download", headers=bob["headers"])
    assert bob_dl.status_code == 200
    dl_data = bob_dl.json()
    assert dl_data["encrypted_aes_key"] == bob_wrapped_key

    async with httpx.AsyncClient() as s3_http:
        s3_obj = await s3_http.get(dl_data["presigned_download_url"])
        assert s3_obj.status_code == 200
        assert s3_obj.content == ciphertext

    # Bob cannot re-share, rename, or delete Alice's file
    bob_del = await client.delete(f"/api/v1/files/{file_id}", headers=bob["headers"])
    assert bob_del.status_code == 403

    # Alice revokes Bob's permission
    revoke_resp = await client.delete(
        f"/api/v1/files/{file_id}/permissions/{bob['user']['id']}",
        headers=alice["headers"],
    )
    assert revoke_resp.status_code == 200

    # Bob's future download attempts are denied
    bob_dl_after = await client.get(f"/api/v1/files/{file_id}/download", headers=bob["headers"])
    assert bob_dl_after.status_code == 403

    # Alice can re-share after revocation cleanly (partial unique index test)
    reshare = await client.post(
        f"/api/v1/files/{file_id}/share",
        json={
            "recipient_email": "bob.share@example.com",
            "encrypted_aes_key": bob_wrapped_key,
            "recipient_key_version": 1,
            "permission": "read",
            "expires_at": (utc_now() + timedelta(hours=1)).isoformat(),
        },
        headers=alice["headers"],
    )
    assert reshare.status_code == 201


@pytest.mark.asyncio
async def test_expired_share_and_upload_size_verification_and_quota(client: AsyncClient):
    alice = await _register_user(client, "alice_q", "alice.q@example.com")
    bob = await _register_user(client, "bob_q", "bob.q@example.com")

    # 1. Size mismatch on upload/complete must fail
    init_resp = await client.post(
        "/api/v1/files/upload/initiate",
        json={
            "encrypted_file_size": 100,
            "encrypted_filename": base64.b64encode(b"fn").decode("ascii"),
            "filename_nonce": base64.b64encode(b"123456789012").decode("ascii"),
            "encrypted_metadata": base64.b64encode(b"md").decode("ascii"),
            "metadata_nonce": base64.b64encode(b"123456789012").decode("ascii"),
            "encryption_nonce": base64.b64encode(b"123456789012").decode("ascii"),
        },
        headers=alice["headers"],
    )
    assert init_resp.status_code == 201
    init_data = init_resp.json()
    async with httpx.AsyncClient() as s3_http:
        await s3_http.put(init_data["presigned_upload_url"], content=b"short")

    bad_comp = await client.post(
        "/api/v1/files/upload/complete",
        json={
            "file_id": init_data["file_id"],
            "upload_session_id": init_data["upload_session_id"],
            "encrypted_aes_key": base64.b64encode(b"k" * 64).decode("ascii"),
            "recipient_key_version": 1,
        },
        headers=alice["headers"],
    )
    # Real MinIO rejects mismatched Content-Length at the signed PUT layer;
    # Moto accepts the PUT and complete_upload catches the mismatch at HeadObject (400 vs 502).
    assert bad_comp.status_code in (400, 502)

    # 2. Quota enforcement: test env quota is 10 MiB, max single file 5 MiB; upload 3 x 4 MiB -> 3rd fails
    chunk_4mb = b"A" * (4 * 1024 * 1024)
    await _upload_sample_file(client, alice["headers"], chunk_4mb)
    f2 = await _upload_sample_file(client, alice["headers"], chunk_4mb)

    over_quota = await client.post(
        "/api/v1/files/upload/initiate",
        json={
            "encrypted_file_size": 4 * 1024 * 1024,
            "encrypted_filename": base64.b64encode(b"fn").decode("ascii"),
            "filename_nonce": base64.b64encode(b"123456789012").decode("ascii"),
            "encrypted_metadata": base64.b64encode(b"md").decode("ascii"),
            "metadata_nonce": base64.b64encode(b"123456789012").decode("ascii"),
            "encryption_nonce": base64.b64encode(b"123456789012").decode("ascii"),
        },
        headers=alice["headers"],
    )
    assert over_quota.status_code == 413

    # 3. Past expiration rejected on share creation
    past_share = await client.post(
        f"/api/v1/files/{f2['id']}/share",
        json={
            "recipient_email": "bob.q@example.com",
            "encrypted_aes_key": base64.b64encode(b"k" * 64).decode("ascii"),
            "recipient_key_version": 1,
            "expires_at": (utc_now() - timedelta(minutes=5)).isoformat(),
        },
        headers=alice["headers"],
    )
    assert past_share.status_code == 400
    assert bob["user"]["email"] == "bob.q@example.com"
