"""Locust load testing suite for ZeroVault backend APIs.

Supports configurable virtual users (e.g. 10, 100, 500, 1000) via Locust CLI:
  locust -f benchmarks/locustfile.py --headless -u 100 -r 20 -t 30s --host http://127.0.0.1:8000
"""

import base64
import uuid

from locust import HttpUser, between, task


class ZeroVaultApiUser(HttpUser):
    wait_time = between(0.2, 1.0)
    access_token: str | None = None

    def on_start(self) -> None:
        uid = uuid.uuid4().hex[:10]
        self.email = f"bench_{uid}@example.com"
        self.password = "BenchmarkPass!2026"
        resp = self.client.post(
            "/api/v1/auth/register",
            json={
                "username": f"bench_{uid}",
                "email": self.email,
                "password": self.password,
                "keys": {
                    "public_key": base64.b64encode(b"SPKI-BENCHMARK-PUBLIC-KEY-" + uid.encode() * 4).decode(),
                    "encrypted_private_key": base64.b64encode(b"ENCRYPTED-PRIVATE-KEY-" * 4).decode(),
                    "key_derivation_salt": base64.b64encode(b"0123456789abcdef").decode(),
                    "key_derivation_parameters": {
                        "algorithm": "argon2id",
                        "memory_cost": 65536,
                        "time_cost": 3,
                        "parallelism": 1,
                        "hash_length": 32,
                    },
                    "private_key_encryption_nonce": base64.b64encode(b"123456789012").decode(),
                    "key_version": 1,
                },
            },
            name="/api/v1/auth/register",
        )
        if resp.status_code in (200, 201):
            self.access_token = resp.json().get("access_token")

    @property
    def auth_headers(self) -> dict[str, str]:
        if not self.access_token:
            return {}
        return {"Authorization": f"Bearer {self.access_token}"}

    @task(2)
    def health_check(self) -> None:
        self.client.get("/health", name="/health")

    @task(4)
    def list_files(self) -> None:
        if not self.access_token:
            return
        self.client.get("/api/v1/files", headers=self.auth_headers, name="/api/v1/files")

    @task(3)
    def storage_usage(self) -> None:
        if not self.access_token:
            return
        self.client.get("/api/v1/storage/usage", headers=self.auth_headers, name="/api/v1/storage/usage")

    @task(2)
    def audit_logs(self) -> None:
        if not self.access_token:
            return
        self.client.get("/api/v1/audit/logs", headers=self.auth_headers, name="/api/v1/audit/logs")

    @task(1)
    def lookup_me(self) -> None:
        if not self.access_token:
            return
        self.client.get("/api/v1/auth/me", headers=self.auth_headers, name="/api/v1/auth/me")
