"""Admin bootstrap CLI helper (uses environment or interactive arguments, never hardcoded passwords)."""

import argparse
import asyncio

from sqlalchemy import select

from app.core.security import hash_password
from app.database.session import AsyncSessionLocal
from app.models.storage import StorageQuota
from app.models.user import User


async def promote_or_create_admin(email: str, username: str | None, password: str | None) -> None:
    normalized_email = email.strip().lower()
    async with AsyncSessionLocal() as db:
        user = (await db.execute(select(User).where(User.email == normalized_email))).scalar_one_or_none()
        if user is not None:
            user.role = "admin"
            await db.commit()
            print(f"Promoted existing user '{user.email}' to admin.")
            return

        if not username or not password:
            raise SystemExit("User does not exist; provide --username and --password to create admin.")

        new_admin = User(
            username=username,
            email=normalized_email,
            password_hash=hash_password(password),
            role="admin",
            is_active=True,
        )
        db.add(new_admin)
        await db.flush()
        db.add(StorageQuota(user_id=new_admin.id, quota_bytes=5 * 1024 * 1024 * 1024))
        await db.commit()
        print(f"Created admin account '{new_admin.email}'.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Bootstrap or promote a ZeroVault admin user")
    parser.add_argument("--email", required=True)
    parser.add_argument("--username", required=False)
    parser.add_argument("--password", required=False)
    args = parser.parse_args()
    asyncio.run(promote_or_create_admin(args.email, args.username, args.password))


if __name__ == "__main__":
    main()
