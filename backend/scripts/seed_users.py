"""Safely seed initial admin and analyst/user accounts and sample resources."""

import os
import sys
from pathlib import Path

os.environ.setdefault("DISABLE_SQLALCHEMY_CEXT", "1")

from sqlalchemy import select

# Ensure backend/ is on sys.path when run as a script.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.config import settings
from app.core.security import hash_password
from app.db.session import SessionLocal
from app.models.resource import ProtectedResource
from app.models.user import User


def seed() -> None:
    if not settings.SEED_ADMIN_PASSWORD or not settings.SEED_USER_PASSWORD:
        raise SystemExit(
            "Please set SEED_ADMIN_PASSWORD and SEED_USER_PASSWORD in backend/.env "
            "before running seed_users.py (never use hardcoded passwords)."
        )

    db = SessionLocal()
    try:
        admin = db.scalar(select(User).where(User.email == settings.SEED_ADMIN_EMAIL.lower()))
        if admin is None:
            admin = User(
                email=settings.SEED_ADMIN_EMAIL.lower(),
                full_name="APIShield Administrator",
                hashed_password=hash_password(settings.SEED_ADMIN_PASSWORD),
                role="admin",
                is_active=True,
            )
            db.add(admin)
            db.commit()
            db.refresh(admin)
            print(f"Created admin account: {admin.email}")
        else:
            print(f"Admin account already exists: {admin.email}")

        standard = db.scalar(select(User).where(User.email == settings.SEED_USER_EMAIL.lower()))
        if standard is None:
            standard = User(
                email=settings.SEED_USER_EMAIL.lower(),
                full_name="APIShield Analyst",
                hashed_password=hash_password(settings.SEED_USER_PASSWORD),
                role="analyst",
                is_active=True,
            )
            db.add(standard)
            db.commit()
            db.refresh(standard)
            print(f"Created analyst account: {standard.email}")
        else:
            print(f"Analyst account already exists: {standard.email}")

        # Seed one sample resource owned by admin for BOLA testing.
        existing_admin_res = db.scalar(
            select(ProtectedResource).where(
                ProtectedResource.owner_id == admin.id,
                ProtectedResource.name == "Core Payment Gateway API",
            )
        )
        if existing_admin_res is None:
            db.add(
                ProtectedResource(
                    name="Core Payment Gateway API",
                    description="Sensitive internal payment service owned by admin.",
                    environment="production",
                    sensitivity="critical",
                    owner_id=admin.id,
                )
            )
            db.commit()
            print("Created sample admin-owned resource: Core Payment Gateway API")
    finally:
        db.close()


if __name__ == "__main__":
    seed()
