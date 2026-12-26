"""Idempotently create the PostgreSQL database specified in backend/.env."""

import os
import sys
from pathlib import Path

os.environ.setdefault("DISABLE_SQLALCHEMY_CEXT", "1")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from app.core.config import settings


def main() -> None:
    if settings.is_sqlite:
        print("DATABASE_URL points to SQLite; skipping PostgreSQL database creation.")
        return

    url = make_url(settings.DATABASE_URL)
    db_name = url.database
    if not db_name or not db_name.replace("_", "").isalnum():
        raise SystemExit(f"Unsafe or missing database name: {db_name!r}")

    maint_url = url.set(database="postgres")
    engine = create_engine(maint_url, isolation_level="AUTOCOMMIT")
    try:
        with engine.connect() as conn:
            exists = conn.execute(
                text("SELECT 1 FROM pg_database WHERE datname = :name"),
                {"name": db_name},
            ).scalar()
            if exists:
                print(f"Database already exists: {db_name}")
            else:
                conn.execute(text(f'CREATE DATABASE "{db_name}"'))
                print(f"Created PostgreSQL database: {db_name}")
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
