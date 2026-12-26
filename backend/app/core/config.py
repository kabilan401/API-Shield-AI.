"""Application settings loaded from environment variables."""

from functools import lru_cache
from typing import List

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed application configuration."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    APP_NAME: str = "APIShield AI"
    APP_ENV: str = "development"
    APP_VERSION: str = "0.6.0"
    DEBUG: bool = False

    TRAFFIC_MONITORING_ENABLED: bool = True
    TRAFFIC_EXCLUDE_PATHS: str = "/docs,/redoc,/openapi.json,/favicon.ico"

    DATABASE_URL: str = Field(
        default="postgresql+pg8000://postgres:postgres@localhost:5432/apishield_db",
        description="SQLAlchemy database URL for PostgreSQL (apishield_db).",
    )
    POSTGRES_URL: str = ""

    SECRET_KEY: str = Field(
        default="CHANGE_ME_IN_ENV_MINIMUM_32_CHARACTERS_LONG",
        min_length=32,
        description="Secret key used to sign JWT access tokens.",
    )
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(default=30, ge=5, le=1440)

    ALLOWED_ORIGINS: str = (
        "http://localhost:5173,http://127.0.0.1:5173,"
        "http://localhost:3000,http://127.0.0.1:3000"
    )

    SEED_ADMIN_EMAIL: str = "admin@apishield.example.com"
    SEED_ADMIN_PASSWORD: str = ""
    SEED_USER_EMAIL: str = "analyst@apishield.example.com"
    SEED_USER_PASSWORD: str = ""

    @field_validator("DATABASE_URL")
    @classmethod
    def normalize_database_url(cls, value: str) -> str:
        """Accept postgres:// or postgresql:// URLs from cloud providers (Neon, Render, etc.)."""
        import os
        import sys

        cleaned = value.strip()
        # Support Vercel Marketplace Postgres/Neon env vars if DATABASE_URL wasn't explicitly set.
        if "localhost:5432/apishield_db" in cleaned:
            for alt_key in ("POSTGRES_URL", "POSTGRES_URL_NON_POOLING", "DATABASE_URL_UNPOOLED"):
                alt_val = os.environ.get(alt_key, "").strip()
                if alt_val:
                    cleaned = alt_val
                    break

        driver = "postgresql+pg8000://" if sys.platform == "win32" else "postgresql+psycopg://"
        if cleaned.startswith("postgres://"):
            return cleaned.replace("postgres://", driver, 1)
        if cleaned.startswith("postgresql://"):
            return cleaned.replace("postgresql://", driver, 1)
        return cleaned

    @field_validator("JWT_ALGORITHM")
    @classmethod
    def validate_algorithm(cls, value: str) -> str:
        allowed = {"HS256", "HS384", "HS512"}
        if value not in allowed:
            raise ValueError(f"Unsupported JWT algorithm. Choose from {sorted(allowed)}.")
        return value

    @property
    def cors_origins(self) -> List[str]:
        """Parse comma-separated CORS origins safely (never wildcard with credentials)."""
        return [
            origin.strip()
            for origin in self.ALLOWED_ORIGINS.split(",")
            if origin.strip() and origin.strip() != "*"
        ]

    @property
    def excluded_monitoring_paths(self) -> set[str]:
        """Return normalized paths excluded from traffic monitoring logs."""
        return {
            path.strip().rstrip("/") or "/"
            for path in self.TRAFFIC_EXCLUDE_PATHS.split(",")
            if path.strip()
        }

    @property
    def is_sqlite(self) -> bool:
        return self.DATABASE_URL.startswith("sqlite")


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()


settings = get_settings()
