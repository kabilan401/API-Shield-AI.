"""Initial Phase 2 schema for APIShield AI.

Revision ID: 0001_initial_phase2
Revises:
Create Date: 2026-12-25 10:15:00
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_phase2"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

json_type = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("full_name", sa.String(length=120), nullable=False),
        sa.Column("hashed_password", sa.String(length=255), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False, server_default="user"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("failed_login_attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_users_id", "users", ["id"])
    op.create_index("ix_users_email", "users", ["email"], unique=True)
    op.create_index("ix_users_role", "users", ["role"])

    op.create_table(
        "protected_resources",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("environment", sa.String(length=32), nullable=False, server_default="development"),
        sa.Column("sensitivity", sa.String(length=32), nullable=False, server_default="medium"),
        sa.Column("owner_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_protected_resources_id", "protected_resources", ["id"])
    op.create_index("ix_protected_resources_owner_id", "protected_resources", ["owner_id"])
    op.create_index("ix_protected_resources_owner_name", "protected_resources", ["owner_id", "name"])

    op.create_table(
        "api_endpoints",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column("path", sa.String(length=512), nullable=False),
        sa.Column("method", sa.String(length=16), nullable=False),
        sa.Column("is_documented", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("requires_auth", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("expected_role", sa.String(length=32), nullable=True),
        sa.Column("request_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("unexpected_access_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("path", "method", name="uq_api_endpoints_path_method"),
    )
    op.create_index("ix_api_endpoints_id", "api_endpoints", ["id"])
    op.create_index("ix_api_endpoints_path", "api_endpoints", ["path"])
    op.create_index("ix_api_endpoints_method", "api_endpoints", ["method"])

    op.create_table(
        "api_requests",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_ip", sa.String(length=64), nullable=False),
        sa.Column("method", sa.String(length=16), nullable=False),
        sa.Column("path", sa.String(length=512), nullable=False),
        sa.Column("endpoint_id", sa.Integer(), sa.ForeignKey("api_endpoints.id", ondelete="SET NULL"), nullable=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("status_code", sa.Integer(), nullable=False),
        sa.Column("response_time_ms", sa.Float(), nullable=False, server_default="0"),
        sa.Column("request_size_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("user_agent", sa.String(length=512), nullable=True),
        sa.Column("risk_score", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("risk_level", sa.String(length=16), nullable=False, server_default="low"),
        sa.Column("is_blocked", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("anomaly_score", sa.Float(), nullable=True),
    )
    op.create_index("ix_api_requests_id", "api_requests", ["id"])
    op.create_index("ix_api_requests_timestamp", "api_requests", ["timestamp"])
    op.create_index("ix_api_requests_source_ip", "api_requests", ["source_ip"])
    op.create_index("ix_api_requests_method", "api_requests", ["method"])
    op.create_index("ix_api_requests_path", "api_requests", ["path"])
    op.create_index("ix_api_requests_endpoint_id", "api_requests", ["endpoint_id"])
    op.create_index("ix_api_requests_user_id", "api_requests", ["user_id"])
    op.create_index("ix_api_requests_status_code", "api_requests", ["status_code"])
    op.create_index("ix_api_requests_risk_score", "api_requests", ["risk_score"])
    op.create_index("ix_api_requests_is_blocked", "api_requests", ["is_blocked"])

    op.create_table(
        "detection_rules",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column("code", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("category", sa.String(length=120), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("is_enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("threshold_config", json_type, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_detection_rules_id", "detection_rules", ["id"])
    op.create_index("ix_detection_rules_code", "detection_rules", ["code"], unique=True)
    op.create_index("ix_detection_rules_category", "detection_rules", ["category"])
    op.create_index("ix_detection_rules_severity", "detection_rules", ["severity"])

    op.create_table(
        "security_events",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("threat_category", sa.String(length=120), nullable=False),
        sa.Column("rule_code", sa.String(length=32), nullable=True),
        sa.Column("source_ip", sa.String(length=64), nullable=False),
        sa.Column("endpoint", sa.String(length=512), nullable=False),
        sa.Column("http_method", sa.String(length=16), nullable=False, server_default="GET"),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("api_request_id", sa.Integer(), sa.ForeignKey("api_requests.id", ondelete="SET NULL"), nullable=True),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="medium"),
        sa.Column("risk_score", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("detection_reason", sa.Text(), nullable=False),
        sa.Column("action_taken", sa.String(length=64), nullable=False, server_default="logged"),
        sa.Column("metadata_json", json_type, nullable=True),
    )
    op.create_index("ix_security_events_id", "security_events", ["id"])
    op.create_index("ix_security_events_timestamp", "security_events", ["timestamp"])
    op.create_index("ix_security_events_threat_category", "security_events", ["threat_category"])
    op.create_index("ix_security_events_rule_code", "security_events", ["rule_code"])
    op.create_index("ix_security_events_source_ip", "security_events", ["source_ip"])
    op.create_index("ix_security_events_endpoint", "security_events", ["endpoint"])
    op.create_index("ix_security_events_user_id", "security_events", ["user_id"])
    op.create_index("ix_security_events_api_request_id", "security_events", ["api_request_id"])
    op.create_index("ix_security_events_severity", "security_events", ["severity"])

    op.create_table(
        "incidents",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column("incident_uid", sa.String(length=64), nullable=False),
        sa.Column("threat_category", sa.String(length=120), nullable=False),
        sa.Column("source_ip", sa.String(length=64), nullable=False),
        sa.Column("affected_endpoint", sa.String(length=512), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("detection_reason", sa.Text(), nullable=False),
        sa.Column("prevention_action", sa.String(length=120), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="open"),
        sa.Column("assigned_to_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("resolution_notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_incidents_id", "incidents", ["id"])
    op.create_index("ix_incidents_incident_uid", "incidents", ["incident_uid"], unique=True)
    op.create_index("ix_incidents_threat_category", "incidents", ["threat_category"])
    op.create_index("ix_incidents_source_ip", "incidents", ["source_ip"])
    op.create_index("ix_incidents_severity", "incidents", ["severity"])
    op.create_index("ix_incidents_status", "incidents", ["status"])
    op.create_index("ix_incidents_created_at", "incidents", ["created_at"])

    op.create_table(
        "blocked_ips",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column("ip_address", sa.String(length=64), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("blocked_by", sa.String(length=120), nullable=False, server_default="automated"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("blocked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("unblocked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("unblocked_by_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
    )
    op.create_index("ix_blocked_ips_id", "blocked_ips", ["id"])
    op.create_index("ix_blocked_ips_ip_address", "blocked_ips", ["ip_address"], unique=True)
    op.create_index("ix_blocked_ips_is_active", "blocked_ips", ["is_active"])

    op.create_table(
        "model_predictions",
        sa.Column("id", sa.Integer(), primary_key=True, nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("api_request_id", sa.Integer(), sa.ForeignKey("api_requests.id", ondelete="SET NULL"), nullable=True),
        sa.Column("source_ip", sa.String(length=64), nullable=False),
        sa.Column("model_name", sa.String(length=64), nullable=False, server_default="IsolationForest"),
        sa.Column("model_version", sa.String(length=32), nullable=False, server_default="1.0.0"),
        sa.Column("is_anomaly", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("anomaly_score", sa.Float(), nullable=False),
        sa.Column("features_json", json_type, nullable=False),
        sa.Column("explanation", sa.Text(), nullable=True),
    )
    op.create_index("ix_model_predictions_id", "model_predictions", ["id"])
    op.create_index("ix_model_predictions_timestamp", "model_predictions", ["timestamp"])
    op.create_index("ix_model_predictions_api_request_id", "model_predictions", ["api_request_id"])
    op.create_index("ix_model_predictions_source_ip", "model_predictions", ["source_ip"])
    op.create_index("ix_model_predictions_is_anomaly", "model_predictions", ["is_anomaly"])


def downgrade() -> None:
    op.drop_table("model_predictions")
    op.drop_table("blocked_ips")
    op.drop_table("incidents")
    op.drop_table("security_events")
    op.drop_table("detection_rules")
    op.drop_table("api_requests")
    op.drop_table("api_endpoints")
    op.drop_table("protected_resources")
    op.drop_table("users")
