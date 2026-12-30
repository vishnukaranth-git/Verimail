"""Create shared scam intelligence registry tables and indexes."""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "20261229_02"
down_revision: Union[str, None] = "20261229_01"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "scam_indicators",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("indicator_type", sa.String(length=40), nullable=False),
        sa.Column("normalized_value", sa.String(length=1024), nullable=False),
        sa.Column("display_value", sa.String(length=1024), nullable=False),
        sa.Column("value_hash", sa.String(length=64), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("report_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("unique_reporter_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("confidence_score", sa.Float(), server_default="0", nullable=False),
        sa.Column("verification_status", sa.String(length=32), server_default="unverified", nullable=False),
        sa.Column("risk_summary", sa.String(length=500), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("indicator_type", "value_hash", name="uq_scam_indicators_type_hash"),
    )
    op.create_index("ix_scam_indicators_indicator_type", "scam_indicators", ["indicator_type"])
    op.create_index("ix_scam_indicators_normalized_value", "scam_indicators", ["normalized_value"])
    op.create_index("ix_scam_indicators_value_hash", "scam_indicators", ["value_hash"])
    op.create_index("ix_scam_indicators_verification_status", "scam_indicators", ["verification_status"])
    op.create_index("ix_scam_indicators_type_value", "scam_indicators", ["indicator_type", "normalized_value"])
    op.create_index(
        "ix_scam_indicators_status_confidence", "scam_indicators", ["verification_status", "confidence_score"]
    )
    op.create_index("ix_scam_indicators_last_seen", "scam_indicators", ["last_seen_at"])

    op.create_table(
        "scam_reports",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "indicator_id",
            sa.String(length=36),
            sa.ForeignKey("scam_indicators.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("reporter_key_hash", sa.String(length=64), nullable=False),
        sa.Column("category", sa.String(length=40), nullable=False),
        sa.Column("status", sa.String(length=24), server_default="pending", nullable=False),
        sa.Column("consent_given", sa.Boolean(), nullable=False),
        sa.Column("reason_summary", sa.String(length=500), nullable=False),
        sa.Column("claimed_company", sa.String(length=160), nullable=True),
        sa.Column("dedup_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("appeal_reason", sa.String(length=500), nullable=True),
        sa.Column("reviewed_by", sa.String(length=120), nullable=True),
        sa.Column("review_notes", sa.String(length=500), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("dedup_fingerprint", name="uq_scam_reports_dedup_fingerprint"),
    )
    op.create_index("ix_scam_reports_indicator_id", "scam_reports", ["indicator_id"])
    op.create_index("ix_scam_reports_reporter_key_hash", "scam_reports", ["reporter_key_hash"])
    op.create_index("ix_scam_reports_category", "scam_reports", ["category"])
    op.create_index("ix_scam_reports_status", "scam_reports", ["status"])
    op.create_index("ix_scam_reports_reporter_created", "scam_reports", ["reporter_key_hash", "created_at"])
    op.create_index("ix_scam_reports_status_created", "scam_reports", ["status", "created_at"])

    op.create_table(
        "verified_companies",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("slug", sa.String(length=120), nullable=False, unique=True),
        sa.Column("name", sa.String(length=200), nullable=False, unique=True),
        sa.Column("aliases", sa.String(length=1000), nullable=True),
        sa.Column("verification_status", sa.String(length=24), server_default="verified", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_verified_companies_slug", "verified_companies", ["slug"])
    op.create_index("ix_verified_companies_name", "verified_companies", ["name"])
    op.create_index("ix_verified_companies_verification_status", "verified_companies", ["verification_status"])

    op.create_table(
        "verified_company_domains",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "company_id",
            sa.String(length=36),
            sa.ForeignKey("verified_companies.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("domain", sa.String(length=255), nullable=False, unique=True),
        sa.Column("is_primary", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_verified_company_domains_company_id", "verified_company_domains", ["company_id"])
    op.create_index("ix_verified_company_domains_domain", "verified_company_domains", ["domain"])

    op.create_table(
        "indicator_evidence",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "indicator_id",
            sa.String(length=36),
            sa.ForeignKey("scam_indicators.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "report_id",
            sa.String(length=36),
            sa.ForeignKey("scam_reports.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("evidence_type", sa.String(length=40), nullable=False),
        sa.Column("evidence_code", sa.String(length=100), nullable=False),
        sa.Column("severity", sa.String(length=20), server_default="medium", nullable=False),
        sa.Column("summary", sa.String(length=500), nullable=False),
        sa.Column("metadata_json", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_indicator_evidence_indicator_id", "indicator_evidence", ["indicator_id"])
    op.create_index("ix_indicator_evidence_report_id", "indicator_evidence", ["report_id"])
    op.create_index("ix_indicator_evidence_evidence_type", "indicator_evidence", ["evidence_type"])
    op.create_index("ix_indicator_evidence_evidence_code", "indicator_evidence", ["evidence_code"])
    op.create_index("ix_indicator_evidence_indicator_type", "indicator_evidence", ["indicator_id", "evidence_type"])

    op.create_table(
        "user_reports",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("user_id_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "report_id",
            sa.String(length=36),
            sa.ForeignKey("scam_reports.id", ondelete="CASCADE"),
            nullable=False,
            unique=True,
        ),
        sa.Column("consent_timestamp", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("consent_version", sa.String(length=32), server_default="1.0", nullable=False),
        sa.Column("submission_channel", sa.String(length=32), server_default="api", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_user_reports_user_id_hash", "user_reports", ["user_id_hash"])
    op.create_index("ix_user_reports_report_id", "user_reports", ["report_id"])

    op.create_table(
        "scan_history",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("user_id_hash", sa.String(length=64), nullable=True),
        sa.Column("scan_type", sa.String(length=32), nullable=False),
        sa.Column("target_hash", sa.String(length=64), nullable=False),
        sa.Column("risk_level", sa.String(length=20), nullable=False),
        sa.Column("risk_score", sa.Integer(), server_default="0", nullable=False),
        sa.Column("indicator_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_scan_history_user_id_hash", "scan_history", ["user_id_hash"])
    op.create_index("ix_scan_history_scan_type", "scan_history", ["scan_type"])
    op.create_index("ix_scan_history_target_hash", "scan_history", ["target_hash"])
    op.create_index("ix_scan_history_risk_level", "scan_history", ["risk_level"])
    op.create_index("ix_scan_history_created_at", "scan_history", ["created_at"])
    op.create_index("ix_scan_history_type_created", "scan_history", ["scan_type", "created_at"])


def downgrade() -> None:
    op.drop_table("scan_history")
    op.drop_table("user_reports")
    op.drop_table("indicator_evidence")
    op.drop_table("verified_company_domains")
    op.drop_table("verified_companies")
    op.drop_table("scam_reports")
    op.drop_table("scam_indicators")
