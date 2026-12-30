from datetime import datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base


def _uuid() -> str:
    return uuid4().hex


class ScamIndicator(Base):
    __tablename__ = "scam_indicators"
    __table_args__ = (
        UniqueConstraint("indicator_type", "value_hash", name="uq_scam_indicators_type_hash"),
        Index("ix_scam_indicators_type_value", "indicator_type", "normalized_value"),
        Index("ix_scam_indicators_status_confidence", "verification_status", "confidence_score"),
        Index("ix_scam_indicators_last_seen", "last_seen_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    indicator_type: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    normalized_value: Mapped[str] = mapped_column(String(1024), nullable=False, index=True)
    display_value: Mapped[str] = mapped_column(String(1024), nullable=False)
    value_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    report_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    unique_reporter_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    confidence_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    verification_status: Mapped[str] = mapped_column(String(32), default="unverified", nullable=False, index=True)
    risk_summary: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    reports: Mapped[list["ScamReport"]] = relationship(back_populates="indicator", cascade="all, delete-orphan")
    evidence: Mapped[list["IndicatorEvidence"]] = relationship(back_populates="indicator", cascade="all, delete-orphan")


class ScamReport(Base):
    __tablename__ = "scam_reports"
    __table_args__ = (
        UniqueConstraint("dedup_fingerprint", name="uq_scam_reports_dedup_fingerprint"),
        Index("ix_scam_reports_reporter_created", "reporter_key_hash", "created_at"),
        Index("ix_scam_reports_status_created", "status", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    indicator_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scam_indicators.id", ondelete="CASCADE"), nullable=False, index=True
    )
    reporter_key_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(24), default="pending", nullable=False, index=True)
    consent_given: Mapped[bool] = mapped_column(Boolean, nullable=False)
    reason_summary: Mapped[str] = mapped_column(String(500), nullable=False)
    claimed_company: Mapped[str | None] = mapped_column(String(160), nullable=True)
    dedup_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    appeal_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    reviewed_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    review_notes: Mapped[str | None] = mapped_column(String(500), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    indicator: Mapped["ScamIndicator"] = relationship(back_populates="reports")
    evidence: Mapped[list["IndicatorEvidence"]] = relationship(back_populates="report")
    user_report: Mapped["UserReport | None"] = relationship(back_populates="report", uselist=False, cascade="all, delete-orphan")


class VerifiedCompany(Base):
    __tablename__ = "verified_companies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    slug: Mapped[str] = mapped_column(String(120), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(200), unique=True, nullable=False, index=True)
    aliases: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    verification_status: Mapped[str] = mapped_column(String(24), default="verified", nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    domains: Mapped[list["VerifiedCompanyDomain"]] = relationship(back_populates="company", cascade="all, delete-orphan")


class VerifiedCompanyDomain(Base):
    __tablename__ = "verified_company_domains"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    company_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("verified_companies.id", ondelete="CASCADE"), nullable=False, index=True
    )
    domain: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    is_primary: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    company: Mapped["VerifiedCompany"] = relationship(back_populates="domains")


class IndicatorEvidence(Base):
    __tablename__ = "indicator_evidence"
    __table_args__ = (Index("ix_indicator_evidence_indicator_type", "indicator_id", "evidence_type"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    indicator_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scam_indicators.id", ondelete="CASCADE"), nullable=False, index=True
    )
    report_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("scam_reports.id", ondelete="SET NULL"), nullable=True, index=True
    )
    evidence_type: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    evidence_code: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(20), default="medium", nullable=False)
    summary: Mapped[str] = mapped_column(String(500), nullable=False)
    metadata_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    indicator: Mapped["ScamIndicator"] = relationship(back_populates="evidence")
    report: Mapped["ScamReport | None"] = relationship(back_populates="evidence")


class UserReport(Base):
    """Private user-to-report mapping kept separate from shared indicator data."""

    __tablename__ = "user_reports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    report_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scam_reports.id", ondelete="CASCADE"), unique=True, nullable=False, index=True
    )
    consent_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    consent_version: Mapped[str] = mapped_column(String(32), default="1.0", nullable=False)
    submission_channel: Mapped[str] = mapped_column(String(32), default="api", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    report: Mapped["ScamReport"] = relationship(back_populates="user_report")


class ScanHistory(Base):
    """Privacy-safe scan history storing target hashes and aggregate scores only."""

    __tablename__ = "scan_history"
    __table_args__ = (Index("ix_scan_history_type_created", "scan_type", "created_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    scan_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    target_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    risk_level: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    indicator_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)
