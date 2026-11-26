"""SQLAlchemy 2.0 ORM models for ThreatScope (14 normalized tables)."""

from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class IntelligenceSource(Base):
    __tablename__ = "intelligence_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    slug: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    source_type: Mapped[str] = mapped_column(String(40), nullable=False)  # api | json_feed | rss
    url: Mapped[str] = mapped_column(String(500), nullable=False)
    reliability_tier: Mapped[str] = mapped_column(String(20), default="high")  # authoritative | high | medium
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    fetch_interval_minutes: Mapped[int] = mapped_column(Integer, default=30)
    last_fetched_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_success_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    news_items: Mapped[List["SecurityNews"]] = relationship("SecurityNews", back_populates="source")
    ingestion_logs: Mapped[List["IngestionLog"]] = relationship("IngestionLog", back_populates="source")


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    cve_id: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    published_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    last_modified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    # Authoritative enrichment metrics
    cvss_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[Optional[str]] = mapped_column(String(150), nullable=True)
    cvss_severity: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)  # CRITICAL | HIGH | MEDIUM | LOW
    epss_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    epss_updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    cisa_kev: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    cisa_kev_date_added: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    cisa_kev_due_date: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    cisa_ransomware_use: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)

    # Exploitation & remediation status
    exploitation_status: Mapped[str] = mapped_column(
        String(30), default="none", index=True
    )  # confirmed | reported | suspected | theoretical | none
    public_exploit_available: Mapped[bool] = mapped_column(Boolean, default=False)
    patch_available: Mapped[bool] = mapped_column(Boolean, default=False)
    patch_details: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    threat_actors: Mapped[Optional[list]] = mapped_column(JSON, default=list)
    cwe_ids: Mapped[Optional[list]] = mapped_column(JSON, default=list)

    last_intelligence_update: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    references: Mapped[List["VulnerabilityReference"]] = relationship(
        "VulnerabilityReference", back_populates="vulnerability", cascade="all, delete-orphan"
    )
    affected_products: Mapped[List["AffectedProduct"]] = relationship(
        "AffectedProduct", back_populates="vulnerability", cascade="all, delete-orphan"
    )
    exploitation_evidence: Mapped[List["ExploitationEvidence"]] = relationship(
        "ExploitationEvidence", back_populates="vulnerability", cascade="all, delete-orphan"
    )
    risk_score: Mapped[Optional["RiskScore"]] = relationship(
        "RiskScore", back_populates="vulnerability", uselist=False, cascade="all, delete-orphan"
    )
    risk_history: Mapped[List["RiskScoreHistory"]] = relationship(
        "RiskScoreHistory", back_populates="vulnerability", cascade="all, delete-orphan"
    )
    ai_analyses: Mapped[List["AIAnalysis"]] = relationship(
        "AIAnalysis", back_populates="vulnerability", cascade="all, delete-orphan"
    )


class SecurityNews(Base):
    __tablename__ = "security_news"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("intelligence_sources.id", ondelete="CASCADE"), nullable=False)
    external_id: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    url: Mapped[str] = mapped_column(String(1000), unique=True, nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    raw_summary: Mapped[str] = mapped_column(Text, nullable=False)
    ai_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    threat_category: Mapped[str] = mapped_column(String(80), default="advisory", index=True)
    risk_level: Mapped[str] = mapped_column(String(20), default="medium", index=True)
    extracted_cves: Mapped[Optional[list]] = mapped_column(JSON, default=list)
    threat_actors: Mapped[Optional[list]] = mapped_column(JSON, default=list)
    is_general_threat_intel: Mapped[bool] = mapped_column(Boolean, default=False)
    published_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    source: Mapped["IntelligenceSource"] = relationship("IntelligenceSource", back_populates="news_items")
    vulnerability_links: Mapped[List["VulnerabilityReference"]] = relationship(
        "VulnerabilityReference", back_populates="news_article"
    )
    ai_analyses: Mapped[List["AIAnalysis"]] = relationship("AIAnalysis", back_populates="news_article")


class VulnerabilityReference(Base):
    __tablename__ = "vulnerability_references"
    __table_args__ = (
        UniqueConstraint("vulnerability_id", "url", name="uq_vuln_ref_url"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    vulnerability_id: Mapped[int] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True)
    source_id: Mapped[Optional[int]] = mapped_column(ForeignKey("intelligence_sources.id", ondelete="SET NULL"), nullable=True)
    news_id: Mapped[Optional[int]] = mapped_column(ForeignKey("security_news.id", ondelete="SET NULL"), nullable=True)
    url: Mapped[str] = mapped_column(String(1000), nullable=False)
    reference_type: Mapped[str] = mapped_column(String(50), default="advisory")  # advisory | news | exploit | patch | vendor
    title: Mapped[Optional[str]] = mapped_column(String(300), nullable=True)
    published_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    vulnerability: Mapped["Vulnerability"] = relationship("Vulnerability", back_populates="references")
    news_article: Mapped[Optional["SecurityNews"]] = relationship("SecurityNews", back_populates="vulnerability_links")


class AffectedProduct(Base):
    __tablename__ = "affected_products"
    __table_args__ = (
        Index("ix_affected_vendor_product", "vendor", "product"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    vulnerability_id: Mapped[int] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True)
    vendor: Mapped[str] = mapped_column(String(150), nullable=False)
    product: Mapped[str] = mapped_column(String(200), nullable=False)
    version_range: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    cpe_uri: Mapped[Optional[str]] = mapped_column(String(350), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    vulnerability: Mapped["Vulnerability"] = relationship("Vulnerability", back_populates="affected_products")


class ExploitationEvidence(Base):
    __tablename__ = "exploitation_evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    vulnerability_id: Mapped[int] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True)
    source_name: Mapped[str] = mapped_column(String(150), nullable=False)
    source_url: Mapped[Optional[str]] = mapped_column(String(1000), nullable=True)
    evidence_type: Mapped[str] = mapped_column(String(50), nullable=False)  # kev | itw_report | poc | threat_actor | advisory
    exploitation_claim: Mapped[str] = mapped_column(String(30), nullable=False)  # confirmed | reported | suspected | theoretical
    confidence: Mapped[str] = mapped_column(String(20), default="medium")  # high | medium | low
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    observed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    vulnerability: Mapped["Vulnerability"] = relationship("Vulnerability", back_populates="exploitation_evidence")


class RiskScore(Base):
    __tablename__ = "risk_scores"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    vulnerability_id: Mapped[int] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"), unique=True, nullable=False, index=True)
    total_score: Mapped[float] = mapped_column(Float, nullable=False, index=True)
    risk_category: Mapped[str] = mapped_column(String(20), nullable=False, index=True)  # Critical | High | Medium | Low
    confidence_level: Mapped[str] = mapped_column(String(20), default="medium")  # high | medium | low
    global_priority_rank: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    factor_breakdown: Mapped[dict] = mapped_column(JSON, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_action: Mapped[str] = mapped_column(Text, nullable=False)
    missing_signals: Mapped[Optional[list]] = mapped_column(JSON, default=list)
    weights_snapshot: Mapped[dict] = mapped_column(JSON, nullable=False)
    calculated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    vulnerability: Mapped["Vulnerability"] = relationship("Vulnerability", back_populates="risk_score")


class RiskScoreHistory(Base):
    __tablename__ = "risk_score_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    vulnerability_id: Mapped[int] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True)
    previous_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    new_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_category: Mapped[str] = mapped_column(String(20), nullable=False)
    change_reason: Mapped[str] = mapped_column(Text, nullable=False)
    factor_breakdown: Mapped[dict] = mapped_column(JSON, nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)

    vulnerability: Mapped["Vulnerability"] = relationship("Vulnerability", back_populates="risk_history")


class AIAnalysis(Base):
    __tablename__ = "ai_analysis"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    vulnerability_id: Mapped[Optional[int]] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=True, index=True)
    news_id: Mapped[Optional[int]] = mapped_column(ForeignKey("security_news.id", ondelete="CASCADE"), nullable=True, index=True)
    analysis_type: Mapped[str] = mapped_column(String(50), nullable=False)  # extraction | summary | comparison | risk_explanation | remediation
    provider: Mapped[str] = mapped_column(String(50), nullable=False)
    model_name: Mapped[str] = mapped_column(String(100), nullable=False)
    structured_output: Mapped[dict] = mapped_column(JSON, nullable=False)
    narrative_summary: Mapped[str] = mapped_column(Text, nullable=False)
    supporting_sources: Mapped[Optional[list]] = mapped_column(JSON, default=list)
    confidence: Mapped[str] = mapped_column(String(20), default="medium")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    vulnerability: Mapped[Optional["Vulnerability"]] = relationship("Vulnerability", back_populates="ai_analyses")
    news_article: Mapped[Optional["SecurityNews"]] = relationship("SecurityNews", back_populates="ai_analyses")


class IngestionLog(Base):
    __tablename__ = "ingestion_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("intelligence_sources.id", ondelete="CASCADE"), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(30), nullable=False)  # running | success | partial | failed
    items_fetched: Mapped[int] = mapped_column(Integer, default=0)
    items_new: Mapped[int] = mapped_column(Integer, default=0)
    cves_extracted: Mapped[int] = mapped_column(Integer, default=0)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    source: Mapped["IntelligenceSource"] = relationship("IntelligenceSource", back_populates="ingestion_logs")


class SystemEvent(Base):
    __tablename__ = "system_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_type: Mapped[str] = mapped_column(String(60), nullable=False, index=True)  # auth | ingestion | ai_error | scoring | asset | config
    severity: Mapped[str] = mapped_column(String(20), default="info")  # info | warning | error | critical
    actor: Mapped[Optional[str]] = mapped_column(String(150), nullable=True)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    details: Mapped[Optional[dict]] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(200), unique=True, nullable=False)
    industry: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    users: Mapped[List["User"]] = relationship("User", back_populates="organization")
    assets: Mapped[List["OrganizationAsset"]] = relationship("OrganizationAsset", back_populates="organization", cascade="all, delete-orphan")


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(150), nullable=False)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(30), default="analyst")  # admin | analyst | viewer
    organization_id: Mapped[Optional[int]] = mapped_column(ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    organization: Mapped[Optional["Organization"]] = relationship("Organization", back_populates="users")


class OrganizationAsset(Base):
    __tablename__ = "organization_assets"
    __table_args__ = (
        Index("ix_org_asset_vendor_product", "organization_id", "vendor", "product"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    organization_id: Mapped[int] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_name: Mapped[str] = mapped_column(String(200), nullable=False)
    asset_type: Mapped[str] = mapped_column(String(50), nullable=False)  # server | os | software | web_app
    vendor: Mapped[str] = mapped_column(String(150), nullable=False)
    product: Mapped[str] = mapped_column(String(200), nullable=False)
    version: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    is_internet_facing: Mapped[bool] = mapped_column(Boolean, default=False)
    criticality: Mapped[str] = mapped_column(String(20), default="high")  # critical | high | medium | low
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    organization: Mapped["Organization"] = relationship("Organization", back_populates="assets")
