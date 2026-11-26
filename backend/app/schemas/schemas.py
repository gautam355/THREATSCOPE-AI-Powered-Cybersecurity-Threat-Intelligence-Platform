"""Pydantic v2 request/response schemas and structured AI extraction models."""

from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# --- Auth & Users ---
class LoginRequest(BaseModel):
    email: str
    password: str


class RegisterRequest(BaseModel):
    email: str
    full_name: str = Field(min_length=2, max_length=150)
    password: str = Field(min_length=8, max_length=128)
    organization_name: Optional[str] = None


class UserOut(ORMModel):
    id: int
    email: str
    full_name: str
    role: str
    organization_id: Optional[int] = None
    is_active: bool
    last_login_at: Optional[datetime] = None


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


# --- AI Structured Extraction ---
class ExtractedProduct(BaseModel):
    vendor: str
    product: str
    versions: Optional[str] = None


class ExtractedArticleIntelligence(BaseModel):
    cve_ids: List[str] = Field(default_factory=list)
    summary: str
    threat_category: str = "advisory"
    affected_products: List[ExtractedProduct] = Field(default_factory=list)
    patch_available: bool = False
    patch_details: Optional[str] = None
    exploitation_claim: str = "none"  # confirmed | reported | suspected | theoretical | none
    exploitation_evidence_summary: Optional[str] = None
    public_exploit_or_poc: bool = False
    threat_actors: List[str] = Field(default_factory=list)
    confidence: str = "medium"


# --- Risk Scoring ---
class ScoringWeightsConfig(BaseModel):
    confirmed_exploit: float = Field(25.0, ge=0.0, le=100.0)
    cisa_kev: float = Field(20.0, ge=0.0, le=100.0)
    epss: float = Field(15.0, ge=0.0, le=100.0)
    public_poc: float = Field(10.0, ge=0.0, le=100.0)
    cvss: float = Field(10.0, ge=0.0, le=100.0)
    threat_actor: float = Field(10.0, ge=0.0, le=100.0)
    asset_exposure: float = Field(10.0, ge=0.0, le=100.0)


class RiskScoreOut(ORMModel):
    total_score: float
    risk_category: str
    confidence_level: str
    global_priority_rank: Optional[int] = None
    factor_breakdown: Dict[str, Any]
    explanation: str
    recommended_action: str
    missing_signals: List[str] = Field(default_factory=list)
    weights_snapshot: Dict[str, float]
    calculated_at: datetime


class RiskScoreHistoryOut(ORMModel):
    id: int
    previous_score: Optional[float] = None
    new_score: float
    risk_category: str
    change_reason: str
    recorded_at: datetime


# --- Vulnerabilities ---
class AffectedProductOut(ORMModel):
    id: int
    vendor: str
    product: str
    version_range: Optional[str] = None


class ExploitationEvidenceOut(ORMModel):
    id: int
    source_name: str
    source_url: Optional[str] = None
    evidence_type: str
    exploitation_claim: str
    confidence: str
    summary: str
    observed_at: Optional[datetime] = None
    verified_at: datetime


class VulnerabilityReferenceOut(ORMModel):
    id: int
    url: str
    reference_type: str
    title: Optional[str] = None
    published_at: Optional[datetime] = None


class VulnerabilitySummaryOut(ORMModel):
    id: int
    cve_id: str
    title: str
    description: str
    cvss_score: Optional[float] = None
    cvss_severity: Optional[str] = None
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    cisa_kev: bool
    exploitation_status: str
    public_exploit_available: bool
    patch_available: bool
    threat_actors: List[str] = Field(default_factory=list)
    published_at: Optional[datetime] = None
    last_intelligence_update: datetime
    risk_score: Optional[RiskScoreOut] = None
    org_asset_match_count: int = 0
    org_remediation_priority: Optional[str] = None


class VulnerabilityDetailOut(VulnerabilitySummaryOut):
    cvss_vector: Optional[str] = None
    cisa_kev_date_added: Optional[datetime] = None
    cisa_kev_due_date: Optional[datetime] = None
    cisa_ransomware_use: Optional[str] = None
    patch_details: Optional[str] = None
    cwe_ids: List[str] = Field(default_factory=list)
    affected_products: List[AffectedProductOut] = Field(default_factory=list)
    exploitation_evidence: List[ExploitationEvidenceOut] = Field(default_factory=list)
    references: List[VulnerabilityReferenceOut] = Field(default_factory=list)
    risk_history: List[RiskScoreHistoryOut] = Field(default_factory=list)
    ai_analysis_summary: Optional[str] = None


# --- News Feed ---
class SecurityNewsOut(ORMModel):
    id: int
    source_id: int
    source_name: Optional[str] = None
    title: str
    url: str
    raw_summary: str
    ai_summary: Optional[str] = None
    threat_category: str
    risk_level: str
    extracted_cves: List[str] = Field(default_factory=list)
    threat_actors: List[str] = Field(default_factory=list)
    is_general_threat_intel: bool
    published_at: Optional[datetime] = None
    ingested_at: datetime


# --- Organization Assets ---
class AssetCreate(BaseModel):
    asset_name: str = Field(min_length=2, max_length=200)
    asset_type: str = Field(pattern="^(server|os|software|web_app)$")
    vendor: str = Field(min_length=1, max_length=150)
    product: str = Field(min_length=1, max_length=200)
    version: Optional[str] = None
    is_internet_facing: bool = False
    criticality: str = Field(default="high", pattern="^(critical|high|medium|low)$")


class AssetOut(ORMModel):
    id: int
    organization_id: int
    asset_name: str
    asset_type: str
    vendor: str
    product: str
    version: Optional[str] = None
    is_internet_facing: bool
    criticality: str
    matched_cve_count: int = 0
    created_at: datetime


# --- AI Analyst ---
class AnalystQueryRequest(BaseModel):
    mode: str = Field(default="explain_cve", pattern="^(explain_cve|compare_cves|remediation|emerging_patterns|explain_score_change|summarize_advisory)$")
    cve_ids: List[str] = Field(default_factory=list)
    question: Optional[str] = None
    advisory_text: Optional[str] = None


class AnalystQueryResponse(BaseModel):
    mode: str
    answer: str
    key_findings: List[str] = Field(default_factory=list)
    recommended_actions: List[str] = Field(default_factory=list)
    supporting_sources: List[Dict[str, str]] = Field(default_factory=list)
    confidence: str
    provider: str


# --- System & Ingestion ---
class IngestionSourceOut(ORMModel):
    id: int
    name: str
    slug: str
    source_type: str
    url: str
    reliability_tier: str
    is_enabled: bool
    fetch_interval_minutes: int
    last_fetched_at: Optional[datetime] = None
    last_success_at: Optional[datetime] = None
    last_error: Optional[str] = None
    consecutive_failures: int


class IngestionLogOut(ORMModel):
    id: int
    source_id: int
    source_name: Optional[str] = None
    status: str
    items_fetched: int
    items_new: int
    cves_extracted: int
    error_message: Optional[str] = None
    started_at: datetime
    completed_at: Optional[datetime] = None


class SystemEventOut(ORMModel):
    id: int
    event_type: str
    severity: str
    actor: Optional[str] = None
    message: str
    created_at: datetime
