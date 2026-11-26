"""FastAPI REST API routes for ThreatScope SOC Platform."""

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, status
from sqlalchemy import func
from sqlalchemy.orm import Session, joinedload

from app.core.database import get_db
from app.core.security import (
    create_access_token,
    get_client_ip,
    get_optional_user,
    hash_password,
    require_role,
    verify_password,
)
from app.models.models import (
    AIAnalysis,
    IngestionLog,
    IntelligenceSource,
    Organization,
    OrganizationAsset,
    RiskScore,
    RiskScoreHistory,
    SecurityNews,
    SystemEvent,
    User,
    Vulnerability,
)
from app.schemas.schemas import (
    AnalystQueryRequest,
    AnalystQueryResponse,
    AssetCreate,
    AssetOut,
    IngestionLogOut,
    IngestionSourceOut,
    LoginRequest,
    RegisterRequest,
    ScoringWeightsConfig,
    SecurityNewsOut,
    SystemEventOut,
    TokenResponse,
    UserOut,
    VulnerabilityDetailOut,
    VulnerabilitySummaryOut,
)
from app.services.ai_engine import answer_analyst_query
from app.services.ingestion import enrich_epss, ingest_cisa_kev, ingest_nvd_recent, ingest_rss_source
from app.services.risk_scoring import default_weights, match_organization_assets, recalculate_all_ranks

router = APIRouter(prefix="/api/v1")

# Runtime-configurable scoring weights (persisted per process; initialized from settings)
_CURRENT_WEIGHTS: ScoringWeightsConfig = default_weights()


def _log_event(db: Session, event_type: str, message: str, severity: str = "info", actor: Optional[str] = None) -> None:
    db.add(SystemEvent(event_type=event_type, severity=severity, actor=actor, message=message))
    db.commit()


# =============================================================================
# Health
# =============================================================================
@router.get("/health", tags=["System"])
def health_check(db: Session = Depends(get_db)) -> Dict[str, Any]:
    db_ok = True
    try:
        db.execute(func.now())
    except Exception:
        db_ok = False
    return {
        "status": "healthy" if db_ok else "degraded",
        "database": "connected" if db_ok else "error",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


# =============================================================================
# Authentication & Users
# =============================================================================
@router.post("/auth/login", response_model=TokenResponse, tags=["Auth"])
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email.lower().strip()).first()
    if not user or not verify_password(payload.password, user.hashed_password):
        _log_event(db, "auth", f"Failed login attempt for {payload.email} from {get_client_ip(request)}", severity="warning")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled")

    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    token = create_access_token(subject=str(user.id), role=user.role, org_id=user.organization_id)
    _log_event(db, "auth", f"User {user.email} logged in from {get_client_ip(request)}", actor=user.email)
    return TokenResponse(access_token=token, user=UserOut.model_validate(user))


@router.post("/auth/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED, tags=["Auth"])
def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    email = payload.email.lower().strip()
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already registered")

    org = None
    if payload.organization_name:
        org = db.query(Organization).filter(Organization.name == payload.organization_name.strip()).first()
        if not org:
            org = Organization(name=payload.organization_name.strip())
            db.add(org)
            db.flush()
    else:
        org = db.query(Organization).first()

    user = User(
        email=email,
        full_name=payload.full_name.strip(),
        hashed_password=hash_password(payload.password),
        role="analyst",
        organization_id=org.id if org else None,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    token = create_access_token(subject=str(user.id), role=user.role, org_id=user.organization_id)
    _log_event(db, "auth", f"New analyst registered: {user.email}", actor=user.email)
    return TokenResponse(access_token=token, user=UserOut.model_validate(user))


@router.get("/auth/me", response_model=UserOut, tags=["Auth"])
def get_me(current_user: User = Depends(require_role("viewer"))):
    return current_user


# =============================================================================
# Dashboard Overview & Analytics
# =============================================================================
@router.get("/dashboard/overview", tags=["Dashboard"])
def dashboard_overview(db: Session = Depends(get_db)) -> Dict[str, Any]:
    vulns = db.query(Vulnerability).options(joinedload(Vulnerability.risk_score)).all()
    total_cves = len(vulns)
    critical_count = sum(1 for v in vulns if v.risk_score and v.risk_score.risk_category == "Critical")
    high_count = sum(1 for v in vulns if v.risk_score and v.risk_score.risk_category == "High")
    medium_count = sum(1 for v in vulns if v.risk_score and v.risk_score.risk_category == "Medium")
    low_count = sum(1 for v in vulns if v.risk_score and v.risk_score.risk_category == "Low")

    actively_exploited = sum(1 for v in vulns if v.exploitation_status in ("confirmed", "reported"))
    kev_count = sum(1 for v in vulns if v.cisa_kev)
    seven_days_ago = datetime.now(timezone.utc) - timedelta(days=7)
    newly_discovered = sum(
        1 for v in vulns
        if v.created_at and (v.created_at.replace(tzinfo=timezone.utc) if v.created_at.tzinfo is None else v.created_at) >= seven_days_ago
    )

    sources = db.query(IntelligenceSource).all()
    healthy_sources = sum(1 for s in sources if s.is_enabled and s.consecutive_failures == 0)

    recent_news = (
        db.query(SecurityNews)
        .options(joinedload(SecurityNews.source))
        .order_by(SecurityNews.published_at.desc(), SecurityNews.ingested_at.desc())
        .limit(6)
        .all()
    )
    year_start = datetime(datetime.now(timezone.utc).year, 1, 1, tzinfo=timezone.utc)
    top_year_news = (
        db.query(SecurityNews)
        .options(joinedload(SecurityNews.source))
        .filter(
            SecurityNews.risk_level.in_(["critical", "high"]),
            (SecurityNews.published_at >= year_start) | (SecurityNews.published_at.is_(None)),
        )
        .order_by(SecurityNews.risk_level.asc(), SecurityNews.published_at.desc())
        .limit(5)
        .all()
    )
    top_priorities = sorted(
        vulns,
        key=lambda x: x.risk_score.total_score if x.risk_score else 0.0,
        reverse=True,
    )[:5]

    return {
        "metrics": {
            "total_vulnerabilities": total_cves,
            "critical_risk": critical_count,
            "high_risk": high_count,
            "medium_risk": medium_count,
            "low_risk": low_count,
            "actively_exploited": actively_exploited,
            "kev_listed": kev_count,
            "newly_discovered_7d": newly_discovered,
            "total_news_articles": db.query(SecurityNews).count(),
            "healthy_sources": healthy_sources,
            "total_sources": len(sources),
        },
        "risk_distribution": [
            {"name": "Critical", "value": critical_count, "color": "#EF4444"},
            {"name": "High", "value": high_count, "color": "#F97316"},
            {"name": "Medium", "value": medium_count, "color": "#F59E0B"},
            {"name": "Low", "value": low_count, "color": "#10B981"},
        ],
        "top_priorities": [
            {
                "cve_id": v.cve_id,
                "title": v.title,
                "risk_score": v.risk_score.total_score if v.risk_score else 0.0,
                "risk_category": v.risk_score.risk_category if v.risk_score else "Low",
                "cvss_score": v.cvss_score,
                "epss_score": v.epss_score,
                "cisa_kev": v.cisa_kev,
                "exploitation_status": v.exploitation_status,
                "explanation": v.risk_score.explanation if v.risk_score else "",
            }
            for v in top_priorities
        ],
        "recent_alerts": [
            {
                "id": n.id,
                "title": n.title,
                "source_name": n.source.name if n.source else "Unknown",
                "risk_level": n.risk_level,
                "threat_category": n.threat_category,
                "extracted_cves": n.extracted_cves or [],
                "published_at": n.published_at.isoformat() if n.published_at else None,
            }
            for n in recent_news
        ],
        "top_year_news": [
            {
                "id": n.id,
                "title": n.title,
                "source_name": n.source.name if n.source else "Unknown",
                "risk_level": n.risk_level,
                "threat_category": n.threat_category,
                "extracted_cves": n.extracted_cves or [],
                "published_at": n.published_at.isoformat() if n.published_at else None,
            }
            for n in top_year_news
        ],
        "feed_health": [IngestionSourceOut.model_validate(s).model_dump() for s in sources],
    }


@router.get("/dashboard/analytics", tags=["Dashboard"])
def dashboard_analytics(db: Session = Depends(get_db)) -> Dict[str, Any]:
    vulns = db.query(Vulnerability).options(joinedload(Vulnerability.risk_score)).all()
    history = (
        db.query(RiskScoreHistory)
        .options(joinedload(RiskScoreHistory.vulnerability))
        .order_by(RiskScoreHistory.recorded_at.desc())
        .limit(30)
        .all()
    )

    cvss_dist = Counter(v.cvss_severity or "UNKNOWN" for v in vulns)
    exploit_dist = Counter(v.exploitation_status for v in vulns)

    # Group discoveries and KEVs by month (or recent buckets)
    trend_buckets: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"period": "", "cves": 0, "kev": 0, "exploited": 0})
    for v in vulns:
        dt = v.published_at or v.created_at or datetime.now(timezone.utc)
        key = dt.strftime("%Y-%m")
        trend_buckets[key]["period"] = key
        trend_buckets[key]["cves"] += 1
        if v.cisa_kev:
            trend_buckets[key]["kev"] += 1
        if v.exploitation_status in ("confirmed", "reported"):
            trend_buckets[key]["exploited"] += 1

    trends = [trend_buckets[k] for k in sorted(trend_buckets.keys())]

    # Compare Threat Score vs CVSS*10 for visual prioritization insight
    score_comparison = [
        {
            "cve_id": v.cve_id,
            "threat_score": v.risk_score.total_score if v.risk_score else 0.0,
            "cvss_scaled": round((v.cvss_score or 0.0) * 10.0, 1),
            "exploited": v.exploitation_status in ("confirmed", "reported"),
        }
        for v in sorted(vulns, key=lambda x: x.risk_score.total_score if x.risk_score else 0.0, reverse=True)[:12]
    ]

    return {
        "discovery_trends": trends,
        "cvss_distribution": [{"severity": k, "count": v} for k, v in cvss_dist.items()],
        "exploitation_breakdown": [{"status": k, "count": v} for k, v in exploit_dist.items()],
        "score_vs_cvss": score_comparison,
        "score_history": [
            {
                "id": h.id,
                "cve_id": h.vulnerability.cve_id if h.vulnerability else "Unknown",
                "previous_score": h.previous_score,
                "new_score": h.new_score,
                "risk_category": h.risk_category,
                "change_reason": h.change_reason,
                "recorded_at": h.recorded_at.isoformat(),
            }
            for h in history
        ],
    }


# =============================================================================
# Vulnerabilities & Risk Prioritization Center
# =============================================================================
@router.get("/vulnerabilities", response_model=List[VulnerabilitySummaryOut], tags=["Vulnerabilities"])
def list_vulnerabilities(
    q: Optional[str] = Query(None, description="Search CVE ID, title, or description"),
    risk_category: Optional[str] = Query(None),
    exploitation_status: Optional[str] = Query(None),
    cisa_kev: Optional[bool] = Query(None),
    sort_by: str = Query("risk_score", pattern="^(risk_score|cvss_score|epss_score|published_at)$"),
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_optional_user),
):
    query = db.query(Vulnerability).options(
        joinedload(Vulnerability.risk_score),
        joinedload(Vulnerability.affected_products),
    )

    if q:
        like_q = f"%{q.strip()}%"
        query = query.filter(
            (Vulnerability.cve_id.ilike(like_q))
            | (Vulnerability.title.ilike(like_q))
            | (Vulnerability.description.ilike(like_q))
        )
    if exploitation_status:
        query = query.filter(Vulnerability.exploitation_status == exploitation_status)
    if cisa_kev is not None:
        query = query.filter(Vulnerability.cisa_kev == cisa_kev)

    vulns = query.all()
    if risk_category:
        vulns = [v for v in vulns if v.risk_score and v.risk_score.risk_category.lower() == risk_category.lower()]

    if sort_by == "risk_score":
        vulns.sort(key=lambda v: v.risk_score.total_score if v.risk_score else 0.0, reverse=True)
    elif sort_by == "cvss_score":
        vulns.sort(key=lambda v: v.cvss_score or 0.0, reverse=True)
    elif sort_by == "epss_score":
        vulns.sort(key=lambda v: v.epss_score or 0.0, reverse=True)
    elif sort_by == "published_at":
        vulns.sort(key=lambda v: v.published_at or v.created_at, reverse=True)

    org_id = current_user.organization_id if current_user else 1
    results: List[VulnerabilitySummaryOut] = []
    for v in vulns[:limit]:
        matched_assets = match_organization_assets(db, v, org_id)
        item = VulnerabilitySummaryOut.model_validate(v)
        item.org_asset_match_count = len(matched_assets)
        if matched_assets:
            item.org_remediation_priority = "Immediate (Asset Matched)" if (v.risk_score and v.risk_score.total_score >= 75) else "Elevated (Asset Matched)"
        results.append(item)
    return results


@router.get("/vulnerabilities/{cve_id}", response_model=VulnerabilityDetailOut, tags=["Vulnerabilities"])
def get_vulnerability_detail(
    cve_id: str,
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_optional_user),
):
    vuln = (
        db.query(Vulnerability)
        .options(
            joinedload(Vulnerability.risk_score),
            joinedload(Vulnerability.affected_products),
            joinedload(Vulnerability.exploitation_evidence),
            joinedload(Vulnerability.references),
            joinedload(Vulnerability.risk_history),
            joinedload(Vulnerability.ai_analyses),
        )
        .filter(Vulnerability.cve_id == cve_id.strip().upper())
        .first()
    )
    if not vuln:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Vulnerability {cve_id} not found")

    org_id = current_user.organization_id if current_user else 1
    matched_assets = match_organization_assets(db, vuln, org_id)

    detail = VulnerabilityDetailOut.model_validate(vuln)
    detail.org_asset_match_count = len(matched_assets)
    if matched_assets:
        detail.org_remediation_priority = f"Matches {len(matched_assets)} org asset(s): " + ", ".join(a.asset_name for a in matched_assets[:3])
    if vuln.ai_analyses:
        detail.ai_analysis_summary = vuln.ai_analyses[-1].narrative_summary
    elif vuln.risk_score:
        detail.ai_analysis_summary = vuln.risk_score.explanation
    return detail


# =============================================================================
# Threat Intelligence News Feed
# =============================================================================
@router.get("/news", response_model=List[SecurityNewsOut], tags=["Threat Feed"])
def list_news(
    source_id: Optional[int] = Query(None),
    threat_category: Optional[str] = Query(None),
    risk_level: Optional[str] = Query(None),
    timeframe: str = Query("all", pattern="^(all|recent|past_few_days|top_year)$"),
    q: Optional[str] = Query(None),
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    query = db.query(SecurityNews).options(joinedload(SecurityNews.source))
    now = datetime.now(timezone.utc)
    if timeframe == "recent":
        query = query.filter(SecurityNews.published_at >= now - timedelta(hours=48))
    elif timeframe == "past_few_days":
        query = query.filter(SecurityNews.published_at >= now - timedelta(days=14))
    elif timeframe == "top_year":
        year_start = datetime(now.year, 1, 1, tzinfo=timezone.utc)
        query = query.filter(
            SecurityNews.risk_level.in_(["critical", "high"]),
            (SecurityNews.published_at >= year_start) | (SecurityNews.published_at.is_(None)),
        )

    if source_id:
        query = query.filter(SecurityNews.source_id == source_id)
    if threat_category:
        query = query.filter(SecurityNews.threat_category == threat_category)
    if risk_level:
        query = query.filter(SecurityNews.risk_level == risk_level)
    if q:
        like_q = f"%{q.strip()}%"
        query = query.filter((SecurityNews.title.ilike(like_q)) | (SecurityNews.raw_summary.ilike(like_q)))

    items = query.order_by(SecurityNews.published_at.desc(), SecurityNews.ingested_at.desc()).limit(limit).all()
    out: List[SecurityNewsOut] = []
    for item in items:
        dto = SecurityNewsOut.model_validate(item)
        dto.source_name = item.source.name if item.source else "Unknown"
        out.append(dto)
    return out


# =============================================================================
# Risk Scoring Configuration
# =============================================================================
@router.get("/risk/weights", response_model=ScoringWeightsConfig, tags=["Risk Scoring"])
def get_scoring_weights():
    return _CURRENT_WEIGHTS


@router.put("/risk/weights", response_model=ScoringWeightsConfig, tags=["Risk Scoring"])
def update_scoring_weights(
    weights: ScoringWeightsConfig,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role("analyst")),
):
    global _CURRENT_WEIGHTS
    _CURRENT_WEIGHTS = weights
    updated_count = recalculate_all_ranks(db, weights=weights)
    _log_event(
        db,
        "scoring",
        f"Scoring weights updated by {current_user.email}; recalculated {updated_count} CVEs.",
        actor=current_user.email,
    )
    return _CURRENT_WEIGHTS


# =============================================================================
# AI Intelligence Analyst
# =============================================================================
@router.post("/analyst/query", response_model=AnalystQueryResponse, tags=["AI Analyst"])
def query_ai_analyst(payload: AnalystQueryRequest, db: Session = Depends(get_db)):
    vulns: List[Vulnerability] = []
    if payload.cve_ids:
        norm_ids = [c.strip().upper() for c in payload.cve_ids]
        vulns = (
            db.query(Vulnerability)
            .options(
                joinedload(Vulnerability.risk_score),
                joinedload(Vulnerability.references),
                joinedload(Vulnerability.risk_history),
            )
            .filter(Vulnerability.cve_id.in_(norm_ids))
            .all()
        )
    elif payload.mode == "emerging_patterns":
        vulns = (
            db.query(Vulnerability)
            .options(joinedload(Vulnerability.risk_score), joinedload(Vulnerability.references))
            .order_by(Vulnerability.last_intelligence_update.desc())
            .limit(5)
            .all()
        )
    return answer_analyst_query(payload, vulns)


# =============================================================================
# Organization Assets (Asset-Aware Prioritization)
# =============================================================================
@router.get("/assets", response_model=List[AssetOut], tags=["Assets"])
def list_assets(
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_optional_user),
):
    org_id = current_user.organization_id if current_user and current_user.organization_id else 1
    assets = db.query(OrganizationAsset).filter(OrganizationAsset.organization_id == org_id).all()
    vulns = db.query(Vulnerability).options(joinedload(Vulnerability.affected_products)).all()

    out: List[AssetOut] = []
    for asset in assets:
        dto = AssetOut.model_validate(asset)
        av = asset.vendor.lower().strip()
        ap = asset.product.lower().strip()
        dto.matched_cve_count = sum(
            1
            for v in vulns
            if any(
                (av in p.vendor.lower() or p.vendor.lower() in av)
                and (ap in p.product.lower() or p.product.lower() in ap)
                for p in v.affected_products
            )
        )
        out.append(dto)
    return out


@router.post("/assets", response_model=AssetOut, status_code=status.HTTP_201_CREATED, tags=["Assets"])
def create_asset(
    payload: AssetCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role("analyst")),
):
    org_id = current_user.organization_id or 1
    asset = OrganizationAsset(organization_id=org_id, **payload.model_dump())
    db.add(asset)
    db.commit()
    db.refresh(asset)
    _log_event(db, "asset", f"Added organization asset {asset.asset_name} ({asset.vendor} {asset.product})", actor=current_user.email)
    return AssetOut.model_validate(asset)


@router.delete("/assets/{asset_id}", status_code=status.HTTP_204_NO_CONTENT, tags=["Assets"])
def delete_asset(
    asset_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role("analyst")),
):
    asset = db.query(OrganizationAsset).filter(OrganizationAsset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
    db.delete(asset)
    db.commit()
    _log_event(db, "asset", f"Removed asset ID {asset_id}", actor=current_user.email)


# =============================================================================
# System Monitoring & On-Demand Ingestion
# =============================================================================
@router.get("/system/status", tags=["System"])
def system_status(db: Session = Depends(get_db)) -> Dict[str, Any]:
    sources = db.query(IntelligenceSource).order_by(IntelligenceSource.id.asc()).all()
    logs = (
        db.query(IngestionLog)
        .options(joinedload(IngestionLog.source))
        .order_by(IngestionLog.started_at.desc())
        .limit(20)
        .all()
    )
    events = db.query(SystemEvent).order_by(SystemEvent.created_at.desc()).limit(25).all()

    log_out = []
    for lg in logs:
        dto = IngestionLogOut.model_validate(lg)
        dto.source_name = lg.source.name if lg.source else "Unknown"
        log_out.append(dto.model_dump())

    return {
        "database_connected": True,
        "sources": [IngestionSourceOut.model_validate(s).model_dump() for s in sources],
        "recent_ingestion_logs": log_out,
        "recent_events": [SystemEventOut.model_validate(e).model_dump() for e in events],
    }


def _run_ingestion_job(db: Session, source_slug: Optional[str] = None) -> List[Dict[str, Any]]:
    query = db.query(IntelligenceSource).filter(IntelligenceSource.is_enabled.is_(True))
    if source_slug:
        query = query.filter(IntelligenceSource.slug == source_slug)
    sources = query.all()
    summary = []
    for src in sources:
        if src.slug == "cisa-kev":
            lg = ingest_cisa_kev(db, src, limit=60)
        elif src.slug == "nvd-api":
            lg = ingest_nvd_recent(db, src, days=7, limit=30)
        elif src.slug == "first-epss":
            lg = enrich_epss(db, src)
        else:
            lg = ingest_rss_source(db, src, max_items=15)
        summary.append({"source": src.slug, "status": lg.status, "items_new": lg.items_new, "cves_extracted": lg.cves_extracted})
    return summary


@router.post("/system/ingest", tags=["System"])
def trigger_ingestion(
    source_slug: Optional[str] = Query(None),
    background: bool = Query(False),
    background_tasks: BackgroundTasks = BackgroundTasks(),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role("analyst")),
):
    if background:
        background_tasks.add_task(_run_ingestion_job, db, source_slug)
        return {"status": "queued", "source_slug": source_slug or "all"}

    results = _run_ingestion_job(db, source_slug)
    _log_event(db, "ingestion", f"Manual ingestion triggered by {current_user.email}", actor=current_user.email)
    return {"status": "completed", "results": results}
