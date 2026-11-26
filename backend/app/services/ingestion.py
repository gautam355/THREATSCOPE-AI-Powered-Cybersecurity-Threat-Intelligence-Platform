"""Multi-source cybersecurity intelligence ingestion, correlation, and deduplication engine."""

from datetime import datetime, timedelta, timezone
import hashlib
from typing import Any, Dict, List, Optional

import feedparser
import httpx
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import sanitize_untrusted_text
from app.models.models import (
    AffectedProduct,
    AIAnalysis,
    ExploitationEvidence,
    IngestionLog,
    IntelligenceSource,
    SecurityNews,
    SystemEvent,
    Vulnerability,
    VulnerabilityReference,
)
from app.services.ai_engine import analyze_article_intelligence
from app.services.risk_scoring import recalculate_all_ranks, upsert_risk_score

settings = get_settings()

EXPLOIT_SEVERITY_ORDER = {
    "none": 0,
    "theoretical": 1,
    "suspected": 2,
    "reported": 3,
    "confirmed": 4,
}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _parse_dt(val: Optional[str]) -> Optional[datetime]:
    if not val:
        return None
    try:
        cleaned = val.replace("Z", "+00:00")
        return datetime.fromisoformat(cleaned)
    except Exception:
        return None


def get_or_create_vulnerability(
    db: Session,
    cve_id: str,
    title: Optional[str] = None,
    description: Optional[str] = None,
) -> tuple[Vulnerability, bool]:
    """Retrieve existing CVE record or create a new one without duplication."""
    norm_cve = cve_id.strip().upper()
    vuln = db.query(Vulnerability).filter(Vulnerability.cve_id == norm_cve).first()
    if vuln:
        return vuln, False

    vuln = Vulnerability(
        cve_id=norm_cve,
        title=title or f"{norm_cve} Vulnerability",
        description=description or f"Vulnerability intelligence record for {norm_cve}.",
        exploitation_status="none",
        threat_actors=[],
        cwe_ids=[],
        last_intelligence_update=_utcnow(),
    )
    db.add(vuln)
    db.flush()
    return vuln, True


def _add_reference_if_new(
    db: Session,
    vuln_id: int,
    url: str,
    reference_type: str = "advisory",
    title: Optional[str] = None,
    source_id: Optional[int] = None,
    news_id: Optional[int] = None,
    published_at: Optional[datetime] = None,
) -> None:
    if not url:
        return
    exists = (
        db.query(VulnerabilityReference)
        .filter(VulnerabilityReference.vulnerability_id == vuln_id, VulnerabilityReference.url == url[:1000])
        .first()
    )
    if not exists:
        db.add(
            VulnerabilityReference(
                vulnerability_id=vuln_id,
                source_id=source_id,
                news_id=news_id,
                url=url[:1000],
                reference_type=reference_type,
                title=title[:300] if title else None,
                published_at=published_at,
            )
        )


def _add_product_if_new(
    db: Session,
    vuln_id: int,
    vendor: str,
    product: str,
    version_range: Optional[str] = None,
    cpe_uri: Optional[str] = None,
) -> None:
    v_clean = vendor.strip()[:150]
    p_clean = product.strip()[:200]
    if not v_clean or not p_clean:
        return
    exists = (
        db.query(AffectedProduct)
        .filter(
            AffectedProduct.vulnerability_id == vuln_id,
            AffectedProduct.vendor == v_clean,
            AffectedProduct.product == p_clean,
        )
        .first()
    )
    if not exists:
        db.add(
            AffectedProduct(
                vulnerability_id=vuln_id,
                vendor=v_clean,
                product=p_clean,
                version_range=version_range[:200] if version_range else None,
                cpe_uri=cpe_uri[:350] if cpe_uri else None,
            )
        )


def _merge_exploitation_status(vuln: Vulnerability, new_claim: str) -> None:
    """Escalate exploitation status only if new claim is stronger; preserve conflicting evidence separately."""
    curr_rank = EXPLOIT_SEVERITY_ORDER.get(vuln.exploitation_status, 0)
    new_rank = EXPLOIT_SEVERITY_ORDER.get(new_claim, 0)
    if new_rank > curr_rank:
        vuln.exploitation_status = new_claim


def ingest_cisa_kev(db: Session, source: IntelligenceSource, limit: int = 100) -> IngestionLog:
    """Fetch and correlate CISA Known Exploited Vulnerabilities JSON catalog."""
    log = IngestionLog(source_id=source.id, status="running", started_at=_utcnow())
    db.add(log)
    db.flush()

    try:
        with httpx.Client(timeout=settings.HTTP_TIMEOUT_SECONDS) as client:
            resp = client.get(source.url, headers={"User-Agent": "ThreatScope-SOC/1.0"})
            resp.raise_for_status()
            data = resp.json()

        items = data.get("vulnerabilities", [])[:limit]
        log.items_fetched = len(items)
        new_count = 0

        for item in items:
            cve_id = (item.get("cveID") or "").strip().upper()
            if not cve_id.startswith("CVE-"):
                continue

            vuln, created = get_or_create_vulnerability(
                db,
                cve_id=cve_id,
                title=sanitize_untrusted_text(item.get("vulnerabilityName") or cve_id, 480),
                description=sanitize_untrusted_text(item.get("shortDescription") or "", 4000),
            )
            if created:
                new_count += 1

            vuln.cisa_kev = True
            vuln.cisa_kev_date_added = _parse_dt(item.get("dateAdded"))
            vuln.cisa_kev_due_date = _parse_dt(item.get("dueDate"))
            vuln.cisa_ransomware_use = item.get("knownRansomwareCampaignUse")
            _merge_exploitation_status(vuln, "confirmed")
            vuln.last_intelligence_update = _utcnow()

            vendor = item.get("vendorProject") or "Unknown"
            product = item.get("product") or "Unknown"
            _add_product_if_new(db, vuln.id, vendor, product)

            ev_exists = (
                db.query(ExploitationEvidence)
                .filter(
                    ExploitationEvidence.vulnerability_id == vuln.id,
                    ExploitationEvidence.evidence_type == "kev",
                )
                .first()
            )
            if not ev_exists:
                db.add(
                    ExploitationEvidence(
                        vulnerability_id=vuln.id,
                        source_name="CISA KEV",
                        source_url=source.url,
                        evidence_type="kev",
                        exploitation_claim="confirmed",
                        confidence="high",
                        summary=sanitize_untrusted_text(item.get("requiredAction") or "Listed in CISA KEV catalog.", 1000),
                        observed_at=vuln.cisa_kev_date_added,
                    )
                )

            upsert_risk_score(db, vuln, reason="CISA KEV catalog ingestion")

        log.items_new = new_count
        log.cves_extracted = len(items)
        log.status = "success"
        log.completed_at = _utcnow()
        source.last_fetched_at = _utcnow()
        source.last_success_at = _utcnow()
        source.last_error = None
        source.consecutive_failures = 0
        recalculate_all_ranks(db)
        return log
    except Exception as exc:
        log.status = "failed"
        log.error_message = str(exc)[:1000]
        log.completed_at = _utcnow()
        source.last_fetched_at = _utcnow()
        source.last_error = str(exc)[:1000]
        source.consecutive_failures += 1
        db.add(SystemEvent(event_type="ingestion", severity="error", message=f"CISA KEV ingestion failed: {exc}"))
        db.commit()
        return log


def ingest_nvd_recent(db: Session, source: IntelligenceSource, days: int = 7, limit: int = 50) -> IngestionLog:
    """Fetch recent CVEs from NVD API v2 with rate-limit header support."""
    log = IngestionLog(source_id=source.id, status="running", started_at=_utcnow())
    db.add(log)
    db.flush()

    try:
        end_dt = _utcnow()
        start_dt = end_dt - timedelta(days=days)
        params = {
            "lastModStartDate": start_dt.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "lastModEndDate": end_dt.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "resultsPerPage": min(limit, 100),
        }
        headers = {"User-Agent": "ThreatScope-SOC/1.0"}
        if settings.NVD_API_KEY:
            headers["apiKey"] = settings.NVD_API_KEY

        with httpx.Client(timeout=settings.HTTP_TIMEOUT_SECONDS) as client:
            resp = client.get(source.url, params=params, headers=headers)
            resp.raise_for_status()
            data = resp.json()

        vulns_raw = data.get("vulnerabilities", [])
        log.items_fetched = len(vulns_raw)
        new_count = 0

        for entry in vulns_raw:
            cve_obj = entry.get("cve", {})
            cve_id = (cve_obj.get("id") or "").strip().upper()
            if not cve_id.startswith("CVE-"):
                continue

            descs = cve_obj.get("descriptions", [])
            en_desc = next((d.get("value") for d in descs if d.get("lang") == "en"), "")
            clean_desc = sanitize_untrusted_text(en_desc, 4000)

            vuln, created = get_or_create_vulnerability(
                db,
                cve_id=cve_id,
                title=f"{cve_id}: {clean_desc[:120]}" if clean_desc else cve_id,
                description=clean_desc or cve_id,
            )
            if created:
                new_count += 1

            vuln.published_at = _parse_dt(cve_obj.get("published")) or vuln.published_at
            vuln.last_modified_at = _parse_dt(cve_obj.get("lastModified")) or vuln.last_modified_at

            metrics = cve_obj.get("metrics", {})
            cvss_list = metrics.get("cvssMetricV31") or metrics.get("cvssMetricV30") or []
            if cvss_list:
                cvss_data = cvss_list[0].get("cvssData", {})
                vuln.cvss_score = cvss_data.get("baseScore")
                vuln.cvss_vector = cvss_data.get("vectorString")
                vuln.cvss_severity = cvss_data.get("baseSeverity")

            for ref in cve_obj.get("references", [])[:5]:
                tags = ref.get("tags", [])
                ref_type = "exploit" if "Exploit" in tags else ("patch" if "Patch" in tags else "advisory")
                if "Exploit" in tags:
                    vuln.public_exploit_available = True
                if "Patch" in tags:
                    vuln.patch_available = True
                _add_reference_if_new(db, vuln.id, ref.get("url", ""), reference_type=ref_type, source_id=source.id)

            vuln.last_intelligence_update = _utcnow()
            upsert_risk_score(db, vuln, reason="NVD CVE metadata enrichment")

        log.items_new = new_count
        log.cves_extracted = len(vulns_raw)
        log.status = "success"
        log.completed_at = _utcnow()
        source.last_fetched_at = _utcnow()
        source.last_success_at = _utcnow()
        source.last_error = None
        source.consecutive_failures = 0
        recalculate_all_ranks(db)
        return log
    except Exception as exc:
        log.status = "failed"
        log.error_message = str(exc)[:1000]
        log.completed_at = _utcnow()
        source.last_fetched_at = _utcnow()
        source.last_error = str(exc)[:1000]
        source.consecutive_failures += 1
        db.add(SystemEvent(event_type="ingestion", severity="error", message=f"NVD ingestion failed: {exc}"))
        db.commit()
        return log


def enrich_epss(db: Session, source: IntelligenceSource, cve_ids: Optional[List[str]] = None) -> IngestionLog:
    """Enrich tracked vulnerabilities with FIRST EPSS scores and percentiles."""
    log = IngestionLog(source_id=source.id, status="running", started_at=_utcnow())
    db.add(log)
    db.flush()

    try:
        if cve_ids is None:
            vulns = db.query(Vulnerability).order_by(Vulnerability.last_intelligence_update.desc()).limit(100).all()
            cve_ids = [v.cve_id for v in vulns]

        if not cve_ids:
            log.status = "success"
            log.completed_at = _utcnow()
            db.commit()
            return log

        with httpx.Client(timeout=settings.HTTP_TIMEOUT_SECONDS) as client:
            resp = client.get(source.url, params={"cve": ",".join(cve_ids[:100])})
            resp.raise_for_status()
            payload = resp.json()

        records = payload.get("data", [])
        log.items_fetched = len(records)
        now = _utcnow()

        for rec in records:
            cid = (rec.get("cve") or "").upper()
            vuln = db.query(Vulnerability).filter(Vulnerability.cve_id == cid).first()
            if not vuln:
                continue
            vuln.epss_score = float(rec.get("epss", 0.0))
            vuln.epss_percentile = float(rec.get("percentile", 0.0))
            vuln.epss_updated_at = now
            vuln.last_intelligence_update = now
            upsert_risk_score(db, vuln, reason="FIRST EPSS probability update")

        log.cves_extracted = len(records)
        log.status = "success"
        log.completed_at = _utcnow()
        source.last_fetched_at = now
        source.last_success_at = now
        source.last_error = None
        source.consecutive_failures = 0
        recalculate_all_ranks(db)
        return log
    except Exception as exc:
        log.status = "failed"
        log.error_message = str(exc)[:1000]
        log.completed_at = _utcnow()
        source.last_fetched_at = _utcnow()
        source.last_error = str(exc)[:1000]
        source.consecutive_failures += 1
        db.add(SystemEvent(event_type="ingestion", severity="error", message=f"EPSS enrichment failed: {exc}"))
        db.commit()
        return log


def process_news_article(
    db: Session,
    source: IntelligenceSource,
    title: str,
    url: str,
    raw_summary: str,
    published_at: Optional[datetime] = None,
) -> Optional[SecurityNews]:
    """Deduplicate, sanitize, AI-extract, and correlate a single news/advisory item."""
    clean_url = url.strip()[:1000]
    if not clean_url:
        return None

    existing = db.query(SecurityNews).filter(SecurityNews.url == clean_url).first()
    if existing:
        return None

    safe_title = sanitize_untrusted_text(title, 480)
    safe_body = sanitize_untrusted_text(raw_summary, 8000)
    content_hash = hashlib.sha256(f"{safe_title}|{safe_body[:500]}".encode("utf-8")).hexdigest()

    extracted = analyze_article_intelligence(safe_title, safe_body)

    if extracted.exploitation_claim in ("confirmed", "reported") or extracted.threat_category == "zero-day":
        risk_level = "critical"
    elif extracted.cve_ids or extracted.public_exploit_or_poc:
        risk_level = "high"
    elif extracted.threat_actors:
        risk_level = "medium"
    else:
        risk_level = "low"

    news = SecurityNews(
        source_id=source.id,
        title=safe_title,
        url=clean_url,
        content_hash=content_hash,
        raw_summary=safe_body[:2000],
        ai_summary=extracted.summary,
        threat_category=extracted.threat_category,
        risk_level=risk_level,
        extracted_cves=extracted.cve_ids,
        threat_actors=extracted.threat_actors,
        is_general_threat_intel=(len(extracted.cve_ids) == 0),
        published_at=published_at or _utcnow(),
        ingested_at=_utcnow(),
    )
    db.add(news)
    db.flush()

    db.add(
        AIAnalysis(
            news_id=news.id,
            analysis_type="extraction",
            provider=settings.LLM_PROVIDER,
            model_name=settings.LLM_MODEL if settings.LLM_PROVIDER != "heuristic" else "heuristic-v1",
            structured_output=extracted.model_dump(),
            narrative_summary=extracted.summary,
            supporting_sources=[{"title": safe_title, "url": clean_url}],
            confidence=extracted.confidence,
        )
    )

    for cve_id in extracted.cve_ids:
        vuln, _ = get_or_create_vulnerability(
            db,
            cve_id=cve_id,
            title=f"{cve_id} — {safe_title[:120]}",
            description=extracted.summary,
        )
        _add_reference_if_new(
            db,
            vuln.id,
            clean_url,
            reference_type="news",
            title=safe_title,
            source_id=source.id,
            news_id=news.id,
            published_at=news.published_at,
        )
        for prod in extracted.affected_products:
            _add_product_if_new(db, vuln.id, prod.vendor, prod.product, prod.versions)

        if extracted.patch_available:
            vuln.patch_available = True
            if not vuln.patch_details and extracted.patch_details:
                vuln.patch_details = extracted.patch_details
        if extracted.public_exploit_or_poc:
            vuln.public_exploit_available = True
        if extracted.threat_actors:
            merged_actors = list(dict.fromkeys(list(vuln.threat_actors or []) + extracted.threat_actors))
            vuln.threat_actors = merged_actors

        if extracted.exploitation_claim != "none" and extracted.exploitation_evidence_summary:
            _merge_exploitation_status(vuln, extracted.exploitation_claim)
            db.add(
                ExploitationEvidence(
                    vulnerability_id=vuln.id,
                    source_name=source.name,
                    source_url=clean_url,
                    evidence_type="itw_report" if extracted.exploitation_claim in ("confirmed", "reported") else "poc",
                    exploitation_claim=extracted.exploitation_claim,
                    confidence=extracted.confidence,
                    summary=extracted.exploitation_evidence_summary,
                    observed_at=news.published_at,
                )
            )

        vuln.last_intelligence_update = _utcnow()
        upsert_risk_score(db, vuln, reason=f"Correlated intelligence from {source.name}")

    return news


def ingest_rss_source(db: Session, source: IntelligenceSource, max_items: int = 20) -> IngestionLog:
    """Fetch and parse a cybersecurity RSS/Atom feed."""
    log = IngestionLog(source_id=source.id, status="running", started_at=_utcnow())
    db.add(log)
    db.flush()

    try:
        with httpx.Client(timeout=settings.HTTP_TIMEOUT_SECONDS) as client:
            resp = client.get(source.url, headers={"User-Agent": "ThreatScope-SOC/1.0"})
            resp.raise_for_status()
            feed = feedparser.parse(resp.text)

        entries = getattr(feed, "entries", [])[:max_items]
        log.items_fetched = len(entries)
        new_count = 0
        cves_found = 0

        for entry in entries:
            title = getattr(entry, "title", "")
            link = getattr(entry, "link", "")
            summary = getattr(entry, "summary", "") or getattr(entry, "description", "")
            pub_parsed = getattr(entry, "published_parsed", None)
            pub_dt = datetime(*pub_parsed[:6], tzinfo=timezone.utc) if pub_parsed else _utcnow()

            news = process_news_article(db, source, title, link, summary, pub_dt)
            if news:
                new_count += 1
                cves_found += len(news.extracted_cves or [])

        log.items_new = new_count
        log.cves_extracted = cves_found
        log.status = "success"
        log.completed_at = _utcnow()
        source.last_fetched_at = _utcnow()
        source.last_success_at = _utcnow()
        source.last_error = None
        source.consecutive_failures = 0
        recalculate_all_ranks(db)
        return log
    except Exception as exc:
        log.status = "failed"
        log.error_message = str(exc)[:1000]
        log.completed_at = _utcnow()
        source.last_fetched_at = _utcnow()
        source.last_error = str(exc)[:1000]
        source.consecutive_failures += 1
        db.add(SystemEvent(event_type="ingestion", severity="error", message=f"RSS ingestion failed ({source.name}): {exc}"))
        db.commit()
        return log
