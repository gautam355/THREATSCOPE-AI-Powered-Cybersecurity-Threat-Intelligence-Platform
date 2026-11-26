"""Celery application, Beat schedule, and background intelligence tasks."""

from celery import Celery
from celery.schedules import crontab

from app.core.config import get_settings
from app.core.database import db_session
from app.models.models import IntelligenceSource
from app.services.ingestion import enrich_epss, ingest_cisa_kev, ingest_nvd_recent, ingest_rss_source

settings = get_settings()

celery_app = Celery(
    "threatscope",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    beat_schedule={
        "scheduled-threat-intelligence-ingestion": {
            "task": "app.workers.celery_app.run_full_ingestion_cycle",
            "schedule": crontab(minute=f"*/{max(5, settings.INGESTION_INTERVAL_MINUTES)}"),
        },
        "scheduled-epss-enrichment": {
            "task": "app.workers.celery_app.run_epss_enrichment",
            "schedule": crontab(minute=15, hour="*/2"),
        },
    },
)


@celery_app.task(name="app.workers.celery_app.run_full_ingestion_cycle")
def run_full_ingestion_cycle() -> dict:
    """Ingest CISA KEV, NVD recent CVEs, RSS feeds, and enrich with EPSS."""
    results = []
    with db_session() as db:
        sources = db.query(IntelligenceSource).filter(IntelligenceSource.is_enabled.is_(True)).all()
        for src in sources:
            if src.slug == "cisa-kev":
                lg = ingest_cisa_kev(db, src, limit=100)
            elif src.slug == "nvd-api":
                lg = ingest_nvd_recent(db, src, days=7, limit=50)
            elif src.slug == "first-epss":
                lg = enrich_epss(db, src)
            else:
                lg = ingest_rss_source(db, src, max_items=20)
            results.append({"source": src.slug, "status": lg.status, "items_new": lg.items_new})
    return {"completed": len(results), "results": results}


@celery_app.task(name="app.workers.celery_app.run_epss_enrichment")
def run_epss_enrichment() -> dict:
    with db_session() as db:
        src = db.query(IntelligenceSource).filter(IntelligenceSource.slug == "first-epss").first()
        if not src:
            return {"status": "skipped"}
        lg = enrich_epss(db, src)
        return {"status": lg.status, "updated": lg.cves_extracted}
