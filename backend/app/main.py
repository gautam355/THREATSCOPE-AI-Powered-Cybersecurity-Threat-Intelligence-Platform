"""FastAPI application entry point with security headers, rate limiting, CORS, and DB bootstrap."""

from collections import defaultdict
from contextlib import asynccontextmanager
import time
from typing import Dict, List

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routes import router as api_router
from app.core.config import get_settings
from app.core.database import Base, SessionLocal, engine
from app.core.security import get_client_ip
from app.services.bootstrap import bootstrap_database

settings = get_settings()

# Simple sliding-window in-memory rate limiter per client IP
_RATE_BUCKETS: Dict[str, List[float]] = defaultdict(list)


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        bootstrap_database(db)
    finally:
        db.close()
    yield


app = FastAPI(
    title="ThreatScope — AI-Powered SOC Threat Intelligence Platform",
    version="1.0.0",
    description="Enterprise Cybersecurity News, CVE Correlation, and Dynamic Risk Prioritization API",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def security_and_rate_limit_middleware(request: Request, call_next):
    # Rate limiting (skip health check)
    if request.url.path != "/api/v1/health":
        ip = get_client_ip(request)
        now = time.time()
        window_start = now - 60.0
        timestamps = [t for t in _RATE_BUCKETS[ip] if t > window_start]
        if len(timestamps) >= settings.RATE_LIMIT_PER_MINUTE:
            return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded. Try again shortly."})
        timestamps.append(now)
        _RATE_BUCKETS[ip] = timestamps

    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    return response


app.include_router(api_router)
