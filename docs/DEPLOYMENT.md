# ThreatScope Deployment & Operations Guide

## 1. Production Deployment (Docker Compose)

### Prerequisites
- Docker Engine 24+ and Docker Compose v2+
- Minimum 2 vCPU, 4 GB RAM

### Steps
1. Clone the repository and create `.env` from `.env.example`:
   ```bash
   cp .env.example .env
   ```
2. Set strong production values in `.env`:
   - `SECRET_KEY`: 64-character random hex string
   - `POSTGRES_PASSWORD`: strong database password
   - `BOOTSTRAP_ADMIN_PASSWORD`: strong initial admin password
   - `NVD_API_KEY`: (optional, recommended) NIST NVD API key for higher rate limits
   - `LLM_PROVIDER` & `LLM_API_KEY`: (optional) `openai`, `gemini`, or `anthropic`
3. Build and start all services:
   ```bash
   docker compose up --build -d
   ```
4. Verify service health:
   ```bash
   docker compose ps
   curl http://localhost:8000/api/v1/health
   ```

## 2. Services Overview
- `postgres`: PostgreSQL 16 persistent database
- `redis`: Redis 7 message broker and cache
- `backend`: FastAPI application server (Uvicorn)
- `celery_worker`: Background worker for feed ingestion, AI extraction, and risk scoring
- `celery_beat`: Periodic scheduler triggering feed ingestion every `INGESTION_INTERVAL_MINUTES`
- `frontend`: Nginx-served production React + TypeScript SOC Console

## 3. Security Hardening Checklist
- Run containers as non-root users (configured in `backend/Dockerfile` and `frontend/Dockerfile`).
- Restrict `CORS_ORIGINS` to your actual SOC console domain.
- Terminate TLS (HTTPS) at a reverse proxy (Nginx / Traefik / AWS ALB) in front of `frontend` and `backend`.
- Rotate `SECRET_KEY` and `LLM_API_KEY` periodically via environment secret stores.
