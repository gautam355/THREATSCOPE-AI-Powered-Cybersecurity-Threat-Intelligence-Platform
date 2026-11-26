# ThreatScope — AI-Powered Cybersecurity News & CVE Intelligence Platform

ThreatScope is an enterprise-grade Security Operations Center (SOC) threat intelligence and vulnerability prioritization platform. It ingests cybersecurity advisories, NVD CVE records, CISA KEV entries, FIRST EPSS scores, and security news RSS feeds, extracts structured vulnerability intelligence, correlates multi-source evidence, and computes an explainable 0–100 **Dynamic Threat Risk Score** that prioritizes real-world exploitation over static CVSS severity alone.

## Key Capabilities

- **Multi-Source Intelligence Ingestion**: Automated Celery Beat + FastAPI background ingestion from NVD API v2, CISA KEV JSON, FIRST EPSS API, CISA Advisories, The Hacker News, BleepingComputer, and SecurityWeek RSS feeds, with retry/backoff, rate-limit handling, deduplication, and `IngestionLogs`.
- **AI-Powered Vulnerability Extraction & Analyst**: Configurable LLM integration (OpenAI / Gemini / Anthropic + deterministic regex/heuristic fallback) with strict Pydantic JSON validation and prompt-injection isolation (`<untrusted_article>` delimiting, zero code execution).
- **Explainable Risk Prioritization Engine (0–100)**: Configurable weighted scoring across Confirmed Active Exploitation (25%), CISA KEV (20%), EPSS (15%), Public Exploit/PoC (10%), CVSS (10%), Threat Actor Activity (10%), and Asset Exposure Relevance (10%), with confidence levels, evidence attribution, and `RiskScoreHistory`.
- **Asset-Aware Prioritization**: Separates **Global Threat Priority** from **Organization-Specific Remediation Priority** by correlating `OrganizationAssets` against `AffectedProducts`.
- **Enterprise SOC Dashboard**: Dark-themed React + TypeScript + Tailwind + Recharts console with Overview, Threat Intelligence Feed, CVE Explorer, Risk Prioritization Center, AI Intelligence Analyst, Analytics & Historical Trends, and System Monitoring.

## Quick Start (Docker)

```bash
cp .env.example .env
# Edit .env with your secrets (SECRET_KEY, POSTGRES_PASSWORD, optional LLM_API_KEY / NVD_API_KEY)
docker compose up --build -d
```

- Frontend SOC Console: `http://localhost:5173` (or `http://localhost:80` in production compose)
- Backend API & OpenAPI Docs: `http://localhost:8000/docs`

## Local Development (Without Docker)

### Backend
```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate  |  Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
# Uses SQLite by default if DATABASE_URL is not set to PostgreSQL
uvicorn app.main:app --reload --port 8000
```

### Frontend
```bash
cd frontend
npm install
npm run dev
```

### Run Tests
```bash
cd backend
pytest -v
```

## Documentation
- [System Architecture & Risk Model](docs/ARCHITECTURE.md)
- [Deployment & Operations Guide](docs/DEPLOYMENT.md)
