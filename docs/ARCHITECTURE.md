# ThreatScope System Architecture

## 1. High-Level Architecture

```mermaid
flowchart TB
    subgraph Sources["External Intelligence Sources"]
        NVD["NVD API v2"]
        KEV["CISA KEV JSON"]
        EPSS["FIRST EPSS API"]
        RSS["Security RSS Feeds\n(THN, BleepingComputer, SecurityWeek, CISA)"]
    end

    subgraph Workers["Background Processing (Celery + Redis)"]
        Beat["Celery Beat Scheduler"]
        Ingest["Ingestion Worker\n(Retry, Rate Limit, Dedup)"]
        AI["AI Extraction & Analysis Engine\n(Prompt-Injection Guard + JSON Schema)"]
        Scorer["Dynamic Risk Scoring Engine\n(0-100 + Evidence + History)"]
    end

    subgraph Storage["Persistence Layer"]
        PG[("PostgreSQL\n14 Normalized Tables")]
        Redis[("Redis\nBroker & Rate-Limit Cache")]
    end

    subgraph API["FastAPI Backend"]
        Auth["JWT Auth & RBAC\n(Admin / Analyst / Viewer)"]
        REST["REST APIs\n(/vulnerabilities, /news, /risk, /analyst, /assets, /system)"]
        Audit["Audit & System Event Logger"]
    end

    subgraph UI["SOC Console (React + TypeScript + Tailwind + Recharts)"]
        Dash["Overview & Risk Center"]
        Expl["CVE Explorer & Threat Feed"]
        Chat["AI Intelligence Analyst"]
        Mon["Analytics & System Monitoring"]
    end

    NVD & KEV & EPSS & RSS --> Ingest
    Beat --> Ingest
    Ingest --> AI
    AI --> Scorer
    Ingest & AI & Scorer --> PG
    Beat & Ingest --> Redis
    PG --> REST
    Auth --> REST
    REST --> Audit
    REST --> UI
```

## 2. Database Entity-Relationship Diagram

```mermaid
erDiagram
    IntelligenceSources ||--o{ SecurityNews : provides
    IntelligenceSources ||--o{ IngestionLogs : tracks
    IntelligenceSources ||--o{ VulnerabilityReferences : attributes
    Vulnerabilities ||--o{ VulnerabilityReferences : has
    Vulnerabilities ||--o{ AffectedProducts : affects
    Vulnerabilities ||--o{ ExploitationEvidence : evidenced_by
    Vulnerabilities ||--o| RiskScores : scored_by
    Vulnerabilities ||--o{ RiskScoreHistory : tracks_history
    Vulnerabilities ||--o{ AIAnalysis : analyzed_by
    SecurityNews ||--o{ VulnerabilityReferences : links_to
    SecurityNews ||--o{ AIAnalysis : summarized_by
    Organizations ||--o{ Users : employs
    Organizations ||--o{ OrganizationAssets : owns
```

## 3. Architectural Limitations, Dependencies & Mitigations

1. **External API Rate Limits & Availability**:
   - *NVD API v2* enforces strict rate limits (5 requests / 30s without an API key, 50 / 30s with key). *Mitigation*: Configurable `NVD_API_KEY`, exponential backoff, and incremental `lastModStartDate` windowing.
   - *RSS Feeds* may change structure or return transient 429/5xx errors. *Mitigation*: Per-source circuit/error tracking in `IngestionLogs` and `IntelligenceSources.consecutive_failures` without blocking other feeds.
2. **Data Quality & Exploitation Ground Truth**:
   - News articles often conflate PoC release with "active exploitation". *Mitigation*: `ExploitationEvidence` explicitly classifies `exploitation_status` into `confirmed`, `reported`, `suspected`, `theoretical`, or `none`, and only authoritative evidence (CISA KEV, vendor-confirmed ITW, or verified telemetry) receives the full 25% confirmed exploitation weight.
   - Double-counting KEV and active exploitation: *Mitigation*: The scoring engine separates *KEV catalog inclusion* (20%) from *independent active exploitation evidence* (25%) and caps correlated signal overlap when KEV is the sole source of exploitation confirmation.
3. **LLM Reliability & Prompt Injection**:
   - Untrusted external articles could contain adversarial prompt-injection instructions. *Mitigation*: Strict system/user message separation, `<untrusted_article>` delimiters, zero tool/code execution during ingestion, strict Pydantic schema validation, and automatic fallback to deterministic regex/heuristic extraction when LLM is unavailable or output fails validation.
4. **Risk Model Calibration**:
   - The 7-factor weighted model is a transparent, configurable prioritization heuristic—not a statistically calibrated probability model. Weights are stored in configuration/API and can be tuned and benchmarked against historical datasets (e.g., `CVE-2017-5638` Equifax Apache Struts).
5. **Security Posture**:
   - External HTML/RSS content is sanitized/stripped of scripts before storage and rendered safely in React (no `dangerouslySetInnerHTML`).
   - Passwords use PBKDF2/bcrypt hashing; JWT tokens are signed; RBAC enforces Admin/Analyst/Viewer permissions; audit logs record mutating actions.
