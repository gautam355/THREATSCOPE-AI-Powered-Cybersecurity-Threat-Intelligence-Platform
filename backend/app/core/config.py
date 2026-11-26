"""Application configuration loaded from environment variables."""

from functools import lru_cache
from typing import List
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "ThreatScope"
    APP_ENV: str = "development"
    DEBUG: bool = False
    LOG_LEVEL: str = "INFO"

    # Security
    SECRET_KEY: str = "dev-secret-key-change-before-production-deployment-32bytes"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000"
    RATE_LIMIT_PER_MINUTE: int = 120

    # Database (defaults to local SQLite if Postgres URL not provided)
    DATABASE_URL: str = "sqlite:///./threatscope.db"

    # Redis & Celery
    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "redis://localhost:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/1"

    # External Intelligence Feeds
    NVD_API_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    NVD_API_KEY: str = ""
    CISA_KEV_URL: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    FIRST_EPSS_URL: str = "https://api.first.org/data/v1/epss"
    INGESTION_INTERVAL_MINUTES: int = 30
    HTTP_TIMEOUT_SECONDS: int = 20

    # AI / LLM Engine
    LLM_PROVIDER: str = "heuristic"  # heuristic | openai | gemini | anthropic
    LLM_MODEL: str = "gpt-4o-mini"
    LLM_API_KEY: str = ""
    LLM_TIMEOUT_SECONDS: int = 30

    # Bootstrap admin
    BOOTSTRAP_ADMIN_EMAIL: str = "admin@threatscope.local"
    BOOTSTRAP_ADMIN_PASSWORD: str = "ChangeMe!SocAdmin2026"

    # Default configurable Risk Scoring Weights (sum = 100)
    RISK_WEIGHT_CONFIRMED_EXPLOIT: float = Field(default=25.0, ge=0.0, le=100.0)
    RISK_WEIGHT_CISA_KEV: float = Field(default=20.0, ge=0.0, le=100.0)
    RISK_WEIGHT_EPSS: float = Field(default=15.0, ge=0.0, le=100.0)
    RISK_WEIGHT_PUBLIC_POC: float = Field(default=10.0, ge=0.0, le=100.0)
    RISK_WEIGHT_CVSS: float = Field(default=10.0, ge=0.0, le=100.0)
    RISK_WEIGHT_THREAT_ACTOR: float = Field(default=10.0, ge=0.0, le=100.0)
    RISK_WEIGHT_ASSET_EXPOSURE: float = Field(default=10.0, ge=0.0, le=100.0)

    @property
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
