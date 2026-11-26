export type RiskCategory = "Critical" | "High" | "Medium" | "Low";

export interface RiskFactor {
  weight: number;
  signal: number;
  contribution: number;
  evidence: string;
}

export interface RiskScore {
  total_score: number;
  risk_category: RiskCategory;
  confidence_level: string;
  global_priority_rank?: number | null;
  factor_breakdown: Record<string, RiskFactor>;
  explanation: string;
  recommended_action: string;
  missing_signals: string[];
  weights_snapshot: Record<string, number>;
  calculated_at: string;
}

export interface VulnerabilitySummary {
  id: number;
  cve_id: string;
  title: string;
  description: string;
  cvss_score?: number | null;
  cvss_severity?: string | null;
  epss_score?: number | null;
  epss_percentile?: number | null;
  cisa_kev: boolean;
  exploitation_status: string;
  public_exploit_available: boolean;
  patch_available: boolean;
  threat_actors: string[];
  published_at?: string | null;
  last_intelligence_update: string;
  risk_score?: RiskScore | null;
  org_asset_match_count: number;
  org_remediation_priority?: string | null;
}

export interface VulnerabilityDetail extends VulnerabilitySummary {
  cvss_vector?: string | null;
  cisa_kev_date_added?: string | null;
  cisa_kev_due_date?: string | null;
  cisa_ransomware_use?: string | null;
  patch_details?: string | null;
  cwe_ids: string[];
  affected_products: { id: number; vendor: string; product: string; version_range?: string | null }[];
  exploitation_evidence: {
    id: number;
    source_name: string;
    source_url?: string | null;
    evidence_type: string;
    exploitation_claim: string;
    confidence: string;
    summary: string;
    verified_at: string;
  }[];
  references: { id: number; url: string; reference_type: string; title?: string | null }[];
  risk_history: {
    id: number;
    previous_score?: number | null;
    new_score: number;
    risk_category: string;
    change_reason: string;
    recorded_at: string;
  }[];
  ai_analysis_summary?: string | null;
}

export interface SecurityNewsItem {
  id: number;
  source_id: number;
  source_name?: string | null;
  title: string;
  url: string;
  raw_summary: string;
  ai_summary?: string | null;
  threat_category: string;
  risk_level: string;
  extracted_cves: string[];
  threat_actors: string[];
  is_general_threat_intel: boolean;
  published_at?: string | null;
  ingested_at: string;
}

export interface OverviewResponse {
  metrics: {
    total_vulnerabilities: number;
    critical_risk: number;
    high_risk: number;
    medium_risk: number;
    low_risk: number;
    actively_exploited: number;
    kev_listed: number;
    newly_discovered_7d: number;
    total_news_articles: number;
    healthy_sources: number;
    total_sources: number;
  };
  risk_distribution: { name: string; value: number; color: string }[];
  top_priorities: {
    cve_id: string;
    title: string;
    risk_score: number;
    risk_category: RiskCategory;
    cvss_score?: number | null;
    epss_score?: number | null;
    cisa_kev: boolean;
    exploitation_status: string;
    explanation: string;
  }[];
  recent_alerts: {
    id: number;
    title: string;
    source_name: string;
    risk_level: string;
    threat_category: string;
    extracted_cves: string[];
    published_at?: string | null;
  }[];
  top_year_news?: {
    id: number;
    title: string;
    source_name: string;
    risk_level: string;
    threat_category: string;
    extracted_cves: string[];
    published_at?: string | null;
  }[];
  feed_health: IngestionSource[];
}

export interface IngestionSource {
  id: number;
  name: string;
  slug: string;
  source_type: string;
  url: string;
  reliability_tier: string;
  is_enabled: boolean;
  fetch_interval_minutes: number;
  last_fetched_at?: string | null;
  last_success_at?: string | null;
  last_error?: string | null;
  consecutive_failures: number;
}

export interface SystemStatusResponse {
  database_connected: boolean;
  sources: IngestionSource[];
  recent_ingestion_logs: {
    id: number;
    source_name?: string;
    status: string;
    items_fetched: number;
    items_new: number;
    cves_extracted: number;
    error_message?: string | null;
    started_at: string;
  }[];
  recent_events: {
    id: number;
    event_type: string;
    severity: string;
    actor?: string | null;
    message: string;
    created_at: string;
  }[];
}

export interface AnalystResponse {
  mode: string;
  answer: string;
  key_findings: string[];
  recommended_actions: string[];
  supporting_sources: { cve_id?: string; title: string; url: string }[];
  confidence: string;
  provider: string;
}

export interface ScoringWeights {
  confirmed_exploit: number;
  cisa_kev: number;
  epss: number;
  public_poc: number;
  cvss: number;
  threat_actor: number;
  asset_exposure: number;
}

export interface OrganizationAsset {
  id: number;
  asset_name: string;
  asset_type: string;
  vendor: string;
  product: string;
  version?: string | null;
  is_internet_facing: boolean;
  criticality: string;
  matched_cve_count: number;
}

export interface UserProfile {
  id: number;
  email: string;
  full_name: string;
  role: string;
}
