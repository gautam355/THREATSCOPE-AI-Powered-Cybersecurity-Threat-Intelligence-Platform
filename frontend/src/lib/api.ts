import type {
  AnalystResponse,
  OrganizationAsset,
  OverviewResponse,
  ScoringWeights,
  SecurityNewsItem,
  SystemStatusResponse,
  UserProfile,
  VulnerabilityDetail,
  VulnerabilitySummary,
} from "../types/api";

const API_BASE = import.meta.env.VITE_API_URL || "/api/v1";

function getToken(): string | null {
  return localStorage.getItem("threatscope_token");
}

export function setToken(token: string | null): void {
  if (token) {
    localStorage.setItem("threatscope_token", token);
  } else {
    localStorage.removeItem("threatscope_token");
  }
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getToken();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }

  const res = await fetch(`${API_BASE}${path}`, { ...options, headers });
  if (!res.ok) {
    const errBody = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(errBody.detail || `API Error ${res.status}`);
  }
  if (res.status === 204) {
    return undefined as T;
  }
  return res.json();
}

export const api = {
  getOverview: () => request<OverviewResponse>("/dashboard/overview"),
  getAnalytics: () => request<any>("/dashboard/analytics"),
  getVulnerabilities: (params?: { q?: string; risk_category?: string; cisa_kev?: string; sort_by?: string }) => {
    const qs = new URLSearchParams();
    if (params?.q) qs.set("q", params.q);
    if (params?.risk_category) qs.set("risk_category", params.risk_category);
    if (params?.cisa_kev) qs.set("cisa_kev", params.cisa_kev);
    if (params?.sort_by) qs.set("sort_by", params.sort_by);
    return request<VulnerabilitySummary[]>(`/vulnerabilities?${qs.toString()}`);
  },
  getVulnerabilityDetail: (cveId: string) => request<VulnerabilityDetail>(`/vulnerabilities/${encodeURIComponent(cveId)}`),
  getNews: (params?: { threat_category?: string; risk_level?: string; timeframe?: string; q?: string }) => {
    const qs = new URLSearchParams();
    if (params?.threat_category) qs.set("threat_category", params.threat_category);
    if (params?.risk_level) qs.set("risk_level", params.risk_level);
    if (params?.timeframe) qs.set("timeframe", params.timeframe);
    if (params?.q) qs.set("q", params.q);
    return request<SecurityNewsItem[]>(`/news?${qs.toString()}`);
  },
  queryAnalyst: (payload: { mode: string; cve_ids: string[]; advisory_text?: string; question?: string }) =>
    request<AnalystResponse>("/analyst/query", { method: "POST", body: JSON.stringify(payload) }),
  getWeights: () => request<ScoringWeights>("/risk/weights"),
  updateWeights: (weights: ScoringWeights) =>
    request<ScoringWeights>("/risk/weights", { method: "PUT", body: JSON.stringify(weights) }),
  getAssets: () => request<OrganizationAsset[]>("/assets"),
  createAsset: (payload: Omit<OrganizationAsset, "id" | "matched_cve_count">) =>
    request<OrganizationAsset>("/assets", { method: "POST", body: JSON.stringify(payload) }),
  deleteAsset: (id: number) => request<void>(`/assets/${id}`, { method: "DELETE" }),
  getSystemStatus: () => request<SystemStatusResponse>("/system/status"),
  triggerIngest: (sourceSlug?: string) => {
    const qs = sourceSlug ? `?source_slug=${encodeURIComponent(sourceSlug)}` : "";
    return request<any>(`/system/ingest${qs}`, { method: "POST" });
  },
  login: (email: string, password: string) =>
    request<{ access_token: string; user: UserProfile }>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    }),
  getMe: () => request<UserProfile>("/auth/me"),
};
