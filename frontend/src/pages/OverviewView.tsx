import React from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Bot,
  CheckCircle2,
  Database,
  Flame,
  ShieldAlert,
  TrendingUp,
} from "lucide-react";
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";
import { RiskBadge } from "../components/RiskBadge";
import type { OverviewResponse } from "../types/api";

interface Props {
  data: OverviewResponse | null;
  loading: boolean;
  onSelectCve: (cveId: string) => void;
  onNavigate?: (tab: "risk" | "analyst" | "feed" | "system") => void;
}

export const OverviewView: React.FC<Props> = ({ data, loading, onSelectCve, onNavigate }) => {
  if (loading || !data) {
    return <div className="p-8 text-zinc-400 text-sm">Loading ThreatScope overview...</div>;
  }

  const { metrics, risk_distribution, top_priorities, recent_alerts, feed_health } = data;
  const topThreat = top_priorities[0];

  const kpis = [
    {
      label: "Tracked CVEs",
      sub: "In database",
      value: metrics.total_vulnerabilities,
      icon: Database,
      accent: "text-sky-400",
      border: "border-t-sky-500/50",
    },
    {
      label: "Critical & High",
      sub: "Need fast action",
      value: metrics.critical_risk + metrics.high_risk,
      icon: ShieldAlert,
      accent: "text-red-400",
      border: "border-t-red-500/60",
    },
    {
      label: "Actively Exploited",
      sub: "Real-world attacks",
      value: metrics.actively_exploited,
      icon: Flame,
      accent: "text-orange-400",
      border: "border-t-orange-500/60",
    },
    {
      label: "CISA KEV Listed",
      sub: "Mandated fixes",
      value: metrics.kev_listed,
      icon: AlertTriangle,
      accent: "text-amber-400",
      border: "border-t-amber-500/60",
    },
    {
      label: "New This Week",
      sub: "Last 7 days",
      value: metrics.newly_discovered_7d,
      icon: TrendingUp,
      accent: "text-zinc-300",
      border: "border-t-zinc-500/50",
    },
    {
      label: "Feed Sources",
      sub: "Connected & healthy",
      value: `${metrics.healthy_sources}/${metrics.total_sources}`,
      icon: Activity,
      accent: "text-emerald-400",
      border: "border-t-emerald-500/60",
    },
  ];

  return (
    <div className="space-y-6">
      {/* Plain-English Action Banner */}
      {topThreat && (
        <div className="bg-[#0D0E12] border border-zinc-800 rounded-md p-4 flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1 max-w-2xl">
            <div className="flex items-center gap-2 text-xs font-medium text-red-400">
              <Flame className="w-3.5 h-3.5" />
              <span>Top Priority Right Now</span>
            </div>
            <div className="text-sm font-semibold text-zinc-100">
              <span className="font-mono text-sky-400 mr-2">{topThreat.cve_id}</span>
              {topThreat.title}
            </div>
            <p className="text-xs text-zinc-400">{topThreat.explanation}</p>
          </div>
          <div className="flex items-center gap-2.5">
            {onNavigate && (
              <button
                onClick={() => onNavigate("analyst")}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded bg-[#060608] border border-zinc-700 hover:border-zinc-500 text-xs font-medium text-zinc-200 transition-colors"
              >
                <Bot className="w-3.5 h-3.5 text-sky-400" /> Ask AI Analyst
              </button>
            )}
            <button
              onClick={() => onSelectCve(topThreat.cve_id)}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded bg-zinc-100 hover:bg-white text-zinc-950 text-xs font-semibold transition-colors"
            >
              Inspect Fix <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      )}

      {/* KPI Cards */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3.5">
        {kpis.map((kpi) => {
          const Icon = kpi.icon;
          return (
            <div
              key={kpi.label}
              className={`bg-[#0D0E12] border border-zinc-800 border-t-2 ${kpi.border} rounded-md p-4 hover:border-zinc-700 transition-colors`}
            >
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-medium text-zinc-400">{kpi.label}</span>
                <Icon className={`w-4 h-4 ${kpi.accent}`} />
              </div>
              <div className="text-2xl font-bold text-zinc-100 tracking-tight">{kpi.value}</div>
              <div className="text-[11px] text-zinc-500 mt-0.5">{kpi.sub}</div>
            </div>
          );
        })}
      </div>

      {/* Main Grid: Top Priorities + Risk Distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="lg:col-span-2 bg-[#0D0E12] border border-zinc-800 rounded-md p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">What to Patch First</h2>
              <p className="text-xs text-zinc-500">
                Ranked by real-world exploitation &amp; KEV status rather than static CVSS alone
              </p>
            </div>
            {onNavigate && (
              <button
                onClick={() => onNavigate("risk")}
                className="text-xs text-sky-400 hover:text-sky-300 font-medium inline-flex items-center gap-1"
              >
                View Full Queue <ArrowRight className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          <div className="space-y-2.5">
            {top_priorities.map((item, idx) => (
              <div
                key={item.cve_id}
                onClick={() => onSelectCve(item.cve_id)}
                className="p-3.5 rounded bg-[#060608] border border-zinc-800/90 hover:border-zinc-600 cursor-pointer transition-colors"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                  <div className="flex items-center gap-2.5">
                    <span className="text-xs font-mono text-zinc-500">#{idx + 1}</span>
                    <span className="font-mono text-sm font-semibold text-sky-400">{item.cve_id}</span>
                    <RiskBadge level={item.risk_category} score={item.risk_score} />
                    {item.cisa_kev && (
                      <span className="px-2 py-0.5 text-[10px] font-semibold uppercase rounded bg-red-950/60 text-red-300 border border-red-800/60">
                        CISA KEV
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-3 text-xs text-zinc-400">
                    <span>
                      CVSS <strong className="text-zinc-200">{item.cvss_score ?? "N/A"}</strong>
                    </span>
                    <span>
                      EPSS{" "}
                      <strong className="text-zinc-200">
                        {item.epss_score != null ? `${(item.epss_score * 100).toFixed(0)}%` : "N/A"}
                      </strong>
                    </span>
                  </div>
                </div>

                <p className="text-sm text-zinc-200 font-medium mb-2">{item.title}</p>

                {/* Visual 0-100 Risk Meter */}
                <div className="flex items-center gap-3 mb-1.5">
                  <div className="flex-1 h-1.5 bg-zinc-900 rounded-full overflow-hidden">
                    <div
                      className={`h-full rounded-full ${
                        item.risk_score >= 90
                          ? "bg-red-500"
                          : item.risk_score >= 75
                          ? "bg-orange-500"
                          : item.risk_score >= 50
                          ? "bg-amber-500"
                          : "bg-emerald-500"
                      }`}
                      style={{ width: `${Math.min(100, item.risk_score)}%` }}
                    />
                  </div>
                  <span className="text-[11px] font-mono text-zinc-400 w-14 text-right">
                    {item.risk_score.toFixed(0)}/100
                  </span>
                </div>

                <p className="text-xs text-zinc-400">{item.explanation}</p>
              </div>
            ))}
          </div>
        </div>

        <div className="bg-[#0D0E12] border border-zinc-800 rounded-md p-5 flex flex-col">
          <h2 className="text-sm font-semibold text-zinc-100 mb-0.5">Risk Breakdown</h2>
          <p className="text-xs text-zinc-500 mb-4">Vulnerabilities by priority level</p>
          <div className="h-52 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={risk_distribution} dataKey="value" nameKey="name" innerRadius={52} outerRadius={78} paddingAngle={3}>
                  {risk_distribution.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} stroke="#0D0E12" strokeWidth={2} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{ backgroundColor: "#060608", borderColor: "#27272A", borderRadius: "6px", fontSize: "12px" }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="grid grid-cols-2 gap-2 mt-3">
            {risk_distribution.map((d) => (
              <div key={d.name} className="flex items-center justify-between px-3 py-2 rounded bg-[#060608] border border-zinc-800 text-xs">
                <span className="flex items-center gap-2 text-zinc-300">
                  <span className="w-2 h-2 rounded-sm" style={{ backgroundColor: d.color }} />
                  {d.name}
                </span>
                <span className="font-semibold text-zinc-100">{d.value}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Bottom Grid: Recent Security Alerts + Feed Health */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-[#0D0E12] border border-zinc-800 rounded-md p-5">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold text-zinc-100">Latest &amp; Past Few Days News</h2>
            {onNavigate && (
              <button onClick={() => onNavigate("feed")} className="text-xs text-sky-400 hover:text-sky-300">
                All News
              </button>
            )}
          </div>
          <div className="space-y-2.5">
            {recent_alerts.length === 0 ? (
              <p className="text-xs text-zinc-400">No news alerts ingested yet. Run live ingestion in Feeds &amp; Assets.</p>
            ) : (
              recent_alerts.slice(0, 4).map((a) => (
                <div key={a.id} className="p-3 rounded bg-[#060608] border border-zinc-800 flex items-start justify-between gap-3">
                  <div>
                    <div className="text-sm font-medium text-zinc-200">{a.title}</div>
                    <div className="text-xs text-zinc-500 mt-1">
                      {a.source_name} · <span className="capitalize">{a.threat_category}</span>
                      {a.extracted_cves.length > 0 && (
                        <span className="text-sky-400 font-mono"> · {a.extracted_cves.join(", ")}</span>
                      )}
                    </div>
                  </div>
                  <RiskBadge level={a.risk_level} />
                </div>
              ))
            )}
          </div>
        </div>

        <div className="bg-[#0D0E12] border border-zinc-800 rounded-md p-5">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold text-zinc-100 flex items-center gap-2">
              <Flame className="w-4 h-4 text-orange-400" /> Major Incidents This Year
            </h2>
            {onNavigate && (
              <button onClick={() => onNavigate("feed")} className="text-xs text-sky-400 hover:text-sky-300">
                View All
              </button>
            )}
          </div>
          <div className="space-y-2.5">
            {(data.top_year_news || []).slice(0, 4).map((a) => (
              <div key={a.id} className="p-3 rounded bg-[#060608] border border-zinc-800 flex items-start justify-between gap-3">
                <div>
                  <div className="text-sm font-medium text-zinc-200">{a.title}</div>
                  <div className="text-xs text-zinc-500 mt-1">
                    {a.source_name} · <span className="capitalize">{a.threat_category}</span>
                    {a.extracted_cves.length > 0 && (
                      <span className="text-sky-400 font-mono"> · {a.extracted_cves.join(", ")}</span>
                    )}
                  </div>
                </div>
                <RiskBadge level={a.risk_level} />
              </div>
            ))}
          </div>
        </div>

        <div className="bg-[#0D0E12] border border-zinc-800 rounded-md p-5">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold text-zinc-100">Connected Intelligence Feeds</h2>
            {onNavigate && (
              <button onClick={() => onNavigate("system")} className="text-xs text-sky-400 hover:text-sky-300">
                Manage Feeds
              </button>
            )}
          </div>
          <div className="space-y-2">
            {feed_health.map((src) => (
              <div key={src.id} className="flex items-center justify-between px-3 py-2 rounded bg-[#060608] border border-zinc-800 text-xs">
                <div>
                  <span className="font-medium text-zinc-200">{src.name}</span>
                  <span className="ml-2 text-zinc-500 uppercase text-[10px]">{src.source_type}</span>
                </div>
                <div className="flex items-center gap-2">
                  {src.consecutive_failures === 0 ? (
                    <span className="inline-flex items-center gap-1 text-emerald-400">
                      <CheckCircle2 className="w-3.5 h-3.5" /> Connected
                    </span>
                  ) : (
                    <span className="text-red-400">Errors ({src.consecutive_failures})</span>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
