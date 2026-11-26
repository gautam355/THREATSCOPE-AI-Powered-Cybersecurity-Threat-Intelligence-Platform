import React, { useEffect, useState } from "react";
import { Calendar, Clock, ExternalLink, Flame, Newspaper, Search } from "lucide-react";
import { RiskBadge } from "../components/RiskBadge";
import { api } from "../lib/api";
import type { SecurityNewsItem } from "../types/api";

interface Props {
  onSelectCve: (cveId: string) => void;
}

const TIMEFRAMES = [
  { id: "all", label: "All News", icon: Newspaper },
  { id: "recent", label: "Latest / Breaking (48h)", icon: Clock },
  { id: "past_few_days", label: "Past Few Days (14d)", icon: Calendar },
  { id: "top_year", label: "Major Incidents This Year", icon: Flame },
];

export const ThreatFeedView: React.FC<Props> = ({ onSelectCve }) => {
  const [items, setItems] = useState<SecurityNewsItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState("");
  const [riskFilter, setRiskFilter] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("");
  const [timeframe, setTimeframe] = useState("all");

  const loadFeed = async () => {
    setLoading(true);
    try {
      const data = await api.getNews({
        q: search || undefined,
        risk_level: riskFilter || undefined,
        threat_category: categoryFilter || undefined,
        timeframe,
      });
      setItems(data);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadFeed();
  }, [riskFilter, categoryFilter, timeframe]);

  return (
    <div className="space-y-4">
      {/* Timeframe Tabs */}
      <div className="flex flex-wrap gap-2">
        {TIMEFRAMES.map((tf) => {
          const Icon = tf.icon;
          const active = timeframe === tf.id;
          return (
            <button
              key={tf.id}
              onClick={() => setTimeframe(tf.id)}
              className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-md text-xs font-medium border transition-colors ${
                active
                  ? "bg-zinc-100 text-zinc-950 border-zinc-100 font-semibold"
                  : "bg-[#0D0E12] text-zinc-300 border-zinc-800 hover:border-zinc-600"
              }`}
            >
              <Icon className={`w-3.5 h-3.5 ${active ? "text-zinc-950" : tf.id === "top_year" ? "text-orange-400" : "text-sky-400"}`} />
              {tf.label}
            </button>
          );
        })}
      </div>

      {/* Filters */}
      <div className="bg-[#0D0E12] border border-zinc-800 rounded-md p-4 flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-zinc-400 absolute left-3 top-2.5" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && loadFeed()}
            placeholder="Search security advisories, headlines, or CVEs..."
            className="w-full pl-9 pr-3 py-2 bg-[#060608] border border-zinc-700 rounded text-sm text-zinc-100 focus:outline-none focus:border-zinc-600"
          />
        </div>
        <select
          value={riskFilter}
          onChange={(e) => setRiskFilter(e.target.value)}
          className="px-3 py-2 bg-[#060608] border border-zinc-700 rounded text-sm text-zinc-200"
        >
          <option value="">All Risk Levels</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <select
          value={categoryFilter}
          onChange={(e) => setCategoryFilter(e.target.value)}
          className="px-3 py-2 bg-[#060608] border border-zinc-700 rounded text-sm text-zinc-200"
        >
          <option value="">All Categories</option>
          <option value="zero-day">Zero-Day</option>
          <option value="ransomware">Ransomware</option>
          <option value="vulnerability">Vulnerability</option>
          <option value="threat-actor">Threat Actor</option>
          <option value="advisory">Advisory</option>
        </select>
        <button
          onClick={loadFeed}
          className="px-4 py-2 bg-zinc-100 hover:bg-white text-zinc-950 text-sm font-semibold rounded transition-colors"
        >
          Filter
        </button>
      </div>

      {loading ? (
        <div className="p-8 text-zinc-400">Loading threat intelligence feed...</div>
      ) : items.length === 0 ? (
        <div className="bg-[#0D0E12] border border-zinc-800 rounded-md p-8 text-center text-zinc-400">
          No intelligence articles match this timeframe or filter.
        </div>
      ) : (
        <div className="space-y-3">
          {items.map((item) => (
            <div key={item.id} className="bg-[#0D0E12] border border-zinc-800 rounded-md p-5 hover:border-zinc-700 transition-colors">
              <div className="flex flex-wrap items-start justify-between gap-3 mb-2">
                <div>
                  <div className="flex items-center gap-2 text-xs text-zinc-400 mb-1">
                    <Newspaper className="w-3.5 h-3.5 text-sky-400" />
                    <span className="font-medium text-zinc-300">{item.source_name || "Security Feed"}</span>
                    <span>·</span>
                    <span className="uppercase">{item.threat_category}</span>
                    {item.published_at && (
                      <>
                        <span>·</span>
                        <span>{new Date(item.published_at).toLocaleDateString()}</span>
                      </>
                    )}
                  </div>
                  <h3 className="text-base font-semibold text-zinc-100">{item.title}</h3>
                </div>
                <RiskBadge level={item.risk_level} />
              </div>

              <p className="text-sm text-zinc-300 mb-3">{item.ai_summary || item.raw_summary}</p>

              <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-zinc-800/80">
                <div className="flex flex-wrap items-center gap-2">
                  {item.extracted_cves.length > 0 ? (
                    item.extracted_cves.map((cve) => (
                      <button
                        key={cve}
                        onClick={() => onSelectCve(cve)}
                        className="px-2.5 py-0.5 rounded bg-zinc-900 border border-zinc-600/30 text-sky-300 font-mono text-xs hover:bg-zinc-900/20"
                      >
                        {cve}
                      </button>
                    ))
                  ) : (
                    <span className="text-xs text-zinc-500 italic">General Threat Intelligence (no CVE)</span>
                  )}
                  {item.threat_actors.map((actor) => (
                    <span key={actor} className="px-2 py-0.5 rounded bg-purple-500/15 border border-purple-500/30 text-purple-300 text-xs">
                      {actor}
                    </span>
                  ))}
                </div>
                <a
                  href={item.url}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 text-xs text-sky-400 hover:text-sky-300"
                >
                  Source Article <ExternalLink className="w-3.5 h-3.5" />
                </a>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
