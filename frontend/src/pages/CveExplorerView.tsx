import React, { useEffect, useState } from "react";
import { ArrowLeft, ExternalLink, Search, ShieldCheck } from "lucide-react";
import { RiskBadge } from "../components/RiskBadge";
import { api } from "../lib/api";
import type { VulnerabilityDetail, VulnerabilitySummary } from "../types/api";

interface Props {
  selectedCveId: string | null;
  onSelectCve: (cveId: string | null) => void;
}

export const CveExplorerView: React.FC<Props> = ({ selectedCveId, onSelectCve }) => {
  const [vulns, setVulns] = useState<VulnerabilitySummary[]>([]);
  const [detail, setDetail] = useState<VulnerabilityDetail | null>(null);
  const [search, setSearch] = useState("");
  const [riskFilter, setRiskFilter] = useState("");
  const [kevOnly, setKevOnly] = useState(false);
  const [loading, setLoading] = useState(true);

  const loadList = async () => {
    setLoading(true);
    try {
      const data = await api.getVulnerabilities({
        q: search || undefined,
        risk_category: riskFilter || undefined,
        cisa_kev: kevOnly ? "true" : undefined,
      });
      setVulns(data);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadList();
  }, [riskFilter, kevOnly]);

  useEffect(() => {
    if (!selectedCveId) {
      setDetail(null);
      return;
    }
    api.getVulnerabilityDetail(selectedCveId).then(setDetail).catch(() => setDetail(null));
  }, [selectedCveId]);

  if (selectedCveId && detail) {
    const rs = detail.risk_score;
    return (
      <div className="space-y-6">
        <button
          onClick={() => onSelectCve(null)}
          className="inline-flex items-center gap-2 text-sm text-sky-400 hover:text-sky-300"
        >
          <ArrowLeft className="w-4 h-4" /> Back to CVE Explorer
        </button>

        <div className="bg-[#0D0E12] border border-zinc-800 rounded-md p-6">
          <div className="flex flex-wrap items-start justify-between gap-4 mb-4">
            <div>
              <div className="flex items-center gap-3 mb-2">
                <h2 className="text-2xl font-bold font-mono text-sky-400">{detail.cve_id}</h2>
                {rs && <RiskBadge level={rs.risk_category} score={rs.total_score} />}
                {detail.cisa_kev && (
                  <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-red-500/15 text-red-300 border border-red-500/40">
                    CISA KEV
                  </span>
                )}
              </div>
              <h3 className="text-lg font-semibold text-zinc-100">{detail.title}</h3>
            </div>
            <div className="grid grid-cols-3 gap-3 text-center">
              <div className="px-4 py-2 rounded bg-[#060608] border border-zinc-800">
                <div className="text-[11px] text-zinc-400">CVSS</div>
                <div className="text-lg font-bold text-zinc-100">{detail.cvss_score ?? "N/A"}</div>
              </div>
              <div className="px-4 py-2 rounded bg-[#060608] border border-zinc-800">
                <div className="text-[11px] text-zinc-400">EPSS</div>
                <div className="text-lg font-bold text-zinc-100">
                  {detail.epss_score != null ? `${(detail.epss_score * 100).toFixed(1)}%` : "N/A"}
                </div>
              </div>
              <div className="px-4 py-2 rounded bg-[#060608] border border-zinc-800">
                <div className="text-[11px] text-zinc-400">Exploitation</div>
                <div className="text-sm font-bold uppercase text-orange-400 mt-1">{detail.exploitation_status}</div>
              </div>
            </div>
          </div>

          <p className="text-sm text-zinc-300 leading-relaxed mb-4">{detail.description}</p>

          {detail.org_remediation_priority && (
            <div className="p-3 rounded bg-zinc-900 border border-zinc-600/30 text-sm text-cyan-200 mb-4 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-sky-400 shrink-0" />
              <span><strong>Organization Asset Match:</strong> {detail.org_remediation_priority}</span>
            </div>
          )}

          {rs && (
            <div className="p-4 rounded bg-[#060608] border border-zinc-800 mb-4">
              <div className="text-xs font-semibold uppercase tracking-wider text-sky-400 mb-1">
                Explainable Threat Assessment (Confidence: {rs.confidence_level})
              </div>
              <p className="text-sm text-zinc-200 mb-2">{rs.explanation}</p>
              <p className="text-xs text-emerald-300">
                <strong>Recommended Remediation:</strong> {rs.recommended_action}
                {detail.patch_details ? ` (${detail.patch_details})` : ""}
              </p>
            </div>
          )}
        </div>

        {/* Factor Breakdown */}
        {rs && (
          <div className="bg-[#0D0E12] border border-zinc-800 rounded-md p-5">
            <h3 className="text-base font-semibold text-zinc-100 mb-3">Risk Score Factor Breakdown</h3>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {Object.entries(rs.factor_breakdown).map(([key, factor]) => (
                <div key={key} className="p-3 rounded bg-[#060608] border border-zinc-800">
                  <div className="flex items-center justify-between text-xs mb-1">
                    <span className="font-medium text-zinc-200 capitalize">{key.replace(/_/g, " ")}</span>
                    <span className="font-mono text-sky-400">
                      {factor.contribution.toFixed(1)} / {factor.weight.toFixed(0)} pts
                    </span>
                  </div>
                  <div className="w-full h-1.5 bg-zinc-800 rounded-full overflow-hidden mb-1.5">
                    <div
                      className="h-full bg-sky-500"
                      style={{ width: `${Math.min(100, factor.signal * 100)}%` }}
                    />
                  </div>
                  <p className="text-xs text-zinc-400">{factor.evidence}</p>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Evidence, Affected Products & References */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="bg-[#0D0E12] border border-zinc-800 rounded-md p-5">
            <h3 className="text-base font-semibold text-zinc-100 mb-3">Exploitation Evidence</h3>
            {detail.exploitation_evidence.length === 0 ? (
              <p className="text-xs text-zinc-400">No active exploitation evidence recorded.</p>
            ) : (
              <div className="space-y-2.5">
                {detail.exploitation_evidence.map((ev) => (
                  <div key={ev.id} className="p-3 rounded bg-[#060608] border border-zinc-800 text-xs">
                    <div className="flex items-center justify-between mb-1">
                      <span className="font-semibold text-zinc-200">{ev.source_name}</span>
                      <span className="uppercase px-2 py-0.5 rounded bg-zinc-800 text-orange-300">
                        {ev.exploitation_claim} ({ev.confidence})
                      </span>
                    </div>
                    <p className="text-zinc-400">{ev.summary}</p>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="bg-[#0D0E12] border border-zinc-800 rounded-md p-5">
            <h3 className="text-base font-semibold text-zinc-100 mb-3">Affected Products &amp; References</h3>
            <div className="flex flex-wrap gap-2 mb-4">
              {detail.affected_products.map((p) => (
                <span key={p.id} className="px-2.5 py-1 rounded bg-[#060608] border border-zinc-700 text-xs text-zinc-200">
                  {p.vendor} {p.product} {p.version_range ? `(${p.version_range})` : ""}
                </span>
              ))}
            </div>
            <div className="space-y-1.5">
              {detail.references.map((ref) => (
                <a
                  key={ref.id}
                  href={ref.url}
                  target="_blank"
                  rel="noreferrer"
                  className="flex items-center justify-between px-3 py-2 rounded bg-[#060608] border border-zinc-800 text-xs text-sky-400 hover:border-zinc-600/40"
                >
                  <span className="truncate pr-2">{ref.title || ref.url}</span>
                  <ExternalLink className="w-3.5 h-3.5 shrink-0" />
                </a>
              ))}
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div className="bg-[#0D0E12] border border-zinc-800 rounded-md p-4 flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-zinc-400 absolute left-3 top-2.5" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && loadList()}
            placeholder="Search CVE-YYYY-NNNN, vendor, or keyword..."
            className="w-full pl-9 pr-3 py-2 bg-[#060608] border border-zinc-700 rounded text-sm text-zinc-100 focus:outline-none focus:border-zinc-600"
          />
        </div>
        <select
          value={riskFilter}
          onChange={(e) => setRiskFilter(e.target.value)}
          className="px-3 py-2 bg-[#060608] border border-zinc-700 rounded text-sm text-zinc-200"
        >
          <option value="">All Risk Categories</option>
          <option value="Critical">Critical (90-100)</option>
          <option value="High">High (75-89)</option>
          <option value="Medium">Medium (50-74)</option>
          <option value="Low">Low (0-49)</option>
        </select>
        <label className="inline-flex items-center gap-2 text-sm text-zinc-300 cursor-pointer px-2">
          <input type="checkbox" checked={kevOnly} onChange={(e) => setKevOnly(e.target.checked)} className="rounded" />
          CISA KEV Only
        </label>
        <button onClick={loadList} className="px-4 py-2 bg-zinc-100 hover:bg-white text-zinc-950 text-zinc-950 text-sm font-semibold rounded">
          Search
        </button>
      </div>

      <div className="bg-[#0D0E12] border border-zinc-800 rounded-md overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-[#060608] text-xs uppercase text-zinc-400 border-b border-zinc-800">
              <tr>
                <th className="px-4 py-3">CVE ID</th>
                <th className="px-4 py-3">Vulnerability</th>
                <th className="px-4 py-3">Threat Score</th>
                <th className="px-4 py-3">CVSS</th>
                <th className="px-4 py-3">EPSS</th>
                <th className="px-4 py-3">Exploitation</th>
                <th className="px-4 py-3">KEV</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/80">
              {loading ? (
                <tr>
                  <td colSpan={7} className="px-4 py-6 text-center text-zinc-400">
                    Loading vulnerabilities...
                  </td>
                </tr>
              ) : (
                vulns.map((v) => (
                  <tr
                    key={v.id}
                    onClick={() => onSelectCve(v.cve_id)}
                    className="hover:bg-zinc-900/70 cursor-pointer transition-colors"
                  >
                    <td className="px-4 py-3 font-mono font-semibold text-sky-400 whitespace-nowrap">{v.cve_id}</td>
                    <td className="px-4 py-3 text-zinc-200 max-w-md truncate">{v.title}</td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      {v.risk_score ? <RiskBadge level={v.risk_score.risk_category} score={v.risk_score.total_score} /> : "—"}
                    </td>
                    <td className="px-4 py-3 text-zinc-300">{v.cvss_score ?? "N/A"}</td>
                    <td className="px-4 py-3 text-zinc-300">
                      {v.epss_score != null ? `${(v.epss_score * 100).toFixed(1)}%` : "N/A"}
                    </td>
                    <td className="px-4 py-3 uppercase text-xs font-medium text-zinc-300">{v.exploitation_status}</td>
                    <td className="px-4 py-3">
                      {v.cisa_kev ? (
                        <span className="px-2 py-0.5 text-xs rounded bg-red-500/15 text-red-300 border border-red-500/30">Yes</span>
                      ) : (
                        <span className="text-xs text-zinc-500">No</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
