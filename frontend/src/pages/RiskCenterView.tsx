import React, { useEffect, useState } from "react";
import { SlidersHorizontal } from "lucide-react";
import { RiskBadge } from "../components/RiskBadge";
import { api } from "../lib/api";
import type { ScoringWeights, VulnerabilitySummary } from "../types/api";

interface Props {
  onSelectCve: (cveId: string) => void;
  isAuthenticated: boolean;
}

export const RiskCenterView: React.FC<Props> = ({ onSelectCve, isAuthenticated }) => {
  const [vulns, setVulns] = useState<VulnerabilitySummary[]>([]);
  const [weights, setWeights] = useState<ScoringWeights | null>(null);
  const [showWeights, setShowWeights] = useState(false);
  const [saving, setSaving] = useState(false);
  const [statusMsg, setStatusMsg] = useState("");

  const load = async () => {
    const [vData, wData] = await Promise.all([api.getVulnerabilities({ sort_by: "risk_score" }), api.getWeights()]);
    setVulns(vData);
    setWeights(wData);
  };

  useEffect(() => {
    load();
  }, []);

  const handleSaveWeights = async () => {
    if (!weights) return;
    setSaving(true);
    setStatusMsg("");
    try {
      await api.updateWeights(weights);
      setStatusMsg("Weights updated and all CVE risk scores recalculated.");
      await load();
    } catch (err: any) {
      setStatusMsg(err.message || "Sign in as Analyst/Admin to save scoring weights.");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0D0E12] border border-zinc-800 rounded-md p-4">
        <div>
          <h2 className="text-sm font-semibold text-zinc-100">Priority Remediation Queue</h2>
          <p className="text-xs text-zinc-400">
            Click any vulnerability to view full evidence, affected products, and patch instructions.
          </p>
        </div>
        <button
          onClick={() => setShowWeights(!showWeights)}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded bg-[#060608] border border-zinc-700 text-xs font-medium text-zinc-200 hover:border-zinc-500"
        >
          <SlidersHorizontal className="w-3.5 h-3.5 text-sky-400" /> Adjust Risk Weights
        </button>
      </div>

      {/* Clear Score Guide Legend */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-2.5 text-xs">
        <div className="px-3 py-2 rounded bg-[#0D0E12] border border-zinc-800 flex items-center justify-between">
          <span className="text-red-400 font-semibold">90–100 Critical</span>
          <span className="text-zinc-500">Patch in 24–48h</span>
        </div>
        <div className="px-3 py-2 rounded bg-[#0D0E12] border border-zinc-800 flex items-center justify-between">
          <span className="text-orange-400 font-semibold">75–89 High</span>
          <span className="text-zinc-500">Patch in 7 days</span>
        </div>
        <div className="px-3 py-2 rounded bg-[#0D0E12] border border-zinc-800 flex items-center justify-between">
          <span className="text-amber-400 font-semibold">50–74 Medium</span>
          <span className="text-zinc-500">Patch in 30 days</span>
        </div>
        <div className="px-3 py-2 rounded bg-[#0D0E12] border border-zinc-800 flex items-center justify-between">
          <span className="text-emerald-400 font-semibold">0–49 Low</span>
          <span className="text-zinc-500">Routine cycle</span>
        </div>
      </div>

      {showWeights && weights && (
        <div className="bg-[#0D0E12] border border-zinc-700 rounded-md p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-zinc-100">Configurable Risk Model Weights</h3>
            <span className="text-xs text-zinc-400">
              {isAuthenticated ? "Ready to calibrate" : "Sign in first to save changes"}
            </span>
          </div>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
            {(Object.keys(weights) as (keyof ScoringWeights)[]).map((key) => (
              <div key={key} className="bg-[#060608] border border-zinc-800 rounded p-3">
                <label className="block text-xs text-zinc-400 capitalize mb-1">{key.replace(/_/g, " ")}</label>
                <input
                  type="number"
                  min={0}
                  max={100}
                  value={weights[key]}
                  onChange={(e) => setWeights({ ...weights, [key]: Number(e.target.value) })}
                  className="w-full px-2 py-1 bg-[#0D0E12] border border-zinc-700 rounded text-sm text-zinc-100"
                />
              </div>
            ))}
          </div>
          <div className="flex items-center justify-between">
            <span className="text-xs text-sky-300">{statusMsg}</span>
            <button
              disabled={saving}
              onClick={handleSaveWeights}
              className="px-4 py-2 bg-zinc-100 hover:bg-white text-zinc-950 disabled:opacity-50 text-xs font-semibold rounded"
            >
              {saving ? "Recalculating..." : "Apply & Recalculate"}
            </button>
          </div>
        </div>
      )}

      <div className="bg-[#0D0E12] border border-zinc-800 rounded-md overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-[#060608] text-xs uppercase text-zinc-400 border-b border-zinc-800">
              <tr>
                <th className="px-4 py-3">Rank</th>
                <th className="px-4 py-3">CVE ID</th>
                <th className="px-4 py-3">Risk Score</th>
                <th className="px-4 py-3">CVSS</th>
                <th className="px-4 py-3">EPSS</th>
                <th className="px-4 py-3">Exploited?</th>
                <th className="px-4 py-3">KEV</th>
                <th className="px-4 py-3">Why It Matters &amp; Recommended Fix</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/80">
              {vulns.map((v, idx) => (
                <tr
                  key={v.id}
                  onClick={() => onSelectCve(v.cve_id)}
                  className="hover:bg-zinc-900/70 cursor-pointer transition-colors"
                >
                  <td className="px-4 py-3 font-mono text-zinc-500">#{v.risk_score?.global_priority_rank ?? idx + 1}</td>
                  <td className="px-4 py-3 font-mono font-semibold text-sky-400 whitespace-nowrap">{v.cve_id}</td>
                  <td className="px-4 py-3 whitespace-nowrap">
                    {v.risk_score ? <RiskBadge level={v.risk_score.risk_category} score={v.risk_score.total_score} /> : "—"}
                  </td>
                  <td className="px-4 py-3 text-zinc-300">{v.cvss_score ?? "N/A"}</td>
                  <td className="px-4 py-3 text-zinc-300">
                    {v.epss_score != null ? `${(v.epss_score * 100).toFixed(0)}%` : "N/A"}
                  </td>
                  <td className="px-4 py-3 uppercase text-xs font-medium text-orange-400">{v.exploitation_status}</td>
                  <td className="px-4 py-3 text-xs">{v.cisa_kev ? "Yes" : "No"}</td>
                  <td className="px-4 py-3 text-xs text-zinc-300 max-w-md">
                    <div className="line-clamp-2">{v.risk_score?.explanation}</div>
                    <div className="text-emerald-400 mt-0.5 line-clamp-1">{v.risk_score?.recommended_action}</div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
