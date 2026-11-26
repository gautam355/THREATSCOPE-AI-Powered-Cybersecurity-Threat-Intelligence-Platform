import React, { useState } from "react";
import { Bot, ExternalLink, Send } from "lucide-react";
import { api } from "../lib/api";
import type { AnalystResponse } from "../types/api";

export const AiAnalystView: React.FC = () => {
  const [mode, setMode] = useState("explain_cve");
  const [cveInput, setCveInput] = useState("CVE-2024-21412");
  const [advisoryText, setAdvisoryText] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<AnalystResponse | null>(null);
  const [error, setError] = useState("");

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError("");
    try {
      const cveIds = cveInput
        .split(/[,\s]+/)
        .map((s) => s.trim().toUpperCase())
        .filter(Boolean);
      const res = await api.queryAnalyst({
        mode,
        cve_ids: cveIds,
        advisory_text: mode === "summarize_advisory" ? advisoryText : undefined,
      });
      setResult(res);
    } catch (err: any) {
      setError(err.message || "Failed to run AI analysis");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
      <form onSubmit={handleAnalyze} className="bg-[#0D0E12] border border-zinc-800 rounded-md p-5 space-y-4 h-fit">
        <div className="flex items-center gap-2">
          <Bot className="w-5 h-5 text-sky-400" />
          <h2 className="text-base font-semibold text-zinc-100">AI Intelligence Analyst</h2>
        </div>
        <p className="text-xs text-zinc-400">
          Source-grounded vulnerability reasoning, CVE comparison, and advisory extraction.
        </p>

        <div>
          <label className="block text-xs font-medium text-zinc-300 mb-1">Analysis Mode</label>
          <select
            value={mode}
            onChange={(e) => setMode(e.target.value)}
            className="w-full px-3 py-2 bg-[#060608] border border-zinc-700 rounded text-sm text-zinc-100"
          >
            <option value="explain_cve">Explain CVE Priority &amp; Impact</option>
            <option value="compare_cves">Compare Multiple CVEs</option>
            <option value="remediation">Generate Remediation Plan</option>
            <option value="explain_score_change">Explain Risk Score Change</option>
            <option value="emerging_patterns">Identify Emerging Threat Patterns</option>
            <option value="summarize_advisory">Summarize &amp; Extract Security Advisory</option>
          </select>
        </div>

        {mode === "summarize_advisory" ? (
          <div>
            <label className="block text-xs font-medium text-zinc-300 mb-1">Paste Untrusted Advisory / Article Text</label>
            <textarea
              rows={6}
              value={advisoryText}
              onChange={(e) => setAdvisoryText(e.target.value)}
              placeholder="Paste security advisory text here (prompt-injection isolated)..."
              className="w-full px-3 py-2 bg-[#060608] border border-zinc-700 rounded text-sm text-zinc-100"
            />
          </div>
        ) : (
          mode !== "emerging_patterns" && (
            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1">
                {mode === "compare_cves" ? "CVE IDs (comma-separated)" : "CVE Identifier"}
              </label>
              <input
                type="text"
                value={cveInput}
                onChange={(e) => setCveInput(e.target.value)}
                placeholder={mode === "compare_cves" ? "CVE-2024-21412, CVE-2025-99901" : "CVE-2024-3400"}
                className="w-full px-3 py-2 bg-[#060608] border border-zinc-700 rounded text-sm font-mono text-zinc-100"
              />
            </div>
          )
        )}

        <button
          type="submit"
          disabled={loading}
          className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 bg-zinc-100 hover:bg-white text-zinc-950 disabled:opacity-50 text-zinc-950 text-sm font-semibold rounded"
        >
          <Send className="w-4 h-4" />
          {loading ? "Analyzing Intelligence..." : "Run AI Analysis"}
        </button>
        {error && <p className="text-xs text-red-400">{error}</p>}
      </form>

      <div className="lg:col-span-2 bg-[#0D0E12] border border-zinc-800 rounded-md p-6">
        {!result ? (
          <div className="h-full flex flex-col items-center justify-center text-center py-16 text-zinc-400">
            <Bot className="w-10 h-10 text-cyan-500/50 mb-3" />
            <p className="text-sm font-medium text-zinc-300">Select an analysis mode and run a query</p>
            <p className="text-xs text-zinc-500 mt-1 max-w-md">
              Try comparing <span className="font-mono text-sky-400">CVE-2024-21412, CVE-2025-99901</span> to see why an actively exploited CVSS 7.5 flaw outranks an unexploited CVSS 9.8 flaw.
            </p>
          </div>
        ) : (
          <div className="space-y-5">
            <div className="flex items-center justify-between border-b border-zinc-800 pb-3">
              <span className="text-xs font-semibold uppercase tracking-wider text-sky-400">
                Analysis Result ({result.mode.replace(/_/g, " ")})
              </span>
              <span className="text-xs text-zinc-400">
                Provider: <span className="text-zinc-200">{result.provider}</span> · Confidence:{" "}
                <span className="text-zinc-200 uppercase">{result.confidence}</span>
              </span>
            </div>

            <p className="text-sm text-zinc-100 leading-relaxed">{result.answer}</p>

            {result.key_findings.length > 0 && (
              <div>
                <h4 className="text-xs font-semibold uppercase text-zinc-400 mb-2">Key Evidence &amp; Findings</h4>
                <ul className="space-y-1.5">
                  {result.key_findings.map((f, i) => (
                    <li key={i} className="text-xs text-zinc-300 bg-[#060608] border border-zinc-800 rounded px-3 py-2">
                      {f}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {result.recommended_actions.length > 0 && (
              <div>
                <h4 className="text-xs font-semibold uppercase text-emerald-400 mb-2">Recommended SOC Actions</h4>
                <ul className="space-y-1.5">
                  {result.recommended_actions.map((a, i) => (
                    <li key={i} className="text-xs text-emerald-200 bg-emerald-500/10 border border-emerald-500/30 rounded px-3 py-2">
                      {a}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {result.supporting_sources.length > 0 && (
              <div>
                <h4 className="text-xs font-semibold uppercase text-zinc-400 mb-2">Supporting Intelligence Sources</h4>
                <div className="space-y-1.5">
                  {result.supporting_sources.map((src, i) => (
                    <a
                      key={i}
                      href={src.url}
                      target="_blank"
                      rel="noreferrer"
                      className="flex items-center justify-between px-3 py-2 rounded bg-[#060608] border border-zinc-800 text-xs text-sky-400 hover:border-zinc-600/40"
                    >
                      <span>{src.cve_id ? `[${src.cve_id}] ` : ""}{src.title}</span>
                      <ExternalLink className="w-3.5 h-3.5" />
                    </a>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
