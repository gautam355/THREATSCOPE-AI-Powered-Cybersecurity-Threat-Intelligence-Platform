import React, { useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../lib/api";

export const AnalyticsView: React.FC = () => {
  const [data, setData] = useState<any>(null);

  useEffect(() => {
    api.getAnalytics().then(setData).catch(() => setData(null));
  }, []);

  if (!data) {
    return <div className="p-8 text-zinc-400">Loading historical intelligence analytics...</div>;
  }

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#0D0E12] border border-zinc-800 rounded-md p-5">
          <h3 className="text-base font-semibold text-zinc-100 mb-1">Dynamic Threat Score vs. Static CVSS (×10)</h3>
          <p className="text-xs text-zinc-400 mb-4">Demonstrates prioritization of actively exploited CVEs over unexploited high-CVSS flaws</p>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.score_vs_cvss}>
                <CartesianGrid strokeDasharray="3 3" stroke="#27272A" />
                <XAxis dataKey="cve_id" tick={{ fill: "#94A3B8", fontSize: 10 }} />
                <YAxis domain={[0, 100]} tick={{ fill: "#94A3B8", fontSize: 11 }} />
                <Tooltip contentStyle={{ backgroundColor: "#060608", borderColor: "#27272A", fontSize: "12px" }} />
                <Legend wrapperStyle={{ fontSize: "12px" }} />
                <Bar dataKey="threat_score" name="Dynamic Threat Score" fill="#38BDF8" radius={[4, 4, 0, 0]} />
                <Bar dataKey="cvss_scaled" name="CVSS × 10" fill="#475569" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-[#0D0E12] border border-zinc-800 rounded-md p-5">
          <h3 className="text-base font-semibold text-zinc-100 mb-1">Discovery, KEV &amp; Exploitation Trends</h3>
          <p className="text-xs text-zinc-400 mb-4">Monthly CVE ingestion, KEV additions, and exploitation activity</p>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={data.discovery_trends}>
                <CartesianGrid strokeDasharray="3 3" stroke="#27272A" />
                <XAxis dataKey="period" tick={{ fill: "#94A3B8", fontSize: 11 }} />
                <YAxis tick={{ fill: "#94A3B8", fontSize: 11 }} />
                <Tooltip contentStyle={{ backgroundColor: "#060608", borderColor: "#27272A", fontSize: "12px" }} />
                <Legend wrapperStyle={{ fontSize: "12px" }} />
                <Line type="monotone" dataKey="cves" name="CVEs" stroke="#3B82F6" strokeWidth={2} />
                <Line type="monotone" dataKey="kev" name="CISA KEV" stroke="#EF4444" strokeWidth={2} />
                <Line type="monotone" dataKey="exploited" name="Exploited" stroke="#F97316" strokeWidth={2} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <div className="bg-[#0D0E12] border border-zinc-800 rounded-md p-5">
        <h3 className="text-base font-semibold text-zinc-100 mb-3">Historical Risk Score Changes</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#060608] text-zinc-400 uppercase border-b border-zinc-800">
              <tr>
                <th className="px-4 py-2.5">Timestamp</th>
                <th className="px-4 py-2.5">CVE ID</th>
                <th className="px-4 py-2.5">Previous</th>
                <th className="px-4 py-2.5">New Score</th>
                <th className="px-4 py-2.5">Category</th>
                <th className="px-4 py-2.5">Reason</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/80">
              {data.score_history.map((h: any) => (
                <tr key={h.id}>
                  <td className="px-4 py-2.5 text-zinc-400">{new Date(h.recorded_at).toLocaleString()}</td>
                  <td className="px-4 py-2.5 font-mono text-sky-400">{h.cve_id}</td>
                  <td className="px-4 py-2.5 text-zinc-400">{h.previous_score ?? "—"}</td>
                  <td className="px-4 py-2.5 font-semibold text-zinc-100">{h.new_score.toFixed(1)}</td>
                  <td className="px-4 py-2.5 text-zinc-200">{h.risk_category}</td>
                  <td className="px-4 py-2.5 text-zinc-300">{h.change_reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
