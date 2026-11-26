import React, { useEffect, useState } from "react";
import { Plus, RefreshCw, Server, Trash2 } from "lucide-react";
import { api } from "../lib/api";
import type { OrganizationAsset, SystemStatusResponse } from "../types/api";

interface Props {
  isAuthenticated: boolean;
}

export const SystemMonitoringView: React.FC<Props> = ({ isAuthenticated }) => {
  const [status, setStatus] = useState<SystemStatusResponse | null>(null);
  const [assets, setAssets] = useState<OrganizationAsset[]>([]);
  const [ingesting, setIngesting] = useState(false);
  const [msg, setMsg] = useState("");

  const [assetName, setAssetName] = useState("");
  const [vendor, setVendor] = useState("");
  const [product, setProduct] = useState("");
  const [assetType, setAssetType] = useState("software");
  const [internetFacing, setInternetFacing] = useState(true);

  const loadAll = async () => {
    const [s, a] = await Promise.all([api.getSystemStatus(), api.getAssets()]);
    setStatus(s);
    setAssets(a);
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleIngest = async (slug?: string) => {
    setIngesting(true);
    setMsg("");
    try {
      const res = await api.triggerIngest(slug);
      setMsg(`Ingestion completed: ${JSON.stringify(res.results || res.status)}`);
      await loadAll();
    } catch (err: any) {
      setMsg(err.message || "Sign in as Analyst/Admin to trigger live feed ingestion.");
    } finally {
      setIngesting(false);
    }
  };

  const handleAddAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg("");
    try {
      await api.createAsset({
        asset_name: assetName,
        asset_type: assetType,
        vendor,
        product,
        is_internet_facing: internetFacing,
        criticality: "high",
      });
      setAssetName("");
      setVendor("");
      setProduct("");
      await loadAll();
    } catch (err: any) {
      setMsg(err.message || "Sign in as Analyst/Admin to register assets.");
    }
  };

  const handleDeleteAsset = async (id: number) => {
    try {
      await api.deleteAsset(id);
      await loadAll();
    } catch (err: any) {
      setMsg(err.message || "Sign in as Analyst/Admin to remove assets.");
    }
  };

  return (
    <div className="space-y-6">
      <div className="bg-[#0D0E12] border border-zinc-800 rounded-md p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-zinc-100">System Health &amp; Feed Ingestion</h2>
          <p className="text-xs text-zinc-400">
            Database: <span className="text-emerald-400 font-medium">{status?.database_connected ? "Connected" : "Checking..."}</span>
            {msg && <span className="ml-3 text-sky-300">{msg}</span>}
          </p>
        </div>
        <button
          disabled={ingesting}
          onClick={() => handleIngest()}
          className="inline-flex items-center gap-2 px-4 py-2 bg-zinc-100 hover:bg-white text-zinc-950 disabled:opacity-50 text-zinc-950 text-xs font-semibold rounded"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${ingesting ? "animate-spin" : ""}`} />
          {ingesting ? "Ingesting Live Feeds..." : "Run Live Ingestion Cycle"}
        </button>
      </div>

      {/* Sources Table */}
      <div className="bg-[#0D0E12] border border-zinc-800 rounded-md p-5">
        <h3 className="text-sm font-semibold text-zinc-100 mb-3">Configured Intelligence Sources</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-[#060608] text-zinc-400 uppercase border-b border-zinc-800">
              <tr>
                <th className="px-3 py-2">Source</th>
                <th className="px-3 py-2">Type</th>
                <th className="px-3 py-2">Tier</th>
                <th className="px-3 py-2">Last Success</th>
                <th className="px-3 py-2">Failures</th>
                <th className="px-3 py-2">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800/80">
              {status?.sources.map((src) => (
                <tr key={src.id}>
                  <td className="px-3 py-2.5 font-medium text-zinc-200">{src.name}</td>
                  <td className="px-3 py-2.5 uppercase text-zinc-400">{src.source_type}</td>
                  <td className="px-3 py-2.5 text-sky-400">{src.reliability_tier}</td>
                  <td className="px-3 py-2.5 text-zinc-400">
                    {src.last_success_at ? new Date(src.last_success_at).toLocaleString() : "Pending"}
                  </td>
                  <td className="px-3 py-2.5">{src.consecutive_failures}</td>
                  <td className="px-3 py-2.5">
                    <button
                      disabled={ingesting}
                      onClick={() => handleIngest(src.slug)}
                      className="text-sky-400 hover:text-sky-300 underline"
                    >
                      Fetch Now
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Organization Asset Inventory */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#0D0E12] border border-zinc-800 rounded-md p-5">
          <div className="flex items-center gap-2 mb-3">
            <Server className="w-4 h-4 text-sky-400" />
            <h3 className="text-sm font-semibold text-zinc-100">Organization Asset Inventory (Asset-Aware Priority)</h3>
          </div>
          <div className="space-y-2 mb-4">
            {assets.map((a) => (
              <div key={a.id} className="flex items-center justify-between px-3 py-2 rounded bg-[#060608] border border-zinc-800 text-xs">
                <div>
                  <span className="font-semibold text-zinc-200">{a.asset_name}</span>
                  <span className="ml-2 text-zinc-400">({a.vendor} {a.product})</span>
                  {a.is_internet_facing && <span className="ml-2 px-1.5 py-0.5 rounded bg-orange-500/15 text-orange-300">Internet-Facing</span>}
                </div>
                <div className="flex items-center gap-3">
                  <span className="text-sky-400 font-medium">{a.matched_cve_count} CVEs matched</span>
                  {isAuthenticated && (
                    <button onClick={() => handleDeleteAsset(a.id)} className="text-zinc-500 hover:text-red-400">
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>

          <form onSubmit={handleAddAsset} className="grid grid-cols-2 gap-2 pt-3 border-t border-zinc-800">
            <input
              required
              value={assetName}
              onChange={(e) => setAssetName(e.target.value)}
              placeholder="Asset Name (e.g. prod-api-01)"
              className="px-2.5 py-1.5 bg-[#060608] border border-zinc-700 rounded text-xs text-zinc-100"
            />
            <select
              value={assetType}
              onChange={(e) => setAssetType(e.target.value)}
              className="px-2.5 py-1.5 bg-[#060608] border border-zinc-700 rounded text-xs text-zinc-100"
            >
              <option value="software">Software</option>
              <option value="server">Server</option>
              <option value="os">Operating System</option>
              <option value="web_app">Web Application</option>
            </select>
            <input
              required
              value={vendor}
              onChange={(e) => setVendor(e.target.value)}
              placeholder="Vendor (e.g. Apache)"
              className="px-2.5 py-1.5 bg-[#060608] border border-zinc-700 rounded text-xs text-zinc-100"
            />
            <input
              required
              value={product}
              onChange={(e) => setProduct(e.target.value)}
              placeholder="Product (e.g. Struts)"
              className="px-2.5 py-1.5 bg-[#060608] border border-zinc-700 rounded text-xs text-zinc-100"
            />
            <label className="flex items-center gap-2 text-xs text-zinc-300">
              <input type="checkbox" checked={internetFacing} onChange={(e) => setInternetFacing(e.target.checked)} />
              Internet-facing
            </label>
            <button
              type="submit"
              className="inline-flex items-center justify-center gap-1 px-3 py-1.5 bg-zinc-100 hover:bg-white text-zinc-950 text-zinc-950 text-xs font-semibold rounded"
            >
              <Plus className="w-3.5 h-3.5" /> Register Asset
            </button>
          </form>
        </div>

        {/* System Events & Logs */}
        <div className="bg-[#0D0E12] border border-zinc-800 rounded-md p-5">
          <h3 className="text-sm font-semibold text-zinc-100 mb-3">Recent Audit &amp; System Events</h3>
          <div className="space-y-2 max-h-72 overflow-y-auto">
            {status?.recent_events.map((ev) => (
              <div key={ev.id} className="px-3 py-2 rounded bg-[#060608] border border-zinc-800 text-xs">
                <div className="flex items-center justify-between text-zinc-400 mb-0.5">
                  <span className="uppercase font-semibold text-sky-400">{ev.event_type}</span>
                  <span>{new Date(ev.created_at).toLocaleString()}</span>
                </div>
                <p className="text-zinc-200">{ev.message}</p>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
