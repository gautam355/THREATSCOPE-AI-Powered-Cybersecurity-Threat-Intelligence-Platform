import React, { useEffect, useState } from "react";
import {
  Activity,
  BarChart3,
  Bot,
  Database,
  Flame,
  LayoutDashboard,
  Lock,
  LogOut,
  Newspaper,
  Shield,
} from "lucide-react";
import { api, setToken } from "./lib/api";
import { AiAnalystView } from "./pages/AiAnalystView";
import { AnalyticsView } from "./pages/AnalyticsView";
import { CveExplorerView } from "./pages/CveExplorerView";
import { OverviewView } from "./pages/OverviewView";
import { RiskCenterView } from "./pages/RiskCenterView";
import { SystemMonitoringView } from "./pages/SystemMonitoringView";
import { ThreatFeedView } from "./pages/ThreatFeedView";
import type { OverviewResponse, UserProfile } from "./types/api";

type TabId = "overview" | "feed" | "explorer" | "risk" | "analyst" | "analytics" | "system";

const TAB_DESCRIPTIONS: Record<TabId, string> = {
  overview: "What vulnerabilities matter most right now and why",
  risk: "Vulnerabilities ranked by real-world threat, not just CVSS",
  explorer: "Search CVEs, affected products, patches, and evidence",
  feed: "Latest cybersecurity news and advisories with extracted CVEs",
  analyst: "Ask questions, compare CVEs, or summarize advisories",
  analytics: "Exploitation trends, CVSS vs. threat score, and history",
  system: "Manage organization assets, feeds, and live ingestion",
};

export function App() {
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [selectedCve, setSelectedCve] = useState<string | null>(null);
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [loadingOverview, setLoadingOverview] = useState(true);

  const [user, setUser] = useState<UserProfile | null>(null);
  const [showLogin, setShowLogin] = useState(false);
  const [email, setEmail] = useState("admin@threatscope.local");
  const [password, setPassword] = useState("");
  const [authError, setAuthError] = useState("");

  useEffect(() => {
    api.getOverview().then(setOverview).finally(() => setLoadingOverview(false));
    if (localStorage.getItem("threatscope_token")) {
      api.getMe().then(setUser).catch(() => setToken(null));
    }
  }, []);

  const openCve = (cveId: string | null) => {
    setSelectedCve(cveId);
    if (cveId) setActiveTab("explorer");
  };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError("");
    try {
      const res = await api.login(email, password);
      setToken(res.access_token);
      setUser(res.user);
      setShowLogin(false);
      setPassword("");
    } catch (err: any) {
      setAuthError(err.message || "Authentication failed");
    }
  };

  const handleLogout = () => {
    setToken(null);
    setUser(null);
  };

  const navItems: { id: TabId; label: string; icon: React.FC<any> }[] = [
    { id: "overview", label: "Overview", icon: LayoutDashboard },
    { id: "risk", label: "Priority Queue", icon: Flame },
    { id: "explorer", label: "CVE Explorer", icon: Database },
    { id: "feed", label: "Threat News", icon: Newspaper },
    { id: "analyst", label: "AI Analyst", icon: Bot },
    { id: "analytics", label: "Trends & Charts", icon: BarChart3 },
    { id: "system", label: "Feeds & Assets", icon: Activity },
  ];

  return (
    <div className="min-h-screen bg-[#050507] text-zinc-100 flex">
      {/* Sidebar */}
      <aside className="w-60 bg-[#09090C] border-r border-zinc-800/80 flex flex-col shrink-0">
        <div className="h-16 px-4 border-b border-zinc-800/80 flex items-center gap-3">
          <div className="w-8 h-8 rounded-md bg-zinc-900 border border-zinc-700 flex items-center justify-center">
            <Shield className="w-4 h-4 text-sky-400" />
          </div>
          <div>
            <div className="text-sm font-bold text-zinc-100 tracking-wide">ThreatScope</div>
            <div className="text-[11px] text-zinc-500">Threat Intelligence</div>
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => {
                  setActiveTab(item.id);
                  if (item.id !== "explorer") setSelectedCve(null);
                }}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-md text-[13px] font-medium transition-all ${
                  active
                    ? "bg-zinc-900 text-white border border-zinc-700 shadow-sm"
                    : "text-zinc-400 hover:text-zinc-200 hover:bg-zinc-900/50 border border-transparent"
                }`}
              >
                <Icon className={`w-4 h-4 ${active ? "text-sky-400" : "text-zinc-500"}`} />
                {item.label}
              </button>
            );
          })}
        </nav>

        <div className="p-3 border-t border-zinc-800/80 text-xs">
          {user ? (
            <div className="flex items-center justify-between px-2 py-1.5 rounded-md bg-zinc-900/70 border border-zinc-800">
              <div>
                <div className="font-medium text-zinc-200 truncate max-w-[130px]">{user.full_name}</div>
                <div className="text-[10px] text-sky-400 uppercase font-medium">{user.role}</div>
              </div>
              <button onClick={handleLogout} title="Sign Out" className="p-1.5 text-zinc-500 hover:text-red-400">
                <LogOut className="w-4 h-4" />
              </button>
            </div>
          ) : (
            <button
              onClick={() => setShowLogin(true)}
              className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-md bg-[#0D0E12] border border-zinc-800 text-zinc-300 hover:border-zinc-600 hover:text-white text-xs font-medium transition-colors"
            >
              <Lock className="w-3.5 h-3.5 text-zinc-400" /> Analyst Sign In
            </button>
          )}
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 flex flex-col min-w-0 bg-[#050507]">
        <header className="h-16 border-b border-zinc-800/80 bg-[#09090C]/90 px-6 flex items-center justify-between">
          <div>
            <h1 className="text-sm font-semibold text-zinc-100">
              {navItems.find((n) => n.id === activeTab)?.label}
            </h1>
            <p className="text-xs text-zinc-500">{TAB_DESCRIPTIONS[activeTab]}</p>
          </div>
          <div className="flex items-center gap-2 px-2.5 py-1 rounded-full bg-zinc-900 border border-zinc-800 text-[11px] text-zinc-400">
            <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse" />
            <span>Monitoring Active</span>
          </div>
        </header>

        <div className="flex-1 p-6 overflow-y-auto">
          {activeTab === "overview" && (
            <OverviewView
              data={overview}
              loading={loadingOverview}
              onSelectCve={(id) => openCve(id)}
              onNavigate={(tab) => setActiveTab(tab)}
            />
          )}
          {activeTab === "feed" && <ThreatFeedView onSelectCve={(id) => openCve(id)} />}
          {activeTab === "explorer" && (
            <CveExplorerView selectedCveId={selectedCve} onSelectCve={(id) => setSelectedCve(id)} />
          )}
          {activeTab === "risk" && (
            <RiskCenterView onSelectCve={(id) => openCve(id)} isAuthenticated={!!user} />
          )}
          {activeTab === "analyst" && <AiAnalystView />}
          {activeTab === "analytics" && <AnalyticsView />}
          {activeTab === "system" && <SystemMonitoringView isAuthenticated={!!user} />}
        </div>
      </main>

      {/* Login Modal */}
      {showLogin && (
        <div className="fixed inset-0 bg-black/80 flex items-center justify-center z-50 p-4">
          <form onSubmit={handleLogin} className="bg-[#0D0E12] border border-zinc-800 rounded-md p-6 w-full max-w-sm space-y-4">
            <div>
              <h2 className="text-base font-semibold text-zinc-100">Analyst Sign In</h2>
              <p className="text-xs text-zinc-400 mt-0.5">Sign in to calibrate risk weights, trigger live feeds, or manage assets.</p>
            </div>
            <div>
              <label className="block text-xs text-zinc-400 mb-1">Email</label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full px-3 py-2 bg-[#050507] border border-zinc-800 rounded text-sm text-zinc-100 focus:outline-none focus:border-zinc-600"
              />
            </div>
            <div>
              <label className="block text-xs text-zinc-400 mb-1">Password</label>
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full px-3 py-2 bg-[#050507] border border-zinc-800 rounded text-sm text-zinc-100 focus:outline-none focus:border-zinc-600"
              />
            </div>
            {authError && <p className="text-xs text-red-400">{authError}</p>}
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowLogin(false)}
                className="px-3 py-2 text-xs text-zinc-400 hover:text-zinc-200"
              >
                Cancel
              </button>
              <button type="submit" className="px-4 py-2 bg-zinc-100 hover:bg-white text-zinc-950 text-xs font-semibold rounded">
                Sign In
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}

export default App;
