import React, { useEffect, useState } from 'react';
import {
  Activity,
  Ban,
  BrainCircuit,
  FileBarChart2,
  Gauge,
  LayoutDashboard,
  LogOut,
  Menu,
  Radar,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Siren,
  X,
} from 'lucide-react';
import {
  api,
  clearAuthSession,
  getStoredToken,
  getStoredUser,
  setAuthSession,
  setUnauthorizedHandler,
} from './lib/api';
import LoginPage from './pages/LoginPage';
import OverviewPage from './pages/OverviewPage';
import TrafficPage from './pages/TrafficPage';
import ThreatsPage from './pages/ThreatsPage';
import AIPage from './pages/AIPage';
import RiskPage from './pages/RiskPage';
import InventoryPage from './pages/InventoryPage';
import BlockedIpsPage from './pages/BlockedIpsPage';
import IncidentsPage from './pages/IncidentsPage';
import ReportsPage from './pages/ReportsPage';
import SettingsPage from './pages/SettingsPage';

const NAV_ITEMS = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'traffic', label: 'Live API Traffic', icon: Activity },
  { id: 'threats', label: 'Threat Detection', icon: ShieldAlert },
  { id: 'ai', label: 'AI Anomaly Analysis', icon: BrainCircuit },
  { id: 'risk', label: 'Risk Assessment', icon: Gauge },
  { id: 'inventory', label: 'API Inventory', icon: Radar },
  { id: 'blocked', label: 'Blocked IP Addresses', icon: Ban },
  { id: 'incidents', label: 'Incident Management', icon: Siren },
  { id: 'reports', label: 'Security Reports', icon: FileBarChart2 },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export default function App() {
  const [token, setToken] = useState(getStoredToken);
  const [user, setUser] = useState(getStoredUser);
  const [activeTab, setActiveTab] = useState('overview');
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [windowMinutes, setWindowMinutes] = useState(60);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [health, setHealth] = useState(null);

  const handleLogout = () => {
    clearAuthSession();
    setToken(null);
    setUser(null);
  };

  useEffect(() => {
    setUnauthorizedHandler(handleLogout);
    return () => setUnauthorizedHandler(null);
  }, []);

  useEffect(() => {
    let active = true;
    async function verifyHealth() {
      try {
        const res = await api.health();
        if (active) setHealth(res);
      } catch {
        if (active) setHealth({ status: 'offline', database: 'unreachable' });
      }
    }
    verifyHealth();
    const id = setInterval(verifyHealth, 30000);
    return () => {
      active = false;
      clearInterval(id);
    };
  }, []);

  function handleAuthenticated(accessToken, userProfile) {
    setAuthSession(accessToken, userProfile);
    setToken(accessToken);
    setUser(userProfile);
  }

  if (!token || !user) {
    return <LoginPage onAuthenticated={handleAuthenticated} />;
  }

  const isSocUser = user.role === 'admin' || user.role === 'analyst';

  function renderSection() {
    if (!isSocUser && activeTab !== 'settings') {
      return (
        <div className="soc-card p-8 text-center">
          <ShieldCheck className="mx-auto mb-3 h-10 w-10 text-amber-400" aria-hidden="true" />
          <h2 className="text-lg font-semibold text-white">SOC Access Restricted</h2>
          <p className="mx-auto mt-2 max-w-md text-sm text-slate-400">
            You are signed in as <strong className="text-slate-200">{user.email}</strong> with role{' '}
            <strong className="text-amber-300">{user.role}</strong>. Live monitoring, threats, AI
            analysis, and incident views require an <strong className="text-cyan-300">admin</strong>{' '}
            or <strong className="text-cyan-300">analyst</strong> account.
          </p>
        </div>
      );
    }

    switch (activeTab) {
      case 'overview':
        return (
          <OverviewPage
            windowMinutes={windowMinutes}
            autoRefresh={autoRefresh}
            onNavigate={setActiveTab}
          />
        );
      case 'traffic':
        return <TrafficPage windowMinutes={windowMinutes} autoRefresh={autoRefresh} />;
      case 'threats':
        return <ThreatsPage user={user} />;
      case 'ai':
        return <AIPage user={user} />;
      case 'risk':
        return <RiskPage windowMinutes={windowMinutes} />;
      case 'inventory':
        return <InventoryPage user={user} />;
      case 'blocked':
        return <BlockedIpsPage user={user} />;
      case 'incidents':
        return <IncidentsPage />;
      case 'reports':
        return <ReportsPage windowMinutes={windowMinutes} />;
      case 'settings':
        return <SettingsPage user={user} />;
      default:
        return (
          <OverviewPage
            windowMinutes={windowMinutes}
            autoRefresh={autoRefresh}
            onNavigate={setActiveTab}
          />
        );
    }
  }

  return (
    <div className="flex min-h-screen bg-[#070b14] text-slate-100">
      {/* Mobile backdrop */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/60 lg:hidden"
          onClick={() => setSidebarOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-[#1a253d] bg-[#0a101d] transition-transform lg:static lg:translate-x-0 ${
          sidebarOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex h-16 items-center justify-between border-b border-[#1a253d] px-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-cyan-500/40 bg-cyan-500/10">
              <ShieldCheck className="h-5 w-5 text-cyan-400" aria-hidden="true" />
            </div>
            <div>
              <p className="text-sm font-bold tracking-tight text-white">APIShield AI</p>
              <p className="text-[10px] uppercase tracking-widest text-cyan-400">SOC Console</p>
            </div>
          </div>
          <button
            type="button"
            className="rounded p-1 text-slate-400 hover:text-white lg:hidden"
            onClick={() => setSidebarOpen(false)}
            aria-label="Close navigation"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="flex-1 space-y-1 overflow-y-auto px-3 py-4" aria-label="SOC navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={active ? 'page' : undefined}
                onClick={() => {
                  setActiveTab(item.id);
                  setSidebarOpen(false);
                }}
                className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-left text-sm font-medium transition ${
                  active
                    ? 'border border-cyan-500/30 bg-cyan-500/15 text-cyan-200'
                    : 'border border-transparent text-slate-400 hover:bg-[#121c31] hover:text-slate-100'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="border-t border-[#1a253d] p-4">
          <div className="mb-3 flex items-center justify-between text-xs">
            <div className="min-w-0">
              <p className="truncate font-medium text-slate-200">{user.full_name}</p>
              <p className="truncate text-[11px] text-slate-500">{user.email}</p>
            </div>
            <span className="ml-2 rounded border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[10px] uppercase text-cyan-300">
              {user.role}
            </span>
          </div>
          <button type="button" onClick={handleLogout} className="soc-btn-secondary w-full py-1.5 text-xs">
            <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
            Sign Out
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between gap-3 border-b border-[#1a253d] bg-[#070b14]/95 px-4 backdrop-blur lg:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setSidebarOpen(true)}
              className="rounded-lg border border-[#24324d] bg-[#0f172a] p-2 text-slate-300 lg:hidden"
              aria-label="Open navigation"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="flex items-center gap-2 text-xs">
              <span
                className={`h-2 w-2 rounded-full ${
                  health?.status === 'healthy'
                    ? 'bg-emerald-400'
                    : health?.status === 'degraded'
                    ? 'bg-amber-400'
                    : 'bg-rose-400'
                }`}
              />
              <span className="hidden text-slate-400 sm:inline">Backend:</span>
              <span className="font-mono text-slate-200">
                {health ? `${health.status} / db:${health.database}` : 'checking…'}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2 sm:gap-3">
            <select
              aria-label="Time window"
              value={windowMinutes}
              onChange={(e) => setWindowMinutes(Number(e.target.value))}
              className="soc-input py-1.5 text-xs"
            >
              <option value={15}>Last 15m</option>
              <option value={60}>Last 1h</option>
              <option value={360}>Last 6h</option>
              <option value={1440}>Last 24h</option>
            </select>
            <label className="hidden items-center gap-1.5 text-xs text-slate-300 sm:flex">
              <input
                type="checkbox"
                checked={autoRefresh}
                onChange={(e) => setAutoRefresh(e.target.checked)}
              />
              Live
            </label>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1600px] flex-1 p-4 lg:p-6">{renderSection()}</main>
      </div>
    </div>
  );
}
