import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Ban,
  BrainCircuit,
  FileWarning,
  Gauge,
  Radar,
  ShieldAlert,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../lib/api';
import { formatShortTime, severityClass, incidentStatusClass } from '../lib/format';
import {
  Badge,
  CHART_TOOLTIP_STYLE,
  EmptyState,
  ErrorBanner,
  KpiCard,
  LoadingState,
  RefreshButton,
  SectionHeader,
} from '../components/UI';

const RISK_COLORS = {
  low: '#10b981',
  medium: '#f59e0b',
  high: '#f97316',
  critical: '#f43f5e',
};

export default function OverviewPage({ windowMinutes, autoRefresh, onNavigate }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    setError('');
    try {
      const [traffic, threats, risk, inventory, ai, incidents, blocked] = await Promise.all([
        api.getTrafficSummary(windowMinutes),
        api.getThreatsSummary(windowMinutes),
        api.getRiskSummary(windowMinutes),
        api.getInventory({ limit: 1 }),
        api.getModelStatus(),
        api.getIncidents({ limit: 5 }),
        api.getBlockedIPs({ active_only: true }),
      ]);
      setData({ traffic, threats, risk, inventory, ai, incidents, blocked });
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [windowMinutes]);

  useEffect(() => {
    load();
  }, [load]);

  useEffect(() => {
    if (!autoRefresh) return undefined;
    const id = setInterval(load, 10000);
    return () => clearInterval(id);
  }, [autoRefresh, load]);

  if (loading && !data) return <LoadingState label="Loading live SOC overview…" />;

  const timeline = (data?.traffic?.traffic_timeline || []).map((item) => ({
    label: formatShortTime(item.minute),
    requests: item.requests,
    errors: item.errors,
  }));

  const riskChartData = data?.risk
    ? Object.entries(data.risk.request_risk_distribution).map(([name, value]) => ({
        name: name.toUpperCase(),
        key: name,
        value,
      }))
    : [];

  const ruleChartData = (data?.threats?.by_rule || []).slice(0, 8);

  return (
    <div>
      <SectionHeader
        title="Security Operations Overview"
        subtitle={`Real-time posture over the last ${windowMinutes} minutes from PostgreSQL apishield_db`}
        actions={<RefreshButton onClick={load} loading={loading} />}
      />

      <ErrorBanner error={error} onRetry={load} />

      {data && (
        <>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <KpiCard
              title="Requests (Window)"
              value={data.traffic.window_requests.toLocaleString()}
              subtitle={`${data.traffic.requests_per_minute} req/min · ${data.traffic.unique_source_ips} unique IPs`}
              icon={Activity}
              tone="cyan"
            />
            <KpiCard
              title="Threat Events"
              value={data.threats.window_events.toLocaleString()}
              subtitle={`${data.threats.severity_breakdown.critical} critical · ${data.threats.severity_breakdown.high} high`}
              icon={ShieldAlert}
              tone="rose"
            />
            <KpiCard
              title="Avg Risk Score"
              value={`${data.risk.avg_request_risk_score}/100`}
              subtitle={`Max observed: ${data.risk.max_request_risk_score}/100`}
              icon={Gauge}
              tone="amber"
            />
            <KpiCard
              title="Blocked IPs & Actions"
              value={data.blocked.active_count.toLocaleString()}
              subtitle={`${data.traffic.blocked_requests} blocked requests · ${data.incidents.status_counts.open} open incidents`}
              icon={Ban}
              tone="purple"
            />
          </div>

          <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div className="soc-card flex items-center justify-between p-4">
              <div>
                <p className="text-xs uppercase tracking-wider text-slate-400">API Inventory</p>
                <p className="mt-1 font-mono text-lg font-semibold text-white">
                  {data.inventory.summary.documented_count} doc /{' '}
                  <span className="text-amber-300">
                    {data.inventory.summary.undocumented_count} undoc
                  </span>
                </p>
              </div>
              <Radar className="h-6 w-6 text-cyan-400" aria-hidden="true" />
            </div>
            <div className="soc-card flex items-center justify-between p-4">
              <div>
                <p className="text-xs uppercase tracking-wider text-slate-400">AI Model Status</p>
                <p className="mt-1 font-mono text-lg font-semibold text-white">
                  {data.ai.is_trained ? 'Active' : 'Untrained'}{' '}
                  <span className="text-xs font-normal text-cyan-300">
                    ({data.ai.backend_engine})
                  </span>
                </p>
              </div>
              <BrainCircuit className="h-6 w-6 text-emerald-400" aria-hidden="true" />
            </div>
            <div className="soc-card flex items-center justify-between p-4">
              <div>
                <p className="text-xs uppercase tracking-wider text-slate-400">Error Rate</p>
                <p className="mt-1 font-mono text-lg font-semibold text-white">
                  {data.traffic.error_rate_percent}%{' '}
                  <span className="text-xs font-normal text-slate-400">
                    (avg {data.traffic.avg_response_time_ms} ms)
                  </span>
                </p>
              </div>
              <FileWarning className="h-6 w-6 text-amber-400" aria-hidden="true" />
            </div>
          </div>

          <div className="mt-6 grid grid-cols-1 gap-5 xl:grid-cols-3">
            <div className="soc-card p-4 xl:col-span-2">
              <h3 className="mb-3 text-sm font-semibold text-slate-200">
                API Traffic &amp; Error Timeline
              </h3>
              {timeline.length === 0 ? (
                <EmptyState
                  title="No traffic in this window"
                  description="Send requests to FastAPI endpoints or widen the time window."
                />
              ) : (
                <div className="h-64 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={timeline}>
                      <defs>
                        <linearGradient id="reqGrad" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.35} />
                          <stop offset="95%" stopColor="#06b6d4" stopOpacity={0.02} />
                        </linearGradient>
                        <linearGradient id="errGrad" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.35} />
                          <stop offset="95%" stopColor="#f43f5e" stopOpacity={0.02} />
                        </linearGradient>
                      </defs>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1e2a42" />
                      <XAxis dataKey="label" stroke="#7c8fb2" fontSize={11} />
                      <YAxis stroke="#7c8fb2" fontSize={11} allowDecimals={false} />
                      <Tooltip contentStyle={CHART_TOOLTIP_STYLE} />
                      <Area
                        type="monotone"
                        dataKey="requests"
                        stroke="#06b6d4"
                        fill="url(#reqGrad)"
                        name="Requests"
                      />
                      <Area
                        type="monotone"
                        dataKey="errors"
                        stroke="#f43f5e"
                        fill="url(#errGrad)"
                        name="4xx/5xx Errors"
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>

            <div className="soc-card p-4">
              <h3 className="mb-3 text-sm font-semibold text-slate-200">Request Risk Distribution</h3>
              {riskChartData.every((d) => d.value === 0) ? (
                <EmptyState title="No scored requests" />
              ) : (
                <div className="h-64 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={riskChartData.filter((d) => d.value > 0)}
                        dataKey="value"
                        nameKey="name"
                        cx="50%"
                        cy="50%"
                        innerRadius={52}
                        outerRadius={82}
                        paddingAngle={3}
                      >
                        {riskChartData
                          .filter((d) => d.value > 0)
                          .map((entry) => (
                            <Cell key={entry.key} fill={RISK_COLORS[entry.key]} />
                          ))}
                      </Pie>
                      <Tooltip contentStyle={CHART_TOOLTIP_STYLE} />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              )}
              <div className="mt-2 flex flex-wrap justify-center gap-3 text-xs text-slate-300">
                {riskChartData.map((d) => (
                  <span key={d.key} className="flex items-center gap-1.5">
                    <span
                      className="h-2.5 w-2.5 rounded-full"
                      style={{ backgroundColor: RISK_COLORS[d.key] }}
                    />
                    {d.name}: <strong className="font-mono">{d.value}</strong>
                  </span>
                ))}
              </div>
            </div>
          </div>

          <div className="mt-6 grid grid-cols-1 gap-5 xl:grid-cols-2">
            <div className="soc-card p-4">
              <div className="mb-3 flex items-center justify-between">
                <h3 className="text-sm font-semibold text-slate-200">Detections by OWASP Rule</h3>
                <button
                  type="button"
                  onClick={() => onNavigate('threats')}
                  className="text-xs text-cyan-400 hover:text-cyan-300"
                >
                  View all →
                </button>
              </div>
              {ruleChartData.length === 0 ? (
                <EmptyState
                  title="No threat events in window"
                  description="Trigger safe checks (API3/API7/API8/API9/API10) or wait for monitored traffic."
                />
              ) : (
                <div className="h-60 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={ruleChartData}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1e2a42" />
                      <XAxis dataKey="rule_code" stroke="#7c8fb2" fontSize={11} />
                      <YAxis stroke="#7c8fb2" fontSize={11} allowDecimals={false} />
                      <Tooltip contentStyle={CHART_TOOLTIP_STYLE} />
                      <Bar dataKey="count" name="Events" fill="#f97316" radius={[4, 4, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>

            <div className="soc-card p-4">
              <div className="mb-3 flex items-center justify-between">
                <h3 className="text-sm font-semibold text-slate-200">Recent Security Incidents</h3>
                <button
                  type="button"
                  onClick={() => onNavigate('incidents')}
                  className="text-xs text-cyan-400 hover:text-cyan-300"
                >
                  Manage →
                </button>
              </div>
              {(data.incidents.items || []).length === 0 ? (
                <EmptyState
                  title="No incidents generated yet"
                  description="High-risk detections (score >= threshold) automatically create incidents here."
                />
              ) : (
                <div className="table-scroll" role="region" aria-label="Recent incidents" tabIndex={0}>
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>Incident ID</th>
                        <th>Category</th>
                        <th>Severity</th>
                        <th>Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.incidents.items.map((inc) => (
                        <tr key={inc.id}>
                          <td className="font-mono text-xs text-cyan-300">{inc.incident_uid}</td>
                          <td className="max-w-[200px] truncate text-xs">{inc.threat_category}</td>
                          <td>
                            <Badge className={severityClass(inc.severity)}>{inc.severity}</Badge>
                          </td>
                          <td>
                            <Badge className={incidentStatusClass(inc.status)}>{inc.status}</Badge>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
