import React, { useCallback, useEffect, useState } from 'react';
import { Gauge, Search } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../lib/api';
import { severityClass } from '../lib/format';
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

const LEVEL_COLORS = {
  low: '#10b981',
  medium: '#f59e0b',
  high: '#f97316',
  critical: '#f43f5e',
};

export default function RiskPage({ windowMinutes }) {
  const [summary, setSummary] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [lookupIp, setLookupIp] = useState('127.0.0.1');
  const [assessment, setAssessment] = useState(null);

  const load = useCallback(async () => {
    setError('');
    try {
      const res = await api.getRiskSummary(windowMinutes);
      setSummary(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [windowMinutes]);

  useEffect(() => {
    load();
  }, [load]);

  async function handleAssess(e) {
    e.preventDefault();
    setError('');
    try {
      const res = await api.assessRisk(lookupIp.trim(), windowMinutes);
      setAssessment(res);
    } catch (err) {
      setError(err.message);
    }
  }

  if (loading && !summary) return <LoadingState label="Computing risk assessments…" />;

  const distData = summary
    ? Object.entries(summary.request_risk_distribution).map(([key, value]) => ({
        name: key.toUpperCase(),
        key,
        value,
      }))
    : [];

  return (
    <div>
      <SectionHeader
        title="Risk Assessment Engine (0–100)"
        subtitle="Explainable composite risk scoring combining rules, auth failures, behavior & ML"
        actions={<RefreshButton onClick={load} loading={loading} />}
      />

      <ErrorBanner error={error} onRetry={load} />

      {summary && (
        <div className="mb-6 grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <KpiCard
            title="Avg Request Risk"
            value={`${summary.avg_request_risk_score}`}
            subtitle="Scale: 0 (low) to 100 (critical)"
            icon={Gauge}
            tone="cyan"
          />
          <KpiCard
            title="Max Request Risk"
            value={`${summary.max_request_risk_score}`}
            subtitle={`Window: ${windowMinutes} minutes`}
            tone="amber"
          />
          <KpiCard
            title="High Risk (60–79)"
            value={summary.high_risk_requests}
            subtitle="Requests flagged high risk"
            tone="amber"
          />
          <KpiCard
            title="Critical Risk (80–100)"
            value={summary.critical_risk_requests}
            subtitle="Requests flagged critical"
            tone="rose"
          />
        </div>
      )}

      <div className="mb-6 grid grid-cols-1 gap-5 xl:grid-cols-2">
        <div className="soc-card p-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-200">
            Risk Band Distribution (0–29 Low · 30–59 Med · 60–79 High · 80–100 Crit)
          </h3>
          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={distData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e2a42" />
                <XAxis dataKey="name" stroke="#7c8fb2" fontSize={11} />
                <YAxis stroke="#7c8fb2" fontSize={11} allowDecimals={false} />
                <Tooltip contentStyle={CHART_TOOLTIP_STYLE} />
                <Bar dataKey="value" name="Requests" radius={[4, 4, 0, 0]}>
                  {distData.map((entry) => (
                    <Cell key={entry.key} fill={LEVEL_COLORS[entry.key]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-card p-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-200">
            Inspect Single IP Risk Explanation
          </h3>
          <form onSubmit={handleAssess} className="mb-4 flex gap-2">
            <input
              type="text"
              required
              value={lookupIp}
              onChange={(e) => setLookupIp(e.target.value)}
              placeholder="Enter IP address (e.g. 127.0.0.1)"
              className="soc-input flex-1 font-mono text-xs"
            />
            <button type="submit" className="soc-btn-primary">
              <Search className="h-4 w-4" aria-hidden="true" />
              Assess
            </button>
          </form>

          {assessment ? (
            <div className="rounded-lg border border-[#24324d] bg-[#0a1120] p-4">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-sm font-semibold text-white">
                  {assessment.source_ip}
                </span>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-lg font-bold text-white">
                    {assessment.risk_score}/100
                  </span>
                  <Badge className={severityClass(assessment.risk_level)}>
                    {assessment.risk_level}
                  </Badge>
                </div>
              </div>
              <p className="mt-2 text-xs text-slate-300">{assessment.explanation}</p>
              {assessment.factors.length > 0 && (
                <ul className="mt-3 space-y-1.5 border-t border-[#1d2a45] pt-3">
                  {assessment.factors.map((f, i) => (
                    <li key={i} className="flex items-start justify-between gap-3 text-xs">
                      <span className="text-slate-300">
                        <strong className="text-cyan-300">{f.factor}:</strong> {f.detail}
                      </span>
                      <span className="shrink-0 font-mono text-amber-300">+{f.points}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          ) : (
            <EmptyState
              title="Enter an IP to inspect its breakdown"
              description="Returns exact point contributions from rules, auth failures, behavior, and Isolation Forest."
            />
          )}
        </div>
      </div>

      <div className="soc-card p-4">
        <h3 className="mb-3 text-sm font-semibold text-slate-200">Top Risky Source IPs</h3>
        {(summary?.top_risky_ips || []).length === 0 ? (
          <EmptyState title="No active source IPs in this window" />
        ) : (
          <div className="table-scroll" role="region" aria-label="Top risky source IPs" tabIndex={0}>
            <table className="soc-table">
              <thead>
                <tr>
                  <th>Source IP</th>
                  <th>Risk Score</th>
                  <th>Level</th>
                  <th>Events</th>
                  <th>Auth Failures</th>
                  <th>ML Score</th>
                  <th>Explanation</th>
                </tr>
              </thead>
              <tbody>
                {summary.top_risky_ips.map((item) => (
                  <tr key={item.source_ip}>
                    <td className="font-mono text-xs">{item.source_ip}</td>
                    <td className="font-mono font-semibold text-white">{item.risk_score}</td>
                    <td>
                      <Badge className={severityClass(item.risk_level)}>{item.risk_level}</Badge>
                    </td>
                    <td className="font-mono text-xs">{item.recent_event_count}</td>
                    <td className="font-mono text-xs">{item.failed_auth_attempts}</td>
                    <td className="font-mono text-xs">
                      {item.latest_anomaly_score !== null && item.latest_anomaly_score !== undefined
                        ? item.latest_anomaly_score.toFixed(3)
                        : '—'}
                    </td>
                    <td className="max-w-[320px] text-xs text-slate-300">{item.explanation}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
