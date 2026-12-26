import React, { useCallback, useEffect, useState } from 'react';
import { Filter } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../lib/api';
import { formatBytes, formatTime, methodClass, severityClass, statusClass } from '../lib/format';
import {
  Badge,
  CHART_TOOLTIP_STYLE,
  EmptyState,
  ErrorBanner,
  LoadingState,
  RefreshButton,
  SectionHeader,
} from '../components/UI';

export default function TrafficPage({ windowMinutes, autoRefresh }) {
  const [logs, setLogs] = useState(null);
  const [summary, setSummary] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [filters, setFilters] = useState({
    source_ip: '',
    method: '',
    path: '',
    status_class: '',
    is_blocked: '',
  });
  const [offset, setOffset] = useState(0);
  const limit = 25;

  const load = useCallback(async () => {
    setError('');
    try {
      const [logsRes, sumRes] = await Promise.all([
        api.getTraffic({
          ...filters,
          limit,
          offset,
        }),
        api.getTrafficSummary(windowMinutes),
      ]);
      setLogs(logsRes);
      setSummary(sumRes);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [filters, offset, windowMinutes]);

  useEffect(() => {
    load();
  }, [load]);

  useEffect(() => {
    if (!autoRefresh) return undefined;
    const id = setInterval(load, 8000);
    return () => clearInterval(id);
  }, [autoRefresh, load]);

  if (loading && !logs) return <LoadingState label="Loading live API traffic…" />;

  const statusData = summary
    ? [
        { name: '2xx', count: summary.status_breakdown.s2xx },
        { name: '3xx', count: summary.status_breakdown.s3xx },
        { name: '4xx', count: summary.status_breakdown.s4xx },
        { name: '5xx', count: summary.status_breakdown.s5xx },
      ]
    : [];

  return (
    <div>
      <SectionHeader
        title="Live API Traffic Monitor"
        subtitle="Real-time HTTP request metadata logged by TrafficMonitoringMiddleware"
        actions={<RefreshButton onClick={load} loading={loading} />}
      />

      <ErrorBanner error={error} onRetry={load} />

      <div className="soc-card mb-5 p-4">
        <div className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
          <Filter className="h-3.5 w-3.5" aria-hidden="true" />
          Filter Traffic
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <input
            type="text"
            placeholder="Source IP (e.g. 127.0.0.1)"
            value={filters.source_ip}
            onChange={(e) => {
              setOffset(0);
              setFilters((f) => ({ ...f, source_ip: e.target.value }));
            }}
            className="soc-input"
          />
          <input
            type="text"
            placeholder="Endpoint path contains…"
            value={filters.path}
            onChange={(e) => {
              setOffset(0);
              setFilters((f) => ({ ...f, path: e.target.value }));
            }}
            className="soc-input"
          />
          <select
            value={filters.method}
            onChange={(e) => {
              setOffset(0);
              setFilters((f) => ({ ...f, method: e.target.value }));
            }}
            className="soc-input"
          >
            <option value="">All Methods</option>
            {['GET', 'POST', 'PATCH', 'PUT', 'DELETE'].map((m) => (
              <option key={m} value={m}>
                {m}
              </option>
            ))}
          </select>
          <select
            value={filters.status_class}
            onChange={(e) => {
              setOffset(0);
              setFilters((f) => ({ ...f, status_class: e.target.value }));
            }}
            className="soc-input"
          >
            <option value="">All Status Codes</option>
            <option value="2xx">2xx Success</option>
            <option value="3xx">3xx Redirect</option>
            <option value="4xx">4xx Client Error</option>
            <option value="5xx">5xx Server Error</option>
          </select>
          <select
            value={filters.is_blocked}
            onChange={(e) => {
              setOffset(0);
              setFilters((f) => ({ ...f, is_blocked: e.target.value }));
            }}
            className="soc-input"
          >
            <option value="">All Requests</option>
            <option value="true">Blocked Only</option>
            <option value="false">Allowed Only</option>
          </select>
        </div>
      </div>

      {summary && (
        <div className="mb-5 grid grid-cols-1 gap-5 lg:grid-cols-2">
          <div className="soc-card p-4">
            <h3 className="mb-3 text-sm font-semibold text-slate-200">
              Response Status Breakdown ({windowMinutes}m)
            </h3>
            <div className="h-44 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={statusData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e2a42" />
                  <XAxis dataKey="name" stroke="#7c8fb2" fontSize={11} />
                  <YAxis stroke="#7c8fb2" fontSize={11} allowDecimals={false} />
                  <Tooltip contentStyle={CHART_TOOLTIP_STYLE} />
                  <Bar dataKey="count" name="Requests" fill="#06b6d4" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="soc-card p-4">
            <h3 className="mb-3 text-sm font-semibold text-slate-200">Top Source IPs</h3>
            {summary.top_source_ips.length === 0 ? (
              <EmptyState title="No active IPs" />
            ) : (
              <div className="table-scroll" role="region" aria-label="Top source IPs" tabIndex={0}>
                <table className="soc-table">
                  <thead>
                    <tr>
                      <th>Source IP</th>
                      <th>Requests</th>
                      <th>Errors</th>
                      <th>Blocked</th>
                    </tr>
                  </thead>
                  <tbody>
                    {summary.top_source_ips.slice(0, 5).map((ip) => (
                      <tr key={ip.source_ip}>
                        <td className="font-mono text-xs">{ip.source_ip}</td>
                        <td className="font-mono">{ip.request_count}</td>
                        <td className="font-mono text-amber-300">{ip.error_count}</td>
                        <td className="font-mono text-rose-300">{ip.blocked_count}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      <div className="soc-card p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-slate-200">
            Request Log ({logs?.total || 0} total)
          </h3>
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <button
              type="button"
              disabled={offset === 0}
              onClick={() => setOffset(Math.max(0, offset - limit))}
              className="soc-btn-secondary py-1 text-xs"
            >
              Prev
            </button>
            <span className="font-mono">
              {offset + 1}–{Math.min(offset + limit, logs?.total || 0)}
            </span>
            <button
              type="button"
              disabled={!logs || offset + limit >= logs.total}
              onClick={() => setOffset(offset + limit)}
              className="soc-btn-secondary py-1 text-xs"
            >
              Next
            </button>
          </div>
        </div>

        {(logs?.items || []).length === 0 ? (
          <EmptyState title="No matching requests" description="Adjust filters or generate API traffic." />
        ) : (
          <div className="table-scroll" role="region" aria-label="API request log" tabIndex={0}>
            <table className="soc-table">
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Source IP</th>
                  <th>Method</th>
                  <th>Endpoint</th>
                  <th>Status</th>
                  <th>Latency</th>
                  <th>Size</th>
                  <th>Risk</th>
                </tr>
              </thead>
              <tbody>
                {logs.items.map((row) => (
                  <tr key={row.id}>
                    <td className="whitespace-nowrap font-mono text-xs text-slate-400">
                      {formatTime(row.timestamp)}
                    </td>
                    <td className="whitespace-nowrap font-mono text-xs">{row.source_ip}</td>
                    <td>
                      <Badge className={methodClass(row.method)}>{row.method}</Badge>
                    </td>
                    <td className="max-w-[260px] truncate font-mono text-xs" title={row.path}>
                      {row.path}
                    </td>
                    <td>
                      <Badge className={statusClass(row.status_code)}>{row.status_code}</Badge>
                    </td>
                    <td className="whitespace-nowrap font-mono text-xs">
                      {row.response_time_ms.toFixed(1)} ms
                    </td>
                    <td className="whitespace-nowrap font-mono text-xs">
                      {formatBytes(row.request_size_bytes)}
                    </td>
                    <td>
                      <Badge className={severityClass(row.risk_level)}>
                        {row.is_blocked ? 'BLOCKED' : `${row.risk_score}`}
                      </Badge>
                    </td>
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
