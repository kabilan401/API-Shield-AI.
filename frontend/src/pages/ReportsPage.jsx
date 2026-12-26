import React, { useCallback, useEffect, useState } from 'react';
import { Download, Printer } from 'lucide-react';
import { api } from '../lib/api';
import { downloadJson, formatTime } from '../lib/format';
import {
  ErrorBanner,
  KpiCard,
  LoadingState,
  RefreshButton,
  SectionHeader,
} from '../components/UI';

export default function ReportsPage({ windowMinutes }) {
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    setError('');
    try {
      const res = await api.getReportsSummary(windowMinutes);
      setReport(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [windowMinutes]);

  useEffect(() => {
    load();
  }, [load]);

  if (loading && !report) return <LoadingState label="Generating live security report…" />;

  return (
    <div>
      <SectionHeader
        title="Security Reports & Analytics"
        subtitle={
          report
            ? `Snapshot generated ${formatTime(report.generated_at)} (${windowMinutes}m window)`
            : 'Executive SOC analytics from PostgreSQL'
        }
        actions={
          <div className="no-print flex flex-wrap items-center gap-2">
            {report && (
              <>
                <button
                  type="button"
                  onClick={() => window.print()}
                  className="soc-btn-secondary"
                >
                  <Printer className="h-4 w-4" aria-hidden="true" />
                  Print / PDF
                </button>
                <button
                  type="button"
                  onClick={() => downloadJson(`apishield-report-${Date.now()}.json`, report)}
                  className="soc-btn-primary"
                >
                  <Download className="h-4 w-4" aria-hidden="true" />
                  Export JSON
                </button>
              </>
            )}
            <RefreshButton onClick={load} loading={loading} />
          </div>
        }
      />

      <ErrorBanner error={error} onRetry={load} />

      {report && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <KpiCard
              title="Total Requests"
              value={report.traffic.total_requests}
              subtitle={`${report.traffic.window_requests} in window · ${report.traffic.error_rate_percent}% errors`}
              tone="cyan"
            />
            <KpiCard
              title="Total Threat Events"
              value={report.threats.total_events}
              subtitle={`${report.threats.window_events} in window`}
              tone="rose"
            />
            <KpiCard
              title="Active Blocked IPs"
              value={report.prevention.active_blocked_ips}
              subtitle={`${report.prevention.blocked_requests} blocked requests`}
              tone="purple"
            />
            <KpiCard
              title="Total Incidents"
              value={report.incidents.total_incidents}
              subtitle={`${report.incidents.by_status.open} open · ${report.incidents.by_status.resolved} resolved`}
              tone="amber"
            />
          </div>

          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            <div className="soc-card p-4">
              <h3 className="mb-3 text-sm font-semibold text-slate-200">Traffic &amp; Inventory</h3>
              <dl className="grid grid-cols-2 gap-3 text-xs">
                <div className="rounded-lg bg-[#0a1120] p-3">
                  <dt className="text-slate-400">Requests / Min</dt>
                  <dd className="mt-1 font-mono text-base font-semibold text-white">
                    {report.traffic.requests_per_minute}
                  </dd>
                </div>
                <div className="rounded-lg bg-[#0a1120] p-3">
                  <dt className="text-slate-400">Avg Latency</dt>
                  <dd className="mt-1 font-mono text-base font-semibold text-white">
                    {report.traffic.avg_response_time_ms} ms
                  </dd>
                </div>
                <div className="rounded-lg bg-[#0a1120] p-3">
                  <dt className="text-slate-400">Documented APIs</dt>
                  <dd className="mt-1 font-mono text-base font-semibold text-emerald-300">
                    {report.inventory.documented_count}
                  </dd>
                </div>
                <div className="rounded-lg bg-[#0a1120] p-3">
                  <dt className="text-slate-400">Undocumented APIs</dt>
                  <dd className="mt-1 font-mono text-base font-semibold text-amber-300">
                    {report.inventory.undocumented_count}
                  </dd>
                </div>
              </dl>
            </div>

            <div className="soc-card p-4">
              <h3 className="mb-3 text-sm font-semibold text-slate-200">
                AI Anomaly &amp; Risk Summary
              </h3>
              <dl className="grid grid-cols-2 gap-3 text-xs">
                <div className="rounded-lg bg-[#0a1120] p-3">
                  <dt className="text-slate-400">Model Engine</dt>
                  <dd className="mt-1 font-mono text-xs font-semibold text-cyan-300">
                    {report.ai_anomaly.backend_engine}
                  </dd>
                </div>
                <div className="rounded-lg bg-[#0a1120] p-3">
                  <dt className="text-slate-400">Anomaly Rate</dt>
                  <dd className="mt-1 font-mono text-base font-semibold text-white">
                    {report.ai_anomaly.prediction_summary.anomaly_rate_percent}%
                  </dd>
                </div>
                <div className="rounded-lg bg-[#0a1120] p-3">
                  <dt className="text-slate-400">Avg Risk Score</dt>
                  <dd className="mt-1 font-mono text-base font-semibold text-amber-300">
                    {report.risk.avg_request_risk_score}/100
                  </dd>
                </div>
                <div className="rounded-lg bg-[#0a1120] p-3">
                  <dt className="text-slate-400">Max Risk Score</dt>
                  <dd className="mt-1 font-mono text-base font-semibold text-rose-300">
                    {report.risk.max_request_risk_score}/100
                  </dd>
                </div>
              </dl>
            </div>
          </div>

          <div className="soc-card p-4">
            <h3 className="mb-3 text-sm font-semibold text-slate-200">Top Endpoints in Window</h3>
            <div className="table-scroll" role="region" aria-label="Top endpoints report" tabIndex={0}>
              <table className="soc-table">
                <thead>
                  <tr>
                    <th>Method</th>
                    <th>Path</th>
                    <th>Requests</th>
                    <th>Errors</th>
                    <th>Avg Latency</th>
                  </tr>
                </thead>
                <tbody>
                  {report.traffic.top_endpoints.map((ep, idx) => (
                    <tr key={`${ep.method}-${ep.path}-${idx}`}>
                      <td className="font-mono text-xs text-cyan-300">{ep.method}</td>
                      <td className="font-mono text-xs">{ep.path}</td>
                      <td className="font-mono text-xs">{ep.request_count}</td>
                      <td className="font-mono text-xs text-amber-300">{ep.error_count}</td>
                      <td className="font-mono text-xs">{ep.avg_response_time_ms} ms</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
