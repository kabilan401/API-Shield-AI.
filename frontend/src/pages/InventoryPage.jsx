import React, { useCallback, useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { api } from '../lib/api';
import { formatTime, methodClass } from '../lib/format';
import {
  Badge,
  EmptyState,
  ErrorBanner,
  KpiCard,
  LoadingState,
  RefreshButton,
  SectionHeader,
} from '../components/UI';

export default function InventoryPage({ user }) {
  const isAdmin = user?.role === 'admin';
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [error, setError] = useState('');
  const [filters, setFilters] = useState({ is_documented: '', method: '', search: '' });
  const [selected, setSelected] = useState(null);

  const load = useCallback(async () => {
    setError('');
    try {
      const res = await api.getInventory({ ...filters, limit: 100 });
      setData(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [filters]);

  useEffect(() => {
    load();
  }, [load]);

  async function handleSync() {
    setSyncing(true);
    setError('');
    try {
      await api.syncInventory();
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setSyncing(false);
    }
  }

  async function inspectEndpoint(id) {
    setError('');
    try {
      const detail = await api.getEndpointDetail(id);
      setSelected(detail);
    } catch (err) {
      setError(err.message);
    }
  }

  if (loading && !data) return <LoadingState label="Loading API endpoint inventory…" />;

  return (
    <div>
      <SectionHeader
        title="API Endpoint Inventory"
        subtitle="Automatically discovered documented routes, shadow endpoints, and access anomalies"
        actions={
          <>
            {isAdmin && (
              <button
                type="button"
                onClick={handleSync}
                disabled={syncing}
                className="soc-btn-primary"
              >
                <RefreshCw className={`h-4 w-4 ${syncing ? 'animate-spin' : ''}`} />
                {syncing ? 'Syncing…' : 'Sync Routes'}
              </button>
            )}
            <RefreshButton onClick={load} loading={loading} />
          </>
        }
      />

      <ErrorBanner error={error} onRetry={load} />

      {data && (
        <div className="mb-6 grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <KpiCard title="Total Endpoints" value={data.summary.total_endpoints} tone="cyan" />
          <KpiCard title="Documented" value={data.summary.documented_count} tone="emerald" />
          <KpiCard
            title="Undocumented (Shadow)"
            value={data.summary.undocumented_count}
            tone="amber"
          />
          <KpiCard
            title="Unexpected Access"
            value={data.summary.endpoints_with_unexpected_access}
            tone="rose"
          />
        </div>
      )}

      <div className="soc-card mb-5 p-4">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <input
            type="text"
            placeholder="Search path…"
            value={filters.search}
            onChange={(e) => setFilters((f) => ({ ...f, search: e.target.value }))}
            className="soc-input"
          />
          <select
            value={filters.is_documented}
            onChange={(e) => setFilters((f) => ({ ...f, is_documented: e.target.value }))}
            className="soc-input"
          >
            <option value="">All Endpoints</option>
            <option value="true">Documented Only</option>
            <option value="false">Undocumented Only</option>
          </select>
          <select
            value={filters.method}
            onChange={(e) => setFilters((f) => ({ ...f, method: e.target.value }))}
            className="soc-input"
          >
            <option value="">All HTTP Methods</option>
            {['GET', 'POST', 'PATCH', 'PUT', 'DELETE'].map((m) => (
              <option key={m} value={m}>
                {m}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
        <div className="soc-card p-4 xl:col-span-2">
          {(data?.items || []).length === 0 ? (
            <EmptyState title="No endpoints matched your filters" />
          ) : (
            <div className="table-scroll" role="region" aria-label="API inventory" tabIndex={0}>
              <table className="soc-table">
                <thead>
                  <tr>
                    <th>Method</th>
                    <th>Path</th>
                    <th>Status</th>
                    <th>Auth / Role</th>
                    <th>Hits</th>
                    <th>Unexpected</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((ep) => (
                    <tr
                      key={ep.id}
                      onClick={() => inspectEndpoint(ep.id)}
                      className="cursor-pointer"
                    >
                      <td>
                        <Badge className={methodClass(ep.method)}>{ep.method}</Badge>
                      </td>
                      <td className="font-mono text-xs">{ep.path}</td>
                      <td>
                        <Badge
                          className={
                            ep.is_documented
                              ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                              : 'border-amber-500/40 bg-amber-500/20 text-amber-300'
                          }
                        >
                          {ep.is_documented ? 'Documented' : 'Shadow'}
                        </Badge>
                      </td>
                      <td className="font-mono text-xs text-slate-400">
                        {ep.expected_role || (ep.requires_auth ? 'auth' : 'public')}
                      </td>
                      <td className="font-mono text-xs">{ep.request_count}</td>
                      <td className="font-mono text-xs text-rose-300">
                        {ep.unexpected_access_count}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="soc-card p-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-200">Endpoint Telemetry</h3>
          {!selected ? (
            <EmptyState
              title="Select an endpoint row"
              description="Click any endpoint to view latency, error count, status breakdown, and recent calls."
            />
          ) : (
            <div className="space-y-3 text-xs">
              <div className="flex items-center gap-2">
                <Badge className={methodClass(selected.endpoint.method)}>
                  {selected.endpoint.method}
                </Badge>
                <span className="break-all font-mono text-white">{selected.endpoint.path}</span>
              </div>
              <div className="grid grid-cols-2 gap-2 rounded-lg border border-[#1d2a45] bg-[#0a1120] p-3">
                <div>
                  <p className="text-slate-400">Logged Reqs</p>
                  <p className="font-mono text-sm font-semibold text-white">
                    {selected.total_logged_requests}
                  </p>
                </div>
                <div>
                  <p className="text-slate-400">Errors</p>
                  <p className="font-mono text-sm font-semibold text-amber-300">
                    {selected.error_count}
                  </p>
                </div>
                <div>
                  <p className="text-slate-400">Avg Latency</p>
                  <p className="font-mono text-sm font-semibold text-white">
                    {selected.avg_response_time_ms} ms
                  </p>
                </div>
                <div>
                  <p className="text-slate-400">Unique IPs</p>
                  <p className="font-mono text-sm font-semibold text-cyan-300">
                    {selected.unique_source_ips}
                  </p>
                </div>
              </div>
              <div>
                <p className="mb-1.5 font-semibold text-slate-300">Recent Requests</p>
                {selected.recent_requests.length === 0 ? (
                  <p className="text-slate-500">No logged calls yet.</p>
                ) : (
                  <ul className="space-y-1.5">
                    {selected.recent_requests.slice(0, 5).map((req) => (
                      <li
                        key={req.id}
                        className="flex items-center justify-between rounded border border-[#1d2a45] bg-[#0a1120] px-2.5 py-1.5 font-mono"
                      >
                        <span className="text-slate-300">{req.source_ip}</span>
                        <span className="text-cyan-300">{req.status_code}</span>
                        <span className="text-slate-500">{formatTime(req.timestamp)}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
