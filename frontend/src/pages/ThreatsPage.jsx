import React, { useCallback, useEffect, useState } from 'react';
import { ShieldCheck, ToggleLeft, ToggleRight } from 'lucide-react';
import { api } from '../lib/api';
import { formatTime, severityClass } from '../lib/format';
import {
  Badge,
  EmptyState,
  ErrorBanner,
  LoadingState,
  RefreshButton,
  SectionHeader,
} from '../components/UI';

export default function ThreatsPage({ user }) {
  const isAdmin = user?.role === 'admin';
  const [threats, setThreats] = useState(null);
  const [rules, setRules] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [filters, setFilters] = useState({ rule_code: '', severity: '', search: '' });

  // Safe local validation playground (API7 SSRF & API10 upstream)
  const [ssrfUrl, setSsrfUrl] = useState('http://169.254.169.254/latest/meta-data/');
  const [ssrfResult, setSsrfResult] = useState(null);
  const [upstreamJson, setUpstreamJson] = useState(
    JSON.stringify({ status: 'ok', message: 'hello', extra_field: true }, null, 2)
  );
  const [upstreamResult, setUpstreamResult] = useState(null);
  const [checkError, setCheckError] = useState('');

  const load = useCallback(async () => {
    setError('');
    try {
      const [tRes, rRes] = await Promise.all([
        api.getThreats({ ...filters, limit: 50 }),
        api.getRules(),
      ]);
      setThreats(tRes);
      setRules(rRes);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [filters]);

  useEffect(() => {
    load();
  }, [load]);

  async function toggleRule(rule) {
    setError('');
    try {
      await api.updateRule(rule.code, { is_enabled: !rule.is_enabled });
      await load();
    } catch (err) {
      setError(err.message);
    }
  }

  async function runSsrfCheck(e) {
    e.preventDefault();
    setCheckError('');
    setSsrfResult(null);
    try {
      const res = await api.validateUrl(ssrfUrl);
      setSsrfResult(res);
      await load();
    } catch (err) {
      setCheckError(err.message);
    }
  }

  async function runUpstreamCheck(e) {
    e.preventDefault();
    setCheckError('');
    setUpstreamResult(null);
    try {
      const parsed = JSON.parse(upstreamJson);
      const res = await api.validateUpstream('demo-partner-api', parsed);
      setUpstreamResult(res);
      await load();
    } catch (err) {
      setCheckError(err.message || 'Invalid JSON payload.');
    }
  }

  if (loading && !threats) return <LoadingState label="Loading OWASP threat detections…" />;

  return (
    <div>
      <SectionHeader
        title="Threat Detection & OWASP API Top 10 Rules"
        subtitle="Rule-based detection engine covering API1 through API10 with safe local test checks"
        actions={<RefreshButton onClick={load} loading={loading} />}
      />

      <ErrorBanner error={error || checkError} onRetry={load} />

      <div className="mb-6 grid grid-cols-1 gap-5 xl:grid-cols-2">
        <form onSubmit={runSsrfCheck} className="soc-card p-4">
          <div className="mb-2 flex items-center gap-2 text-sm font-semibold text-slate-200">
            <ShieldCheck className="h-4 w-4 text-cyan-400" aria-hidden="true" />
            Safe SSRF URL Validator (API7)
          </div>
          <p className="mb-3 text-xs text-slate-400">
            Statically inspects URLs for loopback, private, and cloud metadata targets without making
            any outbound network request.
          </p>
          <div className="flex flex-col gap-2 sm:flex-row">
            <input
              type="text"
              value={ssrfUrl}
              onChange={(e) => setSsrfUrl(e.target.value)}
              className="soc-input flex-1 font-mono text-xs"
            />
            <button type="submit" className="soc-btn-primary">
              Validate URL
            </button>
          </div>
          {ssrfResult && (
            <div
              className={`mt-3 rounded-lg border p-3 text-xs ${
                ssrfResult.is_safe
                  ? 'border-emerald-500/40 bg-emerald-950/30 text-emerald-200'
                  : 'border-rose-500/40 bg-rose-950/30 text-rose-200'
              }`}
            >
              <strong>{ssrfResult.is_safe ? 'SAFE' : `BLOCKED (${ssrfResult.rule_code})`}</strong> —{' '}
              {ssrfResult.reason} (risk {ssrfResult.risk_score}/100)
            </div>
          )}
        </form>

        <form onSubmit={runUpstreamCheck} className="soc-card p-4">
          <div className="mb-2 flex items-center gap-2 text-sm font-semibold text-slate-200">
            <ShieldCheck className="h-4 w-4 text-cyan-400" aria-hidden="true" />
            Upstream Payload Validator (API10)
          </div>
          <textarea
            rows={3}
            value={upstreamJson}
            onChange={(e) => setUpstreamJson(e.target.value)}
            className="soc-input mb-2 w-full font-mono text-xs"
          />
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs text-slate-500">Checks schema allowlist &amp; taint patterns.</span>
            <button type="submit" className="soc-btn-primary">
              Check Payload
            </button>
          </div>
          {upstreamResult && (
            <div
              className={`mt-3 rounded-lg border p-3 text-xs ${
                upstreamResult.is_safe
                  ? 'border-emerald-500/40 bg-emerald-950/30 text-emerald-200'
                  : 'border-rose-500/40 bg-rose-950/30 text-rose-200'
              }`}
            >
              <strong>
                {upstreamResult.is_safe ? 'VALID' : `REJECTED (${upstreamResult.rule_code})`}
              </strong>{' '}
              {upstreamResult.violations?.join(' ')}
            </div>
          )}
        </form>
      </div>

      <div className="soc-card mb-6 p-4">
        <h3 className="mb-3 text-sm font-semibold text-slate-200">
          Detection Rules ({rules.length})
        </h3>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          {rules.map((rule) => (
            <div
              key={rule.id}
              className="flex items-start justify-between gap-3 rounded-lg border border-[#1d2a45] bg-[#0a1120] p-3"
            >
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-xs font-bold text-cyan-300">{rule.code}</span>
                  <span className="text-sm font-medium text-white">{rule.name}</span>
                  <Badge className={severityClass(rule.severity)}>{rule.severity}</Badge>
                </div>
                <p className="mt-1 text-xs text-slate-400">{rule.description}</p>
              </div>
              <button
                type="button"
                disabled={!isAdmin}
                onClick={() => toggleRule(rule)}
                title={isAdmin ? 'Toggle rule' : 'Admin only'}
                className="shrink-0 text-slate-300 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {rule.is_enabled ? (
                  <ToggleRight className="h-7 w-7 text-emerald-400" />
                ) : (
                  <ToggleLeft className="h-7 w-7 text-slate-500" />
                )}
              </button>
            </div>
          ))}
        </div>
      </div>

      <div className="soc-card p-4">
        <div className="mb-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <h3 className="text-sm font-semibold text-slate-200">
            Detected Threat Events ({threats?.total || 0})
          </h3>
          <div className="flex flex-wrap gap-2">
            <select
              value={filters.rule_code}
              onChange={(e) => setFilters((f) => ({ ...f, rule_code: e.target.value }))}
              className="soc-input py-1.5 text-xs"
            >
              <option value="">All Rules</option>
              {Array.from({ length: 10 }, (_, i) => `API${i + 1}`).map((code) => (
                <option key={code} value={code}>
                  {code}
                </option>
              ))}
            </select>
            <select
              value={filters.severity}
              onChange={(e) => setFilters((f) => ({ ...f, severity: e.target.value }))}
              className="soc-input py-1.5 text-xs"
            >
              <option value="">All Severities</option>
              {['critical', 'high', 'medium', 'low'].map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
            <input
              type="text"
              placeholder="Search reason/IP/path…"
              value={filters.search}
              onChange={(e) => setFilters((f) => ({ ...f, search: e.target.value }))}
              className="soc-input py-1.5 text-xs"
            />
          </div>
        </div>

        {(threats?.items || []).length === 0 ? (
          <EmptyState title="No threat events match your filters" />
        ) : (
          <div className="table-scroll" role="region" aria-label="Detected threats" tabIndex={0}>
            <table className="soc-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Rule</th>
                  <th>Severity</th>
                  <th>Source IP</th>
                  <th>Endpoint</th>
                  <th>Risk</th>
                  <th>Reason</th>
                </tr>
              </thead>
              <tbody>
                {threats.items.map((ev) => (
                  <tr key={ev.id}>
                    <td className="whitespace-nowrap font-mono text-xs text-slate-400">
                      {formatTime(ev.timestamp)}
                    </td>
                    <td className="font-mono text-xs font-semibold text-cyan-300">
                      {ev.rule_code || '—'}
                    </td>
                    <td>
                      <Badge className={severityClass(ev.severity)}>{ev.severity}</Badge>
                    </td>
                    <td className="font-mono text-xs">{ev.source_ip}</td>
                    <td className="max-w-[200px] truncate font-mono text-xs" title={ev.endpoint}>
                      {ev.endpoint}
                    </td>
                    <td className="font-mono text-xs">{ev.risk_score}</td>
                    <td className="max-w-[300px] text-xs text-slate-300">{ev.detection_reason}</td>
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
