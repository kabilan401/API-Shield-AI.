import React, { useCallback, useEffect, useState } from 'react';
import { api } from '../lib/api';
import { formatTime, incidentStatusClass, severityClass } from '../lib/format';
import {
  Badge,
  EmptyState,
  ErrorBanner,
  KpiCard,
  LoadingState,
  RefreshButton,
  SectionHeader,
} from '../components/UI';

export default function IncidentsPage() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [selected, setSelected] = useState(null);
  const [newStatus, setNewStatus] = useState('investigating');
  const [notes, setNotes] = useState('');
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    setError('');
    try {
      const res = await api.getIncidents({ status: statusFilter || undefined, limit: 100 });
      setData(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [statusFilter]);

  useEffect(() => {
    load();
  }, [load]);

  function openIncident(inc) {
    setSelected(inc);
    setNewStatus(inc.status);
    setNotes(inc.resolution_notes || '');
  }

  async function saveIncident(e) {
    e.preventDefault();
    if (!selected) return;
    setSaving(true);
    setError('');
    try {
      const updated = await api.updateIncident(selected.id, {
        status: newStatus,
        resolution_notes: notes.trim() || undefined,
      });
      setSelected(updated);
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  }

  if (loading && !data) return <LoadingState label="Loading security incidents…" />;

  return (
    <div>
      <SectionHeader
        title="Incident Management"
        subtitle="Investigate, annotate, and resolve automatically generated security incidents"
        actions={<RefreshButton onClick={load} loading={loading} />}
      />

      <ErrorBanner error={error} onRetry={load} />

      {data && (
        <div className="mb-6 grid grid-cols-2 gap-4 xl:grid-cols-4">
          <KpiCard title="Open" value={data.status_counts.open} tone="rose" />
          <KpiCard title="Investigating" value={data.status_counts.investigating} tone="amber" />
          <KpiCard title="Resolved" value={data.status_counts.resolved} tone="emerald" />
          <KpiCard title="False Positive" value={data.status_counts.false_positive} tone="cyan" />
        </div>
      )}

      <div className="mb-4 flex flex-wrap gap-2">
        {['', 'open', 'investigating', 'resolved', 'false_positive'].map((st) => (
          <button
            key={st || 'all'}
            type="button"
            onClick={() => setStatusFilter(st)}
            className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
              statusFilter === st
                ? 'border-cyan-500/60 bg-cyan-500/20 text-cyan-200'
                : 'border-[#24324d] bg-[#0f172a] text-slate-400 hover:text-slate-200'
            }`}
          >
            {st ? st.replace('_', ' ').toUpperCase() : 'ALL'}
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
        <div className="soc-card p-4 xl:col-span-2">
          {(data?.items || []).length === 0 ? (
            <EmptyState
              title="No incidents in this status"
              description="High-risk rule hits and rate-limit violations automatically create incidents here."
            />
          ) : (
            <div className="table-scroll" role="region" aria-label="Security incidents" tabIndex={0}>
              <table className="soc-table">
                <thead>
                  <tr>
                    <th>Incident UID</th>
                    <th>Category</th>
                    <th>Source IP</th>
                    <th>Risk</th>
                    <th>Status</th>
                    <th>Created</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((inc) => (
                    <tr
                      key={inc.id}
                      onClick={() => openIncident(inc)}
                      className={`cursor-pointer ${selected?.id === inc.id ? 'bg-[#172440]' : ''}`}
                    >
                      <td className="whitespace-nowrap font-mono text-xs text-cyan-300">
                        {inc.incident_uid}
                      </td>
                      <td className="max-w-[180px] truncate text-xs">{inc.threat_category}</td>
                      <td className="font-mono text-xs">{inc.source_ip}</td>
                      <td>
                        <Badge className={severityClass(inc.severity)}>{inc.risk_score}</Badge>
                      </td>
                      <td>
                        <Badge className={incidentStatusClass(inc.status)}>{inc.status}</Badge>
                      </td>
                      <td className="whitespace-nowrap font-mono text-xs text-slate-400">
                        {formatTime(inc.created_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="soc-card p-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-200">Incident Details</h3>
          {!selected ? (
            <EmptyState
              title="Select an incident"
              description="Click any row to review detection reason, prevention action, and update its resolution."
            />
          ) : (
            <form onSubmit={saveIncident} className="space-y-3 text-xs">
              <div className="rounded-lg border border-[#1d2a45] bg-[#0a1120] p-3">
                <div className="flex items-center justify-between">
                  <span className="font-mono font-semibold text-cyan-300">
                    {selected.incident_uid}
                  </span>
                  <Badge className={severityClass(selected.severity)}>
                    {selected.severity} ({selected.risk_score})
                  </Badge>
                </div>
                <p className="mt-2 font-medium text-white">{selected.threat_category}</p>
                <p className="mt-1 text-slate-400">
                  IP: <span className="font-mono text-slate-200">{selected.source_ip}</span> ·
                  Endpoint:{' '}
                  <span className="font-mono text-slate-200">{selected.affected_endpoint}</span>
                </p>
                <p className="mt-2 text-slate-300">{selected.detection_reason}</p>
                <p className="mt-2 text-slate-400">
                  Prevention action:{' '}
                  <span className="font-mono text-amber-300">{selected.prevention_action}</span>
                </p>
              </div>

              <div>
                <label className="mb-1 block text-slate-300">Status</label>
                <select
                  value={newStatus}
                  onChange={(e) => setNewStatus(e.target.value)}
                  className="soc-input w-full"
                >
                  <option value="open">Open</option>
                  <option value="investigating">Investigating</option>
                  <option value="resolved">Resolved</option>
                  <option value="false_positive">False Positive</option>
                </select>
              </div>

              <div>
                <label className="mb-1 block text-slate-300">Investigation / Resolution Notes</label>
                <textarea
                  rows={4}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder="Document containment steps or false-positive reasoning…"
                  className="soc-input w-full"
                />
              </div>

              <button type="submit" disabled={saving} className="soc-btn-primary w-full">
                {saving ? 'Saving…' : 'Update Incident'}
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
