import React, { useCallback, useEffect, useState } from 'react';
import { Ban, Unlock } from 'lucide-react';
import { api } from '../lib/api';
import { formatTime } from '../lib/format';
import {
  Badge,
  EmptyState,
  ErrorBanner,
  KpiCard,
  LoadingState,
  RefreshButton,
  SectionHeader,
} from '../components/UI';

export default function BlockedIpsPage({ user }) {
  const isAdmin = user?.role === 'admin';
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [ipAddress, setIpAddress] = useState('');
  const [reason, setReason] = useState('');
  const [duration, setDuration] = useState(30);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setError('');
    try {
      const res = await api.getBlockedIPs();
      setData(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function handleBlock(e) {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      await api.blockIP({
        ip_address: ipAddress.trim(),
        reason: reason.trim(),
        duration_minutes: Number(duration) || 30,
      });
      setIpAddress('');
      setReason('');
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleUnblock(ip) {
    setBusy(true);
    setError('');
    try {
      await api.unblockIP(ip);
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  if (loading && !data) return <LoadingState label="Loading blocked IP registry…" />;

  return (
    <div>
      <SectionHeader
        title="Blocked IP Addresses"
        subtitle="Automated temporary IP blocks and admin-controlled block/unblock management"
        actions={<RefreshButton onClick={load} loading={loading} />}
      />

      <ErrorBanner error={error} onRetry={load} />

      {data && (
        <div className="mb-6 grid grid-cols-1 gap-4 sm:grid-cols-2">
          <KpiCard
            title="Active Blocked IPs"
            value={data.active_count}
            subtitle="Currently rejected with HTTP 403"
            icon={Ban}
            tone="rose"
          />
          <KpiCard
            title="Total Historical Records"
            value={data.total}
            subtitle="Includes expired & admin-unblocked entries"
            tone="cyan"
          />
        </div>
      )}

      {isAdmin && (
        <form onSubmit={handleBlock} className="soc-card mb-6 p-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-200">Manually Block an IP Address</h3>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
            <input
              type="text"
              required
              placeholder="IP (e.g. 203.0.113.55)"
              value={ipAddress}
              onChange={(e) => setIpAddress(e.target.value)}
              className="soc-input font-mono text-xs"
            />
            <input
              type="text"
              required
              minLength={3}
              placeholder="Reason for blocking"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              className="soc-input md:col-span-2"
            />
            <div className="flex gap-2">
              <input
                type="number"
                min={1}
                max={43200}
                value={duration}
                onChange={(e) => setDuration(e.target.value)}
                title="Duration in minutes"
                className="soc-input w-24 font-mono text-xs"
              />
              <button type="submit" disabled={busy} className="soc-btn-primary flex-1">
                Block
              </button>
            </div>
          </div>
          <p className="mt-2 text-xs text-slate-500">
            Safety guard prevents blocking your own active administrator IP address.
          </p>
        </form>
      )}

      <div className="soc-card p-4">
        {(data?.items || []).length === 0 ? (
          <EmptyState
            title="No blocked IP addresses"
            description="Automated prevention blocks high-risk unprotected IPs here, or admins can add one above."
          />
        ) : (
          <div className="table-scroll" role="region" aria-label="Blocked IPs" tabIndex={0}>
            <table className="soc-table">
              <thead>
                <tr>
                  <th>IP Address</th>
                  <th>Status</th>
                  <th>Blocked By</th>
                  <th>Blocked At</th>
                  <th>Expires</th>
                  <th>Reason</th>
                  {isAdmin && <th>Action</th>}
                </tr>
              </thead>
              <tbody>
                {data.items.map((rec) => (
                  <tr key={rec.id}>
                    <td className="font-mono text-xs font-semibold text-white">{rec.ip_address}</td>
                    <td>
                      <Badge
                        className={
                          rec.is_active
                            ? 'border-rose-500/40 bg-rose-500/20 text-rose-300'
                            : 'border-slate-500/40 bg-slate-500/15 text-slate-300'
                        }
                      >
                        {rec.is_active ? 'ACTIVE' : 'RELEASED'}
                      </Badge>
                    </td>
                    <td className="font-mono text-xs text-slate-400">{rec.blocked_by}</td>
                    <td className="whitespace-nowrap font-mono text-xs text-slate-400">
                      {formatTime(rec.blocked_at)}
                    </td>
                    <td className="whitespace-nowrap font-mono text-xs text-slate-400">
                      {rec.expires_at ? formatTime(rec.expires_at) : 'Manual'}
                    </td>
                    <td className="max-w-[260px] text-xs text-slate-300">{rec.reason}</td>
                    {isAdmin && (
                      <td>
                        {rec.is_active ? (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleUnblock(rec.ip_address)}
                            className="soc-btn-danger"
                          >
                            <Unlock className="h-3.5 w-3.5" aria-hidden="true" />
                            Unblock
                          </button>
                        ) : (
                          <span className="text-xs text-slate-500">—</span>
                        )}
                      </td>
                    )}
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
