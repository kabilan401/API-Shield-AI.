import React, { useCallback, useEffect, useState } from 'react';
import { Save, ShieldCheck, Users } from 'lucide-react';
import { api } from '../lib/api';
import {
  Badge,
  ErrorBanner,
  LoadingState,
  RefreshButton,
  SectionHeader,
} from '../components/UI';

export default function SettingsPage({ user }) {
  const isAdmin = user?.role === 'admin';
  const [policy, setPolicy] = useState(null);
  const [audit, setAudit] = useState(null);
  const [users, setUsers] = useState([]);
  const [protectedText, setProtectedText] = useState('');
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [savedMsg, setSavedMsg] = useState('');

  const load = useCallback(async () => {
    setError('');
    if (!isAdmin) {
      setLoading(false);
      return;
    }
    try {
      const [pRes, aRes, uRes] = await Promise.all([
        api.getPreventionSettings(),
        api.configAudit(),
        api.listUsers({ limit: 100 }),
      ]);
      setPolicy(pRes);
      setProtectedText((pRes.protected_ips || []).join(', '));
      setAudit(aRes);
      setUsers(uRes);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    load();
  }, [load]);

  async function handleSave(e) {
    e.preventDefault();
    setSaving(true);
    setError('');
    setSavedMsg('');
    try {
      const updated = await api.updatePreventionSettings({
        rate_limit_enabled: Boolean(policy.rate_limit_enabled),
        rate_limit_per_minute: Number(policy.rate_limit_per_minute),
        auto_block_enabled: Boolean(policy.auto_block_enabled),
        auto_block_risk_threshold: Number(policy.auto_block_risk_threshold),
        auto_block_duration_minutes: Number(policy.auto_block_duration_minutes),
        incident_risk_threshold: Number(policy.incident_risk_threshold),
        protected_ips: protectedText
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      });
      setPolicy(updated);
      setSavedMsg('Prevention policy updated on live FastAPI backend.');
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  }

  async function handleRoleChange(targetUser, role) {
    setError('');
    setSavedMsg('');
    try {
      await api.updateUserRole(targetUser.id, role);
      setSavedMsg(`Updated role for ${targetUser.email} to ${role}.`);
      await load();
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleStatusToggle(targetUser) {
    setError('');
    setSavedMsg('');
    try {
      await api.updateUserStatus(targetUser.id, !targetUser.is_active);
      setSavedMsg(
        `${targetUser.is_active ? 'Deactivated' : 'Activated'} account ${targetUser.email}.`
      );
      await load();
    } catch (err) {
      setError(err.message);
    }
  }

  if (loading) return <LoadingState label="Loading prevention & security configuration…" />;

  return (
    <div>
      <SectionHeader
        title="Settings & Security Posture"
        subtitle="Configure automated prevention thresholds, manage RBAC users & review API8 config audit"
        actions={isAdmin ? <RefreshButton onClick={load} loading={loading} /> : null}
      />

      <ErrorBanner error={error} onRetry={load} />

      {!isAdmin && (
        <div className="soc-card p-6 text-sm text-slate-300">
          Your current role is <strong className="text-cyan-300">{user?.role}</strong>. Runtime
          prevention thresholds, RBAC user management, and live config auditing are restricted to{' '}
          <strong>administrator</strong> accounts to prevent unauthorized changes.
        </div>
      )}

      {isAdmin && policy && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
            <form onSubmit={handleSave} className="soc-card space-y-4 p-5">
              <h3 className="text-sm font-semibold text-slate-200">Automated Prevention Policy</h3>

              {savedMsg && (
                <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/35 p-3 text-xs text-emerald-200">
                  {savedMsg}
                </div>
              )}

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <label className="flex items-center gap-2.5 text-sm text-slate-200">
                  <input
                    type="checkbox"
                    checked={policy.rate_limit_enabled}
                    onChange={(e) =>
                      setPolicy((p) => ({ ...p, rate_limit_enabled: e.target.checked }))
                    }
                  />
                  Enable Rate Limiting
                </label>

                <label className="flex items-center gap-2.5 text-sm text-slate-200">
                  <input
                    type="checkbox"
                    checked={policy.auto_block_enabled}
                    onChange={(e) =>
                      setPolicy((p) => ({ ...p, auto_block_enabled: e.target.checked }))
                    }
                  />
                  Enable Auto-Block
                </label>

                <label className="block text-xs text-slate-400">
                  Rate Limit (req / min)
                  <input
                    type="number"
                    min={5}
                    max={10000}
                    value={policy.rate_limit_per_minute}
                    onChange={(e) =>
                      setPolicy((p) => ({ ...p, rate_limit_per_minute: e.target.value }))
                    }
                    className="soc-input mt-1 w-full font-mono"
                  />
                </label>

                <label className="block text-xs text-slate-400">
                  Auto-Block Risk Threshold (50–100)
                  <input
                    type="number"
                    min={50}
                    max={100}
                    value={policy.auto_block_risk_threshold}
                    onChange={(e) =>
                      setPolicy((p) => ({ ...p, auto_block_risk_threshold: e.target.value }))
                    }
                    className="soc-input mt-1 w-full font-mono"
                  />
                </label>

                <label className="block text-xs text-slate-400">
                  Auto-Block Duration (minutes)
                  <input
                    type="number"
                    min={1}
                    max={1440}
                    value={policy.auto_block_duration_minutes}
                    onChange={(e) =>
                      setPolicy((p) => ({ ...p, auto_block_duration_minutes: e.target.value }))
                    }
                    className="soc-input mt-1 w-full font-mono"
                  />
                </label>

                <label className="block text-xs text-slate-400">
                  Incident Generation Threshold
                  <input
                    type="number"
                    min={30}
                    max={100}
                    value={policy.incident_risk_threshold}
                    onChange={(e) =>
                      setPolicy((p) => ({ ...p, incident_risk_threshold: e.target.value }))
                    }
                    className="soc-input mt-1 w-full font-mono"
                  />
                </label>
              </div>

              <label className="block text-xs text-slate-400">
                Protected IPs (comma-separated — never auto-blocked)
                <input
                  type="text"
                  value={protectedText}
                  onChange={(e) => setProtectedText(e.target.value)}
                  className="soc-input mt-1 w-full font-mono text-xs"
                />
              </label>

              <button type="submit" disabled={saving} className="soc-btn-primary">
                <Save className="h-4 w-4" aria-hidden="true" />
                {saving ? 'Saving…' : 'Save Prevention Policy'}
              </button>
            </form>

            <div className="soc-card p-5">
              <div className="mb-4 flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <ShieldCheck className="h-5 w-5 text-cyan-400" aria-hidden="true" />
                  <h3 className="text-sm font-semibold text-slate-200">
                    Live Configuration Audit (API8)
                  </h3>
                </div>
                {audit && (
                  <Badge
                    className={
                      audit.overall_status === 'healthy'
                        ? 'border-emerald-500/40 bg-emerald-500/20 text-emerald-300'
                        : 'border-amber-500/40 bg-amber-500/20 text-amber-300'
                    }
                  >
                    {audit.overall_status.toUpperCase()}
                  </Badge>
                )}
              </div>

              {audit && (
                <ul className="space-y-2.5">
                  {audit.findings.map((f) => (
                    <li
                      key={f.check}
                      className="rounded-lg border border-[#1d2a45] bg-[#0a1120] p-3 text-xs"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-white">{f.check}</span>
                        <Badge
                          className={
                            f.status === 'pass'
                              ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                              : f.status === 'warning'
                              ? 'border-amber-500/40 bg-amber-500/20 text-amber-300'
                              : 'border-rose-500/40 bg-rose-500/20 text-rose-300'
                          }
                        >
                          {f.status.toUpperCase()}
                        </Badge>
                      </div>
                      <p className="mt-1 text-slate-400">{f.detail}</p>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>

          <div className="soc-card p-5">
            <div className="mb-3 flex items-center gap-2">
              <Users className="h-5 w-5 text-cyan-400" aria-hidden="true" />
              <h3 className="text-sm font-semibold text-slate-200">
                User Accounts &amp; RBAC Roles ({users.length})
              </h3>
            </div>
            <div className="table-scroll" role="region" aria-label="Registered users" tabIndex={0}>
              <table className="soc-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Name</th>
                    <th>Email</th>
                    <th>Role</th>
                    <th>Status</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((u) => {
                    const isSelf = u.id === user.id;
                    return (
                      <tr key={u.id}>
                        <td className="font-mono text-xs text-slate-400">{u.id}</td>
                        <td className="text-xs font-medium text-white">
                          {u.full_name} {isSelf && <span className="text-cyan-400">(you)</span>}
                        </td>
                        <td className="font-mono text-xs">{u.email}</td>
                        <td>
                          <select
                            disabled={isSelf}
                            value={u.role}
                            onChange={(e) => handleRoleChange(u, e.target.value)}
                            className="soc-input py-1 text-xs disabled:opacity-50"
                          >
                            <option value="user">user</option>
                            <option value="analyst">analyst</option>
                            <option value="admin">admin</option>
                          </select>
                        </td>
                        <td>
                          <Badge
                            className={
                              u.is_active
                                ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                                : 'border-rose-500/40 bg-rose-500/20 text-rose-300'
                            }
                          >
                            {u.is_active ? 'ACTIVE' : 'DISABLED'}
                          </Badge>
                        </td>
                        <td>
                          <button
                            type="button"
                            disabled={isSelf}
                            onClick={() => handleStatusToggle(u)}
                            className={u.is_active ? 'soc-btn-danger' : 'soc-btn-secondary py-1 text-xs'}
                          >
                            {u.is_active ? 'Deactivate' : 'Activate'}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <p className="mt-2 text-xs text-slate-500">
              Self-lockout protection prevents administrators from demoting or deactivating their own account.
            </p>
          </div>
        </div>
      )}
    </div>
  );
}
