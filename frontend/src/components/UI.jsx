import React from 'react';
import { AlertTriangle, Inbox, Loader2, RefreshCw } from 'lucide-react';

export function KpiCard({ title, value, subtitle, icon: Icon, tone = 'cyan' }) {
  const toneMap = {
    cyan: 'text-cyan-300 bg-cyan-500/10 border-cyan-500/30',
    emerald: 'text-emerald-300 bg-emerald-500/10 border-emerald-500/30',
    amber: 'text-amber-300 bg-amber-500/10 border-amber-500/30',
    rose: 'text-rose-300 bg-rose-500/10 border-rose-500/30',
    purple: 'text-purple-300 bg-purple-500/10 border-purple-500/30',
  };

  return (
    <div className="soc-card p-4 transition hover:border-[#2a3b5c]">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{title}</p>
          <p className="mt-1.5 font-mono text-2xl font-bold text-white">{value}</p>
          {subtitle && <p className="mt-1 text-xs text-slate-400">{subtitle}</p>}
        </div>
        {Icon && (
          <div className={`shrink-0 rounded-lg border p-2.5 ${toneMap[tone] || toneMap.cyan}`}>
            <Icon className="h-5 w-5" aria-hidden="true" />
          </div>
        )}
      </div>
    </div>
  );
}

export function Badge({ children, className = '' }) {
  return (
    <span
      className={`inline-flex items-center whitespace-nowrap rounded-md border px-2 py-0.5 text-xs font-medium ${className}`}
    >
      {children}
    </span>
  );
}

export function SectionHeader({ title, subtitle, actions }) {
  return (
    <div className="mb-5 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
      <div>
        <h2 className="text-xl font-semibold tracking-tight text-white">{title}</h2>
        {subtitle && <p className="mt-0.5 text-sm text-slate-400">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function LoadingState({ label = 'Loading live telemetry…' }) {
  return (
    <div className="soc-card flex items-center justify-center gap-3 p-10 text-sm text-slate-300">
      <Loader2 className="h-5 w-5 animate-spin text-cyan-400" aria-hidden="true" />
      <span>{label}</span>
    </div>
  );
}

export function ErrorBanner({ error, onRetry }) {
  if (!error) return null;
  return (
    <div
      role="alert"
      className="mb-4 flex flex-col gap-2 rounded-xl border border-rose-500/40 bg-rose-950/35 p-4 text-sm text-rose-200 sm:flex-row sm:items-center sm:justify-between"
    >
      <div className="flex items-start gap-2.5">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
        <span>{error}</span>
      </div>
      {onRetry && (
        <button type="button" onClick={onRetry} className="soc-btn-secondary shrink-0 py-1.5 text-xs">
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          Retry
        </button>
      )}
    </div>
  );
}

export function EmptyState({ title = 'No records yet', description }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-[#24324d] bg-[#0a1120]/60 px-6 py-10 text-center">
      <Inbox className="h-7 w-7 text-slate-500" aria-hidden="true" />
      <p className="text-sm font-medium text-slate-300">{title}</p>
      {description && <p className="max-w-md text-xs text-slate-500">{description}</p>}
    </div>
  );
}

export function RefreshButton({ onClick, loading = false, label = 'Refresh' }) {
  return (
    <button type="button" onClick={onClick} disabled={loading} className="soc-btn-secondary">
      <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
      <span>{label}</span>
    </button>
  );
}

export const CHART_TOOLTIP_STYLE = {
  backgroundColor: '#0c1322',
  border: '1px solid #253453',
  borderRadius: '0.5rem',
  color: '#e2e8f0',
  fontSize: '12px',
};
