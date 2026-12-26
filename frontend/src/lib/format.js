/** Formatting helpers shared across SOC dashboard views. */

export function formatTime(iso) {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleString(undefined, {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function formatShortTime(iso) {
  if (!iso) return '';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso.slice(11, 16);
  return date.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
}

export function formatBytes(bytes = 0) {
  const value = Number(bytes) || 0;
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / (1024 * 1024)).toFixed(2)} MB`;
}

export function severityClass(severity) {
  const key = String(severity || '').toLowerCase();
  if (key === 'critical') return 'bg-rose-500/20 text-rose-300 border-rose-500/40';
  if (key === 'high') return 'bg-orange-500/20 text-orange-300 border-orange-500/40';
  if (key === 'medium') return 'bg-amber-500/20 text-amber-300 border-amber-500/40';
  if (key === 'low') return 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40';
  return 'bg-slate-500/20 text-slate-300 border-slate-500/40';
}

export function statusClass(code) {
  const n = Number(code);
  if (n >= 500) return 'bg-rose-500/20 text-rose-300 border-rose-500/40';
  if (n >= 400) return 'bg-amber-500/20 text-amber-300 border-amber-500/40';
  if (n >= 300) return 'bg-sky-500/20 text-sky-300 border-sky-500/40';
  if (n >= 200) return 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40';
  return 'bg-slate-500/20 text-slate-300 border-slate-500/40';
}

export function methodClass(method) {
  const m = String(method || '').toUpperCase();
  if (m === 'GET') return 'text-emerald-300 bg-emerald-500/10 border-emerald-500/30';
  if (m === 'POST') return 'text-cyan-300 bg-cyan-500/10 border-cyan-500/30';
  if (m === 'PATCH' || m === 'PUT') return 'text-amber-300 bg-amber-500/10 border-amber-500/30';
  if (m === 'DELETE') return 'text-rose-300 bg-rose-500/10 border-rose-500/30';
  return 'text-purple-300 bg-purple-500/10 border-purple-500/30';
}

export function incidentStatusClass(status) {
  const s = String(status || '').toLowerCase();
  if (s === 'open') return 'bg-rose-500/20 text-rose-300 border-rose-500/40';
  if (s === 'investigating') return 'bg-amber-500/20 text-amber-300 border-amber-500/40';
  if (s === 'resolved') return 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40';
  return 'bg-slate-500/20 text-slate-300 border-slate-500/40';
}

export function downloadJson(filename, payload) {
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
