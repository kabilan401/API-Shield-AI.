import React, { useCallback, useEffect, useState } from 'react';
import { BrainCircuit, Info, Play, Sparkles } from 'lucide-react';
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
import { formatTime } from '../lib/format';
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

const DEFAULT_FEATURES = {
  requests_per_minute: 120,
  failed_auth_attempts: 18,
  request_size_bytes: 95000,
  response_time_ms: 280,
  error_rate: 0.72,
  endpoint_access_frequency: 35,
  unique_endpoints_ratio: 0.85,
};

export default function AIPage({ user }) {
  const isAdmin = user?.role === 'admin';
  const [status, setStatus] = useState(null);
  const [predictions, setPredictions] = useState(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [analysisResult, setAnalysisResult] = useState(null);
  const [sourceIp, setSourceIp] = useState('');
  const [manualMode, setManualMode] = useState(false);
  const [features, setFeatures] = useState(DEFAULT_FEATURES);

  const load = useCallback(async () => {
    setError('');
    try {
      const [sRes, pRes] = await Promise.all([
        api.getModelStatus(),
        api.getPredictions({ limit: 30 }),
      ]);
      setStatus(sRes);
      setPredictions(pRes);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function handleAnalyze(e) {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      const payload = manualMode
        ? {
            source_ip: sourceIp.trim() || 'manual-analysis',
            features: Object.fromEntries(
              Object.entries(features).map(([k, v]) => [k, Number(v) || 0])
            ),
          }
        : {
            source_ip: sourceIp.trim() || undefined,
            window_minutes: 15,
          };
      const res = await api.analyzeAI(payload);
      setAnalysisResult(res);
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  async function handleTrain() {
    setBusy(true);
    setError('');
    try {
      await api.trainModel({ contamination: 0.05, include_db_traffic: true, random_state: 42 });
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  if (loading && !status) return <LoadingState label="Loading Isolation Forest diagnostics…" />;

  const metrics = status?.evaluation_metrics;
  const chartData = (predictions?.items || [])
    .slice(0, 15)
    .reverse()
    .map((p, idx) => ({
      label: `#${p.id || idx + 1}`,
      score: Number((p.anomaly_score * 100).toFixed(1)),
      isAnomaly: p.is_anomaly,
    }));

  return (
    <div>
      <SectionHeader
        title="AI Anomaly Detection (Isolation Forest)"
        subtitle="Behavioral traffic analysis combining unsupervised ML with deterministic rules"
        actions={
          <>
            {isAdmin && (
              <button
                type="button"
                disabled={busy}
                onClick={handleTrain}
                className="soc-btn-primary"
              >
                <Sparkles className="h-4 w-4" aria-hidden="true" />
                {busy ? 'Working…' : 'Retrain Model'}
              </button>
            )}
            <RefreshButton onClick={load} loading={loading} />
          </>
        }
      />

      <ErrorBanner error={error} onRetry={load} />

      {status?.disclaimer && (
        <div className="mb-5 flex items-start gap-2.5 rounded-xl border border-cyan-500/30 bg-cyan-950/25 p-3.5 text-xs text-cyan-100">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" aria-hidden="true" />
          <div>
            <p>{status.disclaimer}</p>
            {status.sklearn_note && (
              <p className="mt-1 font-mono text-[11px] text-cyan-300/80">{status.sklearn_note}</p>
            )}
          </div>
        </div>
      )}

      {status && (
        <div className="mb-6 grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <KpiCard
            title="Active Engine"
            value={status.is_trained ? 'READY' : 'NONE'}
            subtitle={status.backend_engine}
            icon={BrainCircuit}
            tone="cyan"
          />
          <KpiCard
            title="F1 Score"
            value={metrics ? `${(metrics.f1_score * 100).toFixed(1)}%` : '—'}
            subtitle={
              metrics
                ? `Precision ${(metrics.precision * 100).toFixed(1)}% · Recall ${(metrics.recall * 100).toFixed(1)}%`
                : 'Train model to evaluate'
            }
            tone="emerald"
          />
          <KpiCard
            title="ROC-AUC / Accuracy"
            value={metrics ? `${metrics.roc_auc.toFixed(3)}` : '—'}
            subtitle={metrics ? `Accuracy ${(metrics.accuracy * 100).toFixed(1)}%` : '—'}
            tone="purple"
          />
          <KpiCard
            title="Anomalies Flagged"
            value={status.prediction_summary.anomalies_detected}
            subtitle={`${status.prediction_summary.total_predictions} total predictions (${status.prediction_summary.anomaly_rate_percent}%)`}
            tone="amber"
          />
        </div>
      )}

      <div className="mb-6 grid grid-cols-1 gap-5 xl:grid-cols-2">
        <form onSubmit={handleAnalyze} className="soc-card p-4">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-200">Run Anomaly Analysis</h3>
            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={manualMode}
                onChange={(e) => setManualMode(e.target.checked)}
                className="rounded border-slate-600"
              />
              Manual 7-feature snapshot
            </label>
          </div>

          <input
            type="text"
            placeholder={manualMode ? 'Label / Source IP (optional)' : 'Live Source IP (blank = latest active)'}
            value={sourceIp}
            onChange={(e) => setSourceIp(e.target.value)}
            className="soc-input mb-3 w-full font-mono text-xs"
          />

          {manualMode && (
            <div className="mb-3 grid grid-cols-2 gap-2.5">
              {Object.entries(features).map(([key, val]) => (
                <label key={key} className="block text-[11px] text-slate-400">
                  {key}
                  <input
                    type="number"
                    step="any"
                    value={val}
                    onChange={(e) => setFeatures((f) => ({ ...f, [key]: e.target.value }))}
                    className="soc-input mt-1 w-full py-1 font-mono text-xs"
                  />
                </label>
              ))}
            </div>
          )}

          <button type="submit" disabled={busy} className="soc-btn-primary">
            <Play className="h-4 w-4" aria-hidden="true" />
            {busy ? 'Analyzing…' : 'Analyze Traffic'}
          </button>

          {analysisResult && (
            <div
              className={`mt-4 rounded-lg border p-3.5 text-xs ${
                analysisResult.is_anomaly
                  ? 'border-rose-500/40 bg-rose-950/30 text-rose-100'
                  : 'border-emerald-500/40 bg-emerald-950/30 text-emerald-100'
              }`}
            >
              <div className="flex items-center justify-between">
                <strong className="text-sm">
                  {analysisResult.is_anomaly ? 'ANOMALY DETECTED' : 'NORMAL BASELINE'}
                </strong>
                <span className="font-mono">score: {analysisResult.anomaly_score.toFixed(4)}</span>
              </div>
              <p className="mt-1.5">{analysisResult.explanation}</p>
            </div>
          )}
        </form>

        <div className="soc-card p-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-200">
            Recent Anomaly Scores (0–100 Scale)
          </h3>
          {chartData.length === 0 ? (
            <EmptyState
              title="No predictions yet"
              description="Run an analysis on live traffic or a manual feature snapshot."
            />
          ) : (
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e2a42" />
                  <XAxis dataKey="label" stroke="#7c8fb2" fontSize={11} />
                  <YAxis stroke="#7c8fb2" fontSize={11} domain={[0, 100]} />
                  <Tooltip contentStyle={CHART_TOOLTIP_STYLE} />
                  <Bar dataKey="score" name="Anomaly Score (%)" fill="#06b6d4" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      <div className="soc-card p-4">
        <h3 className="mb-3 text-sm font-semibold text-slate-200">Prediction History</h3>
        {(predictions?.items || []).length === 0 ? (
          <EmptyState title="No saved predictions yet" />
        ) : (
          <div className="table-scroll" role="region" aria-label="AI prediction history" tabIndex={0}>
            <table className="soc-table">
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Source IP</th>
                  <th>Result</th>
                  <th>Score</th>
                  <th>Explanation</th>
                </tr>
              </thead>
              <tbody>
                {predictions.items.map((item) => (
                  <tr key={item.id}>
                    <td className="whitespace-nowrap font-mono text-xs text-slate-400">
                      {formatTime(item.timestamp)}
                    </td>
                    <td className="font-mono text-xs">{item.source_ip}</td>
                    <td>
                      <Badge
                        className={
                          item.is_anomaly
                            ? 'border-rose-500/40 bg-rose-500/20 text-rose-300'
                            : 'border-emerald-500/40 bg-emerald-500/20 text-emerald-300'
                        }
                      >
                        {item.is_anomaly ? 'ANOMALY' : 'NORMAL'}
                      </Badge>
                    </td>
                    <td className="font-mono text-xs">{item.anomaly_score.toFixed(4)}</td>
                    <td className="max-w-[360px] text-xs text-slate-300">
                      {item.explanation || '—'}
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
