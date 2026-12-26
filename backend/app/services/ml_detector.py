"""Isolation Forest anomaly detection pipeline for APIShield AI.

Attempts to use scikit-learn's IsolationForest first. On Windows systems where
Application Control blocks unsigned scikit-learn Cython extensions (e.g.
_dist_metrics.pyd), transparently falls back to an exact numpy implementation
of the Liu, Ting & Zhou (2008) Isolation Forest algorithm and explicitly reports
the active backend_engine in API responses and metadata.

Note: Machine learning complements—never replaces—deterministic OWASP rules
and strict authentication/authorization checks.
"""

from __future__ import annotations

import csv
import json
import math
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.logging_config import get_audit_logger
from app.db.base import utc_now
from app.models.api_request import ApiRequest
from app.models.model_prediction import ModelPrediction
from app.models.security_event import SecurityEvent

audit_logger = get_audit_logger()

MODEL_NAME = "IsolationForest"
MODEL_VERSION = "1.0.0"
DISCLAIMER = (
    "AI anomaly detection highlights statistically unusual traffic patterns and "
    "cannot independently detect every API vulnerability. Always combine it with "
    "deterministic security rules (API1-API10) and strict auth/authz controls."
)

FEATURE_NAMES: List[str] = [
    "requests_per_minute",
    "failed_auth_attempts",
    "request_size_bytes",
    "response_time_ms",
    "error_rate",
    "endpoint_access_frequency",
    "unique_endpoints_ratio",
]

ARTIFACTS_DIR = Path(__file__).resolve().parents[2] / "ml_artifacts"
MODEL_PATH = ARTIFACTS_DIR / "isolation_forest.joblib"
METADATA_PATH = ARTIFACTS_DIR / "model_metadata.json"
DATASET_PATH = ARTIFACTS_DIR / "training_dataset.csv"

# Probe scikit-learn availability honestly without crashing on OS DLL blocks.
SKLEARN_AVAILABLE = False
SKLEARN_NOTE: Optional[str] = None
_SklearnIsolationForest: Any = None
_SklearnStandardScaler: Any = None

try:
    from sklearn.ensemble import IsolationForest as _SklearnIsolationForest
    from sklearn.preprocessing import StandardScaler as _SklearnStandardScaler

    SKLEARN_AVAILABLE = True
    SKLEARN_NOTE = "Using scikit-learn IsolationForest and StandardScaler."
except Exception as exc:
    SKLEARN_AVAILABLE = False
    SKLEARN_NOTE = (
        f"scikit-learn unavailable ({type(exc).__name__}: {str(exc).splitlines()[0]}); "
        "using verified numpy Isolation Forest (Liu et al. 2008)."
    )


def _c_factor(n: int) -> float:
    """Average path length of unsuccessful search in a BST (Liu et al. 2008)."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    euler_gamma = 0.5772156649
    h = math.log(n - 1) + euler_gamma
    return 2.0 * h - (2.0 * (n - 1) / n)


@dataclass
class _IsoNode:
    is_leaf: bool
    size: int
    feature_idx: int = -1
    split_val: float = 0.0
    left: Optional["_IsoNode"] = None
    right: Optional["_IsoNode"] = None


class NumpyStandardScaler:
    """Serializable zero-mean unit-variance scaler."""

    def __init__(self) -> None:
        self.mean_: Optional[np.ndarray] = None
        self.scale_: Optional[np.ndarray] = None

    def fit(self, X: np.ndarray) -> "NumpyStandardScaler":
        self.mean_ = np.mean(X, axis=0)
        std = np.std(X, axis=0)
        self.scale_ = np.where(std < 1e-8, 1.0, std)
        return self

    def transform(self, X: np.ndarray) -> np.ndarray:
        assert self.mean_ is not None and self.scale_ is not None
        return (X - self.mean_) / self.scale_

    def fit_transform(self, X: np.ndarray) -> np.ndarray:
        return self.fit(X).transform(X)


class NumpyIsolationForest:
    """Exact numpy implementation of Isolation Forest (Liu, Ting & Zhou 2008)."""

    def __init__(
        self,
        n_estimators: int = 160,
        max_samples: int = 256,
        contamination: float = 0.05,
        random_state: int = 42,
    ) -> None:
        self.n_estimators = n_estimators
        self.max_samples = max_samples
        self.contamination = contamination
        self.random_state = random_state
        self.trees_: List[_IsoNode] = []
        self.sample_size_: int = 0
        self.max_depth_: int = 0
        self.threshold_score_: float = 0.6

    def _build_tree(
        self, X: np.ndarray, depth: int, rng: np.random.Generator
    ) -> _IsoNode:
        n_rows, n_cols = X.shape
        if depth >= self.max_depth_ or n_rows <= 1:
            return _IsoNode(is_leaf=True, size=n_rows)

        # Pick a random feature with non-zero variance.
        col_order = rng.permutation(n_cols)
        chosen_col = -1
        low = high = 0.0
        for col in col_order:
            c_min = float(np.min(X[:, col]))
            c_max = float(np.max(X[:, col]))
            if c_max > c_min:
                chosen_col = int(col)
                low, high = c_min, c_max
                break

        if chosen_col == -1:
            return _IsoNode(is_leaf=True, size=n_rows)

        split = float(rng.uniform(low, high))
        mask_left = X[:, chosen_col] < split
        left_X = X[mask_left]
        right_X = X[~mask_left]
        if len(left_X) == 0 or len(right_X) == 0:
            return _IsoNode(is_leaf=True, size=n_rows)

        return _IsoNode(
            is_leaf=False,
            size=n_rows,
            feature_idx=chosen_col,
            split_val=split,
            left=self._build_tree(left_X, depth + 1, rng),
            right=self._build_tree(right_X, depth + 1, rng),
        )

    @staticmethod
    def _path_length(node: _IsoNode, row: np.ndarray, depth: int) -> float:
        if node.is_leaf:
            return depth + _c_factor(node.size)
        if row[node.feature_idx] < node.split_val:
            assert node.left is not None
            return NumpyIsolationForest._path_length(node.left, row, depth + 1)
        assert node.right is not None
        return NumpyIsolationForest._path_length(node.right, row, depth + 1)

    def fit(self, X: np.ndarray) -> "NumpyIsolationForest":
        n_rows = X.shape[0]
        self.sample_size_ = min(self.max_samples, n_rows)
        self.max_depth_ = max(1, int(math.ceil(math.log2(max(self.sample_size_, 2)))))
        rng = np.random.default_rng(self.random_state)
        self.trees_ = []
        for _ in range(self.n_estimators):
            idx = rng.choice(n_rows, size=self.sample_size_, replace=False)
            self.trees_.append(self._build_tree(X[idx], 0, rng))

        train_scores = self.anomaly_scores(X)
        # Set decision boundary at (1 - contamination) percentile of normal training traffic.
        quantile = max(0.5, min(0.999, 1.0 - self.contamination))
        self.threshold_score_ = float(np.quantile(train_scores, quantile))
        return self

    def anomaly_scores(self, X: np.ndarray) -> np.ndarray:
        """Return anomaly scores in [0, 1] where higher means more anomalous."""
        c_n = _c_factor(self.sample_size_)
        if c_n <= 0:
            return np.zeros(X.shape[0], dtype=float)
        scores = np.empty(X.shape[0], dtype=float)
        n_trees = float(len(self.trees_))
        for i in range(X.shape[0]):
            avg_depth = sum(self._path_length(t, X[i], 0) for t in self.trees_) / n_trees
            scores[i] = 2.0 ** (-avg_depth / c_n)
        return scores

    def predict(self, X: np.ndarray) -> np.ndarray:
        """Return -1 for anomaly, 1 for normal (matching scikit-learn convention)."""
        scores = self.anomaly_scores(X)
        return np.where(scores > self.threshold_score_, -1, 1)


def _compute_roc_auc(y_true: np.ndarray, y_scores: np.ndarray) -> float:
    """Compute ROC-AUC cleanly using Mann-Whitney U rank statistic."""
    pos_scores = y_scores[y_true == 1]
    neg_scores = y_scores[y_true == 0]
    if len(pos_scores) == 0 or len(neg_scores) == 0:
        return 0.0
    wins = 0.0
    for p in pos_scores:
        wins += float(np.sum(p > neg_scores)) + 0.5 * float(np.sum(p == neg_scores))
    return round(wins / (len(pos_scores) * len(neg_scores)), 4)


def _evaluate_binary(
    y_true: np.ndarray, y_pred: np.ndarray, y_scores: np.ndarray
) -> Dict[str, Any]:
    tp = int(np.sum((y_true == 1) & (y_pred == 1)))
    fp = int(np.sum((y_true == 0) & (y_pred == 1)))
    tn = int(np.sum((y_true == 0) & (y_pred == 0)))
    fn = int(np.sum((y_true == 1) & (y_pred == 0)))

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    accuracy = (tp + tn) / max(len(y_true), 1)

    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "accuracy": round(accuracy, 4),
        "roc_auc": _compute_roc_auc(y_true, y_scores),
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
    }


def _clip_features(X: np.ndarray) -> np.ndarray:
    """Apply physical domain bounds to generated feature vectors."""
    X = X.copy()
    X[:, 0] = np.clip(X[:, 0], 0.0, 100000.0)  # requests_per_minute
    X[:, 1] = np.clip(X[:, 1], 0.0, 10000.0)   # failed_auth_attempts
    X[:, 2] = np.clip(X[:, 2], 0.0, 1e8)       # request_size_bytes
    X[:, 3] = np.clip(X[:, 3], 1.0, 600000.0)  # response_time_ms
    X[:, 4] = np.clip(X[:, 4], 0.0, 1.0)       # error_rate
    X[:, 5] = np.clip(X[:, 5], 0.0, 100000.0)  # endpoint_access_frequency
    X[:, 6] = np.clip(X[:, 6], 0.0, 1.0)       # unique_endpoints_ratio
    return X


def generate_datasets(
    random_state: int = 42,
    n_train_normal: int = 800,
    n_val_normal: int = 200,
    n_val_anomalies: int = 120,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Prepare reproducible normal training data and labeled validation split."""
    rng = np.random.default_rng(random_state)

    def sample_normal(n: int) -> np.ndarray:
        return _clip_features(
            np.column_stack(
                [
                    rng.normal(8.0, 3.0, n),       # rpm
                    rng.poisson(0.15, n),          # failed_auth
                    rng.normal(650.0, 250.0, n),   # req bytes
                    rng.normal(42.0, 18.0, n),     # response ms
                    rng.beta(1.2, 24.0, n),        # error rate ~0.04
                    rng.normal(4.0, 1.8, n),       # endpoint freq
                    rng.uniform(0.15, 0.55, n),    # unique ratio
                ]
            )
        )

    def sample_anomalies(n: int) -> np.ndarray:
        per_type = n // 4
        rem = n - per_type * 4
        # 1) Traffic burst / DoS
        burst = np.column_stack(
            [
                rng.normal(120.0, 30.0, per_type),
                rng.poisson(1.0, per_type),
                rng.normal(1400.0, 400.0, per_type),
                rng.normal(280.0, 90.0, per_type),
                rng.uniform(0.25, 0.75, per_type),
                rng.normal(45.0, 12.0, per_type),
                rng.uniform(0.05, 0.25, per_type),
            ]
        )
        # 2) Credential stuffing / brute force
        brute = np.column_stack(
            [
                rng.normal(55.0, 15.0, per_type),
                rng.normal(22.0, 6.0, per_type),
                rng.normal(480.0, 120.0, per_type),
                rng.normal(115.0, 30.0, per_type),
                rng.uniform(0.65, 0.98, per_type),
                rng.normal(28.0, 8.0, per_type),
                rng.uniform(0.04, 0.15, per_type),
            ]
        )
        # 3) Oversized payload / exfiltration probe
        exfil = np.column_stack(
            [
                rng.normal(20.0, 8.0, per_type),
                rng.poisson(0.5, per_type),
                rng.normal(180000.0, 50000.0, per_type),
                rng.normal(420.0, 120.0, per_type),
                rng.uniform(0.15, 0.6, per_type),
                rng.normal(10.0, 4.0, per_type),
                rng.uniform(0.2, 0.6, per_type),
            ]
        )
        # 4) Shadow endpoint scanner / recon
        scan_n = per_type + rem
        scan = np.column_stack(
            [
                rng.normal(65.0, 20.0, scan_n),
                rng.poisson(2.0, scan_n),
                rng.normal(320.0, 110.0, scan_n),
                rng.normal(65.0, 25.0, scan_n),
                rng.uniform(0.7, 0.99, scan_n),
                rng.normal(1.2, 0.4, scan_n),
                rng.uniform(0.85, 1.0, scan_n),
            ]
        )
        return _clip_features(np.vstack([burst, brute, exfil, scan]))

    X_train = sample_normal(n_train_normal)
    X_val_norm = sample_normal(n_val_normal)
    X_val_anom = sample_anomalies(n_val_anomalies)
    X_val = np.vstack([X_val_norm, X_val_anom])
    y_val = np.concatenate([np.zeros(n_val_normal, dtype=int), np.ones(n_val_anomalies, dtype=int)])
    return X_train, X_val, y_val


def _save_dataset_csv(X_train: np.ndarray, X_val: np.ndarray, y_val: np.ndarray) -> None:
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    with DATASET_PATH.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["split", "label", *FEATURE_NAMES])
        for row in X_train:
            writer.writerow(["train", 0, *(round(float(v), 4) for v in row)])
        for row, label in zip(X_val, y_val):
            writer.writerow(["validation", int(label), *(round(float(v), 4) for v in row)])


def _collect_normal_db_samples(db: Session) -> List[List[float]]:
    """Optionally incorporate low-risk historical DB traffic grouped by IP."""
    rows = list(
        db.scalars(
            select(ApiRequest)
            .where(ApiRequest.status_code < 400, ApiRequest.is_blocked.is_(False))
            .order_by(ApiRequest.timestamp.desc())
            .limit(500)
        )
    )
    if len(rows) < 20:
        return []

    by_ip: Dict[str, List[ApiRequest]] = {}
    for r in rows:
        by_ip.setdefault(r.source_ip, []).append(r)

    samples: List[List[float]] = []
    for ip_rows in by_ip.values():
        count = len(ip_rows)
        unique_eps = len({r.path for r in ip_rows})
        ep_counts = Counter(r.path for r in ip_rows)
        top_ep_freq = float(max(ep_counts.values()))
        samples.append(
            [
                float(min(count, 25)),
                0.0,
                float(np.mean([r.request_size_bytes for r in ip_rows])),
                float(np.mean([r.response_time_ms for r in ip_rows])),
                0.0,
                top_ep_freq,
                float(unique_eps / max(count, 1)),
            ]
        )
    return samples


def _baseline_stats(X_train: np.ndarray) -> Dict[str, Dict[str, float]]:
    stats: Dict[str, Dict[str, float]] = {}
    for idx, name in enumerate(FEATURE_NAMES):
        col = X_train[:, idx]
        stats[name] = {
            "mean": round(float(np.mean(col)), 4),
            "std": round(float(max(np.std(col), 1e-4)), 4),
            "min": round(float(np.min(col)), 4),
            "max": round(float(np.max(col)), 4),
        }
    return stats


def _compute_feature_deviations(
    features: Dict[str, float], baseline_stats: Dict[str, Dict[str, float]]
) -> List[Dict[str, Any]]:
    deviations: List[Dict[str, Any]] = []
    for name in FEATURE_NAMES:
        val = float(features[name])
        b = baseline_stats[name]
        z = (val - b["mean"]) / max(b["std"], 1e-4)
        direction = "above" if z >= 0 else "below"
        deviations.append(
            {
                "feature": name,
                "value": round(val, 4),
                "baseline_mean": round(b["mean"], 4),
                "z_score": round(float(z), 2),
                "direction": direction,
            }
        )
    deviations.sort(key=lambda item: abs(item["z_score"]), reverse=True)
    return deviations[:3]


def _build_explanation(is_anomaly: bool, score: float, deviations: List[Dict[str, Any]]) -> str:
    top_desc = ", ".join(
        f"{d['feature']}={d['value']} ({abs(d['z_score'])}σ {d['direction']} baseline {d['baseline_mean']})"
        for d in deviations
        if abs(d["z_score"]) >= 1.5
    )
    if is_anomaly:
        if top_desc:
            return f"Anomalous traffic pattern detected (score={score:.3f}). Primary deviations: {top_desc}."
        return f"Anomalous traffic pattern detected (score={score:.3f}) based on combined feature isolation."
    return f"Traffic pattern consistent with baseline (anomaly_score={score:.3f})."


# In-memory cache of loaded artifact.
_MODEL_CACHE: Dict[str, Any] = {}


def train_and_save_model(
    db: Optional[Session] = None,
    *,
    contamination: float = 0.05,
    include_db_traffic: bool = True,
    random_state: int = 42,
) -> Dict[str, Any]:
    """Train, evaluate, persist, and cache the Isolation Forest anomaly detector."""
    writable = True
    try:
        ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    except OSError:
        writable = False
    X_train, X_val, y_val = generate_datasets(random_state=random_state)

    if include_db_traffic and db is not None:
        db_samples = _collect_normal_db_samples(db)
        if db_samples:
            X_train = np.vstack([X_train, _clip_features(np.asarray(db_samples, dtype=float))])

    if writable:
        try:
            _save_dataset_csv(X_train, X_val, y_val)
        except OSError:
            pass

    if SKLEARN_AVAILABLE:
        scaler = _SklearnStandardScaler()
        X_train_scaled = scaler.fit_transform(X_train)
        X_val_scaled = scaler.transform(X_val)
        model = _SklearnIsolationForest(
            n_estimators=160,
            max_samples="auto",
            contamination=contamination,
            random_state=random_state,
        )
        model.fit(X_train_scaled)
        raw_val_pred = model.predict(X_val_scaled)
        # Convert sklearn decision_function (lower = more anomalous) to [0, 1] risk score.
        val_dec = model.decision_function(X_val_scaled)
        val_scores = np.clip(0.5 - val_dec, 0.0, 1.0)
        y_pred = np.where(raw_val_pred == -1, 1, 0)
        backend_engine = "scikit-learn"
    else:
        scaler = NumpyStandardScaler()
        X_train_scaled = scaler.fit_transform(X_train)
        X_val_scaled = scaler.transform(X_val)
        model = NumpyIsolationForest(
            n_estimators=160,
            max_samples=256,
            contamination=contamination,
            random_state=random_state,
        )
        model.fit(X_train_scaled)
        val_scores = model.anomaly_scores(X_val_scaled)
        y_pred = np.where(model.predict(X_val_scaled) == -1, 1, 0)
        backend_engine = "numpy-isolation-forest"

    metrics = _evaluate_binary(y_val, y_pred, val_scores)
    baseline = _baseline_stats(X_train)
    trained_at = utc_now()

    metadata = {
        "model_name": MODEL_NAME,
        "model_version": MODEL_VERSION,
        "backend_engine": backend_engine,
        "sklearn_available": SKLEARN_AVAILABLE,
        "sklearn_note": SKLEARN_NOTE,
        "trained_at": trained_at.isoformat(),
        "training_samples": int(X_train.shape[0]),
        "validation_samples": int(X_val.shape[0]),
        "contamination": float(contamination),
        "feature_names": FEATURE_NAMES,
        "baseline_stats": baseline,
        "evaluation_metrics": metrics,
        "disclaimer": DISCLAIMER,
    }

    artifact = {"scaler": scaler, "model": model, "metadata": metadata}
    try:
        joblib.dump(artifact, MODEL_PATH)
        METADATA_PATH.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    except OSError as exc:
        # Serverless platforms (e.g. Vercel) mount app code read-only; keep model in memory cache.
        audit_logger.warning(
            "Model artifacts kept in memory (filesystem not writable)",
            extra={"event_data": {"error_type": type(exc).__name__}},
        )

    _MODEL_CACHE.clear()
    _MODEL_CACHE["artifact"] = artifact
    audit_logger.info(
        "Isolation Forest model trained and evaluated",
        extra={"event_data": {"backend_engine": backend_engine, "metrics": metrics}},
    )
    return metadata


def _load_or_train_artifact(db: Optional[Session] = None) -> Dict[str, Any]:
    if "artifact" in _MODEL_CACHE:
        return _MODEL_CACHE["artifact"]
    if MODEL_PATH.exists():
        try:
            artifact = joblib.load(MODEL_PATH)
            _MODEL_CACHE["artifact"] = artifact
            return artifact
        except Exception as exc:
            audit_logger.warning(
                "Could not load persisted model artifact; retraining",
                extra={"event_data": {"error_type": type(exc).__name__}},
            )
    train_and_save_model(db=db, include_db_traffic=False)
    return _MODEL_CACHE["artifact"]


def extract_features_for_ip(
    db: Session,
    *,
    source_ip: Optional[str],
    window_minutes: int = 5,
) -> Tuple[str, Dict[str, float], Optional[int]]:
    """Extract the 7 behavioral traffic features from live PostgreSQL records."""
    cutoff = utc_now() - timedelta(minutes=window_minutes)
    filters = [ApiRequest.timestamp >= cutoff]
    if source_ip:
        filters.append(ApiRequest.source_ip == source_ip)

    rows = list(
        db.scalars(
            select(ApiRequest).where(*filters).order_by(ApiRequest.timestamp.desc())
        )
    )
    resolved_ip = source_ip or (rows[0].source_ip if rows else "unknown")

    auth_filters = [
        SecurityEvent.rule_code == "API2",
        SecurityEvent.timestamp >= cutoff,
    ]
    if resolved_ip != "unknown":
        auth_filters.append(SecurityEvent.source_ip == resolved_ip)
    failed_auth = db.scalar(select(func.count(SecurityEvent.id)).where(*auth_filters)) or 0

    if not rows:
        return (
            resolved_ip,
            {
                "requests_per_minute": 0.0,
                "failed_auth_attempts": float(failed_auth),
                "request_size_bytes": 0.0,
                "response_time_ms": 0.0,
                "error_rate": 0.0,
                "endpoint_access_frequency": 0.0,
                "unique_endpoints_ratio": 0.0,
            },
            None,
        )

    total = len(rows)
    errors = sum(1 for r in rows if r.status_code >= 400)
    unique_paths = len({r.path for r in rows})
    top_ep_count = max(Counter(r.path for r in rows).values())

    features = {
        "requests_per_minute": round(total / max(window_minutes, 1), 4),
        "failed_auth_attempts": float(failed_auth),
        "request_size_bytes": round(sum(r.request_size_bytes for r in rows) / total, 2),
        "response_time_ms": round(sum(r.response_time_ms for r in rows) / total, 2),
        "error_rate": round(errors / total, 4),
        "endpoint_access_frequency": round(top_ep_count / max(window_minutes, 1), 4),
        "unique_endpoints_ratio": round(unique_paths / total, 4),
    }
    return resolved_ip, features, rows[0].id


def analyze_traffic(
    db: Session,
    *,
    source_ip: Optional[str] = None,
    window_minutes: int = 5,
    manual_features: Optional[Dict[str, float]] = None,
    api_request_id: Optional[int] = None,
) -> Dict[str, Any]:
    """Run Isolation Forest anomaly detection and persist result to model_predictions."""
    artifact = _load_or_train_artifact(db)
    scaler = artifact["scaler"]
    model = artifact["model"]
    metadata = artifact["metadata"]
    backend_engine = metadata["backend_engine"]

    if manual_features is not None:
        resolved_ip = source_ip or "manual-analysis"
        features = {name: float(manual_features[name]) for name in FEATURE_NAMES}
        linked_request_id = api_request_id
    else:
        resolved_ip, features, latest_req_id = extract_features_for_ip(
            db, source_ip=source_ip, window_minutes=window_minutes
        )
        linked_request_id = api_request_id if api_request_id is not None else latest_req_id

    vector = np.asarray([[features[name] for name in FEATURE_NAMES]], dtype=float)
    scaled = scaler.transform(vector)

    if backend_engine == "scikit-learn":
        pred_label = int(model.predict(scaled)[0])
        dec_score = float(model.decision_function(scaled)[0])
        anomaly_score = round(float(np.clip(0.5 - dec_score, 0.0, 1.0)), 4)
        is_anomaly = pred_label == -1
    else:
        anomaly_score = round(float(model.anomaly_scores(scaled)[0]), 4)
        is_anomaly = bool(int(model.predict(scaled)[0]) == -1)

    deviations = _compute_feature_deviations(features, metadata["baseline_stats"])
    explanation = _build_explanation(is_anomaly, anomaly_score, deviations)
    normalized_risk = int(round(min(max(anomaly_score, 0.0), 1.0) * 100))

    record = ModelPrediction(
        timestamp=utc_now(),
        api_request_id=linked_request_id,
        source_ip=resolved_ip[:64],
        model_name=MODEL_NAME,
        model_version=MODEL_VERSION,
        is_anomaly=is_anomaly,
        anomaly_score=anomaly_score,
        features_json=features,
        explanation=explanation,
    )
    db.add(record)

    if linked_request_id is not None:
        req_row = db.get(ApiRequest, linked_request_id)
        if req_row is not None:
            req_row.anomaly_score = anomaly_score

    db.commit()
    db.refresh(record)

    return {
        "prediction_id": record.id,
        "timestamp": record.timestamp,
        "source_ip": record.source_ip,
        "model_name": record.model_name,
        "model_version": record.model_version,
        "backend_engine": backend_engine,
        "is_anomaly": record.is_anomaly,
        "anomaly_score": record.anomaly_score,
        "normalized_anomaly_risk": normalized_risk,
        "features": features,
        "top_deviations": deviations,
        "explanation": explanation,
        "disclaimer": DISCLAIMER,
    }


def _prediction_summary(db: Session) -> Dict[str, Any]:
    total = db.scalar(select(func.count(ModelPrediction.id))) or 0
    anomalies = (
        db.scalar(
            select(func.count(ModelPrediction.id)).where(ModelPrediction.is_anomaly.is_(True))
        )
        or 0
    )
    normal = total - anomalies
    rate = round((anomalies / total) * 100, 2) if total else 0.0
    return {
        "total_predictions": total,
        "anomalies_detected": anomalies,
        "normal_count": normal,
        "anomaly_rate_percent": rate,
    }


def get_model_status(db: Session) -> Dict[str, Any]:
    """Return active model metadata, evaluation metrics, and prediction stats."""
    is_trained = MODEL_PATH.exists() and METADATA_PATH.exists()
    metadata: Dict[str, Any]
    if "artifact" in _MODEL_CACHE:
        metadata = _MODEL_CACHE["artifact"]["metadata"]
        is_trained = True
    elif is_trained:
        metadata = json.loads(METADATA_PATH.read_text(encoding="utf-8"))
    else:
        return {
            "is_trained": False,
            "model_name": MODEL_NAME,
            "model_version": MODEL_VERSION,
            "backend_engine": "scikit-learn" if SKLEARN_AVAILABLE else "numpy-isolation-forest",
            "sklearn_available": SKLEARN_AVAILABLE,
            "sklearn_note": SKLEARN_NOTE,
            "trained_at": None,
            "training_samples": 0,
            "validation_samples": 0,
            "contamination": 0.05,
            "feature_names": FEATURE_NAMES,
            "baseline_stats": {},
            "evaluation_metrics": None,
            "prediction_summary": _prediction_summary(db),
            "disclaimer": DISCLAIMER,
        }

    return {
        "is_trained": is_trained,
        "model_name": metadata["model_name"],
        "model_version": metadata["model_version"],
        "backend_engine": metadata["backend_engine"],
        "sklearn_available": SKLEARN_AVAILABLE,
        "sklearn_note": SKLEARN_NOTE,
        "trained_at": datetime.fromisoformat(metadata["trained_at"]),
        "training_samples": metadata["training_samples"],
        "validation_samples": metadata["validation_samples"],
        "contamination": metadata["contamination"],
        "feature_names": metadata["feature_names"],
        "baseline_stats": metadata["baseline_stats"],
        "evaluation_metrics": metadata["evaluation_metrics"],
        "prediction_summary": _prediction_summary(db),
        "disclaimer": DISCLAIMER,
    }


def query_predictions(
    db: Session,
    *,
    is_anomaly: Optional[bool] = None,
    source_ip: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> Dict[str, Any]:
    filters = []
    if is_anomaly is not None:
        filters.append(ModelPrediction.is_anomaly == is_anomaly)
    if source_ip:
        filters.append(ModelPrediction.source_ip == source_ip.strip())

    total_stmt = select(func.count(ModelPrediction.id))
    if filters:
        total_stmt = total_stmt.where(*filters)
    total = db.scalar(total_stmt) or 0

    items_stmt = (
        select(ModelPrediction)
        .order_by(ModelPrediction.timestamp.desc(), ModelPrediction.id.desc())
        .offset(offset)
        .limit(limit)
    )
    if filters:
        items_stmt = items_stmt.where(*filters)
    items = list(db.scalars(items_stmt))

    return {
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset,
        "summary": _prediction_summary(db),
    }
