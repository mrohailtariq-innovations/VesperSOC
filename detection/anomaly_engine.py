"""
detection/anomaly_engine.py

The "second brain" alongside the rule engine: instead of matching known-bad
patterns, this flags time windows that look statistically unusual compared
to the baseline this specific machine has established for itself.

HONEST DESIGN NOTE (read this before trusting its output): this is
NOT a deep-learning model and it is not "trained" on outside data - it is
a lightweight scikit-learn IsolationForest fit on a handful of count
features (how many events of each type happened in this window) that YOUR
machine generates while the tool runs. It needs a warm-up period
(min_baseline_windows, ~15 minutes by default) before it scores anything,
specifically so it doesn't call your own idle baseline "anomalous" out of
the gate. That's a deliberate honesty trade-off: no scores at all is
better than confident-looking garbage scores from an unfit model.

Feature vector per time window (all pure counts, computed from EventStore):
  [event_log_count, network_count, process_count, registry_count,
   file_integrity_count, high_severity_count]
"""

import threading
import time
from datetime import datetime, timedelta, timezone
from typing import List, Optional

import numpy as np
from sklearn.ensemble import IsolationForest

from core.event_bus import EventBus, make_event
from core.event_store import EventStore
from core.logger import get_logger

logger = get_logger(__name__)

FEATURE_SOURCES = ["event_log", "network", "process", "registry", "file_integrity"]
FEATURE_NAMES = FEATURE_SOURCES + ["high_severity_count"]
PER_FEATURE_ZSCORE_THRESHOLD = 3.0


def build_feature_vector(events: List[dict]) -> List[float]:
    """Pure function: turns a list of raw event rows (dicts with 'source'
    and 'severity_hint' keys) from one time window into a fixed-length
    numeric feature vector. Order matters and must stay stable, since the
    fitted model's feature indices depend on it."""
    counts = {src: 0 for src in FEATURE_SOURCES}
    high_sev_count = 0
    for ev in events:
        src = ev.get("source")
        if src in counts:
            counts[src] += 1
        if ev.get("severity_hint") in ("high", "critical"):
            high_sev_count += 1
    return [counts[src] for src in FEATURE_SOURCES] + [high_sev_count]


class AnomalyEngine:
    def __init__(self, store: EventStore, bus: EventBus, window_seconds: int = 30,
                 min_baseline_windows: int = 30, retrain_every_windows: int = 20,
                 contamination: float = 0.05):
        self._store = store
        self._bus = bus
        self._window_seconds = window_seconds
        self._min_baseline_windows = min_baseline_windows
        self._retrain_every = retrain_every_windows
        self._contamination = contamination

        self._history: List[List[float]] = []
        self._model: Optional[IsolationForest] = None
        self._anomaly_threshold: Optional[float] = None
        self._feature_means: Optional[np.ndarray] = None
        self._feature_stds: Optional[np.ndarray] = None
        self._windows_since_fit = 0

    def _fit_model(self):
        """Fits IsolationForest, then derives our OWN alerting threshold
        from the raw decision_function scores instead of relying on the
        model's built-in predict()/contamination calibration.

        Why: predict() flags roughly `contamination` fraction of the
        TRAINING set by design. On the kind of data this tool actually
        produces early on - a handful of small integer counts per window,
        several sources sitting at 0 most of the time - many windows end
        up with identical or near-identical feature vectors. That creates
        ties right at the contamination cutoff, and ties push the flagged
        fraction well above the intended 5%, producing exactly the kind of
        noisy false positives we explicitly do not want.

        Instead we compute the mean and standard deviation of the training
        set's own decision_function scores and use a standard 3-sigma
        threshold (mean - 3*std) - the same z-score logic taught for basic
        statistical outlier detection. Unlike "must beat the most extreme
        point ever seen", this stays stable as more baseline data
        accumulates rather than ratcheting stricter forever just from
        sampling noise in an otherwise uneventful baseline."""
        X = np.array(self._history)
        model = IsolationForest(contamination=self._contamination, random_state=42, n_estimators=150)
        model.fit(X)
        train_scores = model.decision_function(X)
        scores_mean = float(np.mean(train_scores))
        scores_std = max(float(np.std(train_scores)), 1e-3)  # floor avoids a degenerate near-zero threshold on a very homogeneous baseline
        self._model = model
        self._anomaly_threshold = scores_mean - 3 * scores_std

        # Per-feature guardrail (see class docstring / module notes): IsolationForest
        # never learns to split on a dimension that was constant (zero-variance) in
        # training, so a sudden spike in a feature that was always 0 in the baseline
        # (e.g. network events on a quiet machine) can slip past the multivariate
        # score untouched. A simple per-feature z-score check catches exactly that
        # blind spot and runs alongside the multivariate model, not instead of it.
        self._feature_means = X.mean(axis=0)
        self._feature_stds = np.maximum(X.std(axis=0), 1e-3)

        self._windows_since_fit = 0
        logger.info("Anomaly engine (re)trained on %d baseline windows (mean=%.4f, std=%.4f, threshold=%.4f)",
                    len(self._history), scores_mean, scores_std, self._anomaly_threshold)

    def _check_per_feature_zscore(self, features: List[float]) -> dict:
        """Returns {feature_name: z_score} for every feature whose z-score
        exceeds PER_FEATURE_ZSCORE_THRESHOLD. Empty dict = nothing unusual
        on a per-feature basis."""
        arr = np.array(features)
        z_scores = (arr - self._feature_means) / self._feature_stds
        triggers = {}
        for i, name in enumerate(FEATURE_NAMES):
            if z_scores[i] > PER_FEATURE_ZSCORE_THRESHOLD:
                triggers[name] = round(float(z_scores[i]), 2)
        return triggers

    def process_one_window(self, since_iso: str, until_iso: Optional[str] = None) -> Optional[dict]:
        """Pulls real events for the last window from the store and, once
        warmed up, scores this window AGAINST THE MODEL FIT ON PRIOR
        WINDOWS ONLY. The current window's features are appended to history
        for future fits only after scoring - never before. Scoring a sample
        using a model that was fit including that same sample is a classic
        train/test leakage bug: IsolationForest's `contamination` parameter
        guarantees it labels roughly that fraction of ITS OWN TRAINING SET
        as outliers, so the freshly-added window would have a spurious
        chance of being flagged purely for having just been in the fit -
        not because it's actually unusual. Scoring before appending avoids
        that entirely."""
        events = self._store.get_events_since_for_features(since_iso, until_iso)
        features = build_feature_vector(events)

        result = None
        if len(self._history) >= self._min_baseline_windows:
            if self._model is None or self._windows_since_fit >= self._retrain_every:
                self._fit_model()  # fits on history BEFORE this window is added to it

            self._windows_since_fit += 1
            score = float(self._model.decision_function([features])[0])
            isolation_flagged = score < self._anomaly_threshold
            zscore_triggers = self._check_per_feature_zscore(features)

            if isolation_flagged or zscore_triggers:
                contributing = {src: features[i] for i, src in enumerate(FEATURE_SOURCES)}
                contributing["high_severity_count"] = features[-1]
                reasons = []
                if isolation_flagged:
                    reasons.append("multivariate pattern")
                if zscore_triggers:
                    reasons.append(f"spike in {', '.join(zscore_triggers.keys())}")
                logger.warning("Anomaly engine flagged an unusual window (%s): %s (score=%.3f, threshold=%.3f, z-scores=%s)",
                                " + ".join(reasons), contributing, score, self._anomaly_threshold, zscore_triggers)
                result = {
                    "window_features": contributing,
                    "anomaly_score": score,
                    "reasons": reasons,
                    "feature_zscores": zscore_triggers,
                }
        else:
            logger.debug("Anomaly engine warming up: %d/%d baseline windows collected",
                         len(self._history), self._min_baseline_windows)

        self._history.append(features)
        return result

    def run_blocking_until_stopped(self, stop_event: threading.Event):
        logger.info(
            "Anomaly engine started (window=%ds, warm-up=%d windows ~= %.0f min)",
            self._window_seconds, self._min_baseline_windows,
            (self._window_seconds * self._min_baseline_windows) / 60,
        )
        while not stop_event.is_set():
            stop_event.wait(self._window_seconds)
            if stop_event.is_set():
                break
            now = datetime.now(timezone.utc)
            since = (now - timedelta(seconds=self._window_seconds)).isoformat()
            result = self.process_one_window(since, until_iso=now.isoformat())
            if result:
                alert_event = make_event(
                    "anomaly_engine", "statistical_anomaly", "medium", result
                )
                self._bus.publish(alert_event)
        logger.info("Anomaly engine stopped")
