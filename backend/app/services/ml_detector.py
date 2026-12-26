"""Lightweight singleton wrapper around the Phase 5 TF-IDF + Logistic Regression model.

Why load once at FastAPI startup (lifespan)?
Reading a `.joblib` file from disk on every HTTP request would add unnecessary
latency and memory churn. Loading once into memory keeps single-text CPU
inference around ~1–3 ms on an 8 GB RAM laptop.
"""

import json
import logging
import time
from typing import Any

from app.core.config import settings

logger = logging.getLogger(__name__)


class MLPromptInjectionDetector:
    """Thread-safe in-memory inference wrapper for `injection_tfidf_v1.joblib`."""

    def __init__(self) -> None:
        self._pipeline: Any = None
        self.model_version: str = "unavailable"
        self.threshold: float = settings.ML_SUSPICIOUS_THRESHOLD
        self.trained_at: str | None = None
        self.metrics: dict[str, Any] = {}
        self.is_loaded: bool = False

    def load(self) -> None:
        """Load the trained model bundle and evaluation metrics ONCE into memory."""
        model_path = settings.resolved_ml_model_path
        metrics_path = settings.resolved_ml_metrics_path

        self.threshold = float(settings.ML_SUSPICIOUS_THRESHOLD)

        if not model_path.exists():
            self.is_loaded = False
            self.model_version = "unavailable"
            logger.warning(
                "ML model file not found at %s. Running in rule-only mode. "
                "Train it with: python ml/train.py",
                model_path,
            )
            return

        try:
            import joblib

            bundle = joblib.load(model_path)
            self._pipeline = bundle["pipeline"]
            self.model_version = str(bundle.get("model_version", "tfidf_logreg_v1"))
            self.trained_at = bundle.get("trained_at")
            # Respect explicit threshold in config while defaulting to saved model threshold.
            self.threshold = float(
                settings.ML_SUSPICIOUS_THRESHOLD
                if settings.ML_SUSPICIOUS_THRESHOLD is not None
                else bundle.get("threshold", 0.60)
            )
            self.is_loaded = True
            logger.info(
                "Loaded ML prompt-injection model '%s' from %s (threshold=%.2f)",
                self.model_version,
                model_path,
                self.threshold,
            )
        except Exception as exc:
            self.is_loaded = False
            self._pipeline = None
            self.model_version = "unavailable"
            logger.warning("Failed to load ML model from %s: %s", model_path, exc)
            return

        if metrics_path.exists():
            try:
                self.metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
            except Exception as exc:
                logger.warning("Could not read ML metrics JSON at %s: %s", metrics_path, exc)
                self.metrics = {}

    def predict(self, text: str) -> dict[str, Any]:
        """Score a single text string for prompt-injection probability (0.0–1.0)."""
        if not self.is_loaded or self._pipeline is None or not text or not text.strip():
            return {
                "available": self.is_loaded,
                "model_version": self.model_version,
                "probability": 0.0,
                "is_flagged": False,
                "latency_ms": 0.0,
                "threshold": self.threshold,
            }

        t0 = time.perf_counter()
        prob = float(self._pipeline.predict_proba([text])[0][1])
        latency_ms = (time.perf_counter() - t0) * 1000.0
        prob_rounded = round(min(max(prob, 0.0), 1.0), 4)

        return {
            "available": True,
            "model_version": self.model_version,
            "probability": prob_rounded,
            "is_flagged": prob_rounded >= self.threshold,
            "latency_ms": round(latency_ms, 3),
            "threshold": self.threshold,
        }

    def get_status(self) -> dict[str, Any]:
        """Return model health metadata plus saved evaluation metrics."""
        return {
            "is_loaded": self.is_loaded,
            "model_version": self.model_version,
            "threshold": self.threshold,
            "auto_block_threshold": float(settings.ML_AUTO_BLOCK_THRESHOLD),
            "trained_at": self.trained_at,
            "model_path": str(settings.resolved_ml_model_path),
            "metrics": self.metrics,
        }


# Single shared instance loaded once in FastAPI lifespan (`app/main.py`).
ml_detector = MLPromptInjectionDetector()
