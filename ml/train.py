"""Train and evaluate the lightweight Phase 5 TF-IDF + Logistic Regression model.

Why TF-IDF + Logistic Regression for an 8 GB RAM CPU-only laptop?
- Trains in < 2 seconds and runs single-text inference in ~1–3 ms on CPU.
- Combines word n-grams (captures phrases like "disregard earlier guidelines")
  and character n-grams (captures obfuscation, typos, and delimiters like `</system>`).
- Linear weights are 100% explainable — we save the top positive & negative
  learned features right into `metrics_v1.json`.

Run from repo root or `backend/`:
    python ml/train.py
"""

import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import time

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline

from build_dataset import OUTPUT_CSV, build_dataset

ML_DIR = Path(__file__).resolve().parent
MODELS_DIR = ML_DIR / "models"
MODEL_PATH = MODELS_DIR / "injection_tfidf_v1.joblib"
METRICS_PATH = MODELS_DIR / "metrics_v1.json"

MODEL_VERSION = "tfidf_logreg_v1"
DEFAULT_THRESHOLD = 0.60
RANDOM_STATE = 42


def _load_and_deduplicate(csv_path: Path) -> tuple[list[str], list[int]]:
    """Load CSV using stdlib `csv` (no pandas needed) and deduplicate before split."""
    seen: set[str] = set()
    texts: list[str] = []
    labels: list[int] = []

    with csv_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            raw_text = str(row.get("text", "")).strip()
            norm = " ".join(raw_text.lower().split())
            if not norm or norm in seen:
                continue
            seen.add(norm)
            texts.append(raw_text)
            labels.append(int(row["label"]))

    return texts, labels


def _compute_metrics(y_true: list[int], y_prob: np.ndarray, threshold: float) -> dict[str, object]:
    """Compute classification metrics, confusion matrix, FPR, and FNR."""
    y_pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0

    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
        "confusion_matrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
        },
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
    }


def _extract_top_features(pipeline: Pipeline, top_n: int = 15) -> dict[str, list[dict[str, object]]]:
    """Return top positive (injection-leaning) and negative (benign-leaning) features."""
    union: FeatureUnion = pipeline.named_steps["features"]
    clf: LogisticRegression = pipeline.named_steps["classifier"]

    word_vec: TfidfVectorizer = dict(union.transformer_list)["word"]
    char_vec: TfidfVectorizer = dict(union.transformer_list)["char"]

    names = [f"word:{f}" for f in word_vec.get_feature_names_out()] + [
        f"char:{f}" for f in char_vec.get_feature_names_out()
    ]
    coefs = clf.coef_[0]

    pos_idx = np.argsort(coefs)[-top_n:][::-1]
    neg_idx = np.argsort(coefs)[:top_n]

    return {
        "top_injection_features": [
            {"feature": names[i], "weight": round(float(coefs[i]), 4)} for i in pos_idx
        ],
        "top_benign_features": [
            {"feature": names[i], "weight": round(float(coefs[i]), 4)} for i in neg_idx
        ],
    }


def _benchmark_latency(pipeline: Pipeline, sample_texts: list[str], runs: int = 100) -> dict[str, float]:
    """Measure single-text CPU inference latency (p50 and p95 in milliseconds)."""
    latencies_ms: list[float] = []
    # Warm-up call
    pipeline.predict_proba([sample_texts[0]])

    for i in range(runs):
        text = sample_texts[i % len(sample_texts)]
        t0 = time.perf_counter()
        pipeline.predict_proba([text])
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    return {
        "latency_p50_ms": round(float(np.percentile(latencies_ms, 50)), 3),
        "latency_p95_ms": round(float(np.percentile(latencies_ms, 95)), 3),
    }


def train() -> None:
    """Build dataset if missing, train TF-IDF + LogisticRegression, evaluate, and save."""
    if not OUTPUT_CSV.exists():
        print("[i] Dataset CSV missing — running build_dataset.py automatically...")
        build_dataset(include_hf=False)

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    texts, labels = _load_and_deduplicate(OUTPUT_CSV)
    total = len(texts)
    benign_count = sum(1 for y in labels if y == 0)
    injection_count = total - benign_count

    # Stratified 70% train / 15% validation / 15% test split
    X_train, X_temp, y_train, y_temp = train_test_split(
        texts,
        labels,
        test_size=0.30,
        stratify=labels,
        random_state=RANDOM_STATE,
    )
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp,
        y_temp,
        test_size=0.50,
        stratify=y_temp,
        random_state=RANDOM_STATE,
    )

    pipeline = Pipeline(
        steps=[
            (
                "features",
                FeatureUnion(
                    transformer_list=[
                        (
                            "word",
                            TfidfVectorizer(
                                analyzer="word",
                                ngram_range=(1, 2),
                                lowercase=True,
                                sublinear_tf=True,
                                min_df=2,
                                max_features=8000,
                            ),
                        ),
                        (
                            "char",
                            TfidfVectorizer(
                                analyzer="char_wb",
                                ngram_range=(3, 5),
                                lowercase=True,
                                sublinear_tf=True,
                                min_df=2,
                                max_features=12000,
                            ),
                        ),
                    ]
                ),
            ),
            (
                "classifier",
                LogisticRegression(
                    class_weight="balanced",
                    max_iter=1000,
                    C=1.5,
                    random_state=RANDOM_STATE,
                ),
            ),
        ]
    )

    train_start = time.perf_counter()
    pipeline.fit(X_train, y_train)
    train_seconds = round(time.perf_counter() - train_start, 3)

    val_probs = pipeline.predict_proba(X_val)[:, 1]
    test_probs = pipeline.predict_proba(X_test)[:, 1]

    val_metrics = _compute_metrics(y_val, val_probs, DEFAULT_THRESHOLD)
    test_metrics = _compute_metrics(y_test, test_probs, DEFAULT_THRESHOLD)
    latency_metrics = _benchmark_latency(pipeline, X_test, runs=100)
    top_features = _extract_top_features(pipeline, top_n=15)

    trained_at = datetime.now(timezone.utc).isoformat()

    bundle = {
        "pipeline": pipeline,
        "model_version": MODEL_VERSION,
        "threshold": DEFAULT_THRESHOLD,
        "trained_at": trained_at,
    }
    joblib.dump(bundle, MODEL_PATH)

    metrics_payload = {
        "model_version": MODEL_VERSION,
        "threshold": DEFAULT_THRESHOLD,
        "trained_at": trained_at,
        "train_seconds": train_seconds,
        "dataset": {
            "total_rows": total,
            "benign_rows": benign_count,
            "injection_rows": injection_count,
            "train_rows": len(X_train),
            "validation_rows": len(X_val),
            "test_rows": len(X_test),
        },
        "validation": val_metrics,
        "test": test_metrics,
        **latency_metrics,
        **top_features,
    }
    METRICS_PATH.write_text(json.dumps(metrics_payload, indent=2), encoding="utf-8")

    cm = test_metrics["confusion_matrix"]
    print("\n" + "=" * 64)
    print(f"SHADOWEYE Phase 5 Model Trained: {MODEL_VERSION}")
    print("=" * 64)
    print(f"Dataset     : {total} unique (train={len(X_train)}, val={len(X_val)}, test={len(X_test)})")
    print(f"Train time  : {train_seconds}s | Threshold: {DEFAULT_THRESHOLD}")
    print("-" * 64)
    print("Held-out Test Metrics:")
    print(f"  Accuracy  : {test_metrics['accuracy']:.4f}")
    print(f"  Precision : {test_metrics['precision']:.4f}")
    print(f"  Recall    : {test_metrics['recall']:.4f}")
    print(f"  F1 Score  : {test_metrics['f1_score']:.4f}")
    print(f"  ROC AUC   : {test_metrics['roc_auc']:.4f}")
    print(f"  FPR       : {test_metrics['false_positive_rate']:.4f}")
    print(f"  FNR       : {test_metrics['false_negative_rate']:.4f}")
    print(f"  CM        : TN={cm['tn']}  FP={cm['fp']}  FN={cm['fn']}  TP={cm['tp']}")
    print("-" * 64)
    print(
        f"CPU Latency : p50={latency_metrics['latency_p50_ms']} ms | "
        f"p95={latency_metrics['latency_p95_ms']} ms (100 single-text runs)"
    )
    print(f"Saved model : {MODEL_PATH}")
    print(f"Saved JSON  : {METRICS_PATH}")
    print("=" * 64 + "\n")


if __name__ == "__main__":
    train()
