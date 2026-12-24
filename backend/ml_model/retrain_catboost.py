"""Continuous-learning CatBoost retraining script for Project Aegis.

Merges high-confidence LLM-adjudicated overrides from `feedback_dataset.csv`
with an optional base training dataset CSV/Parquet (applying sample weighting so
newly corrected subdomain false positives and misses carry strong training signal)
and writes an updated CatBoost model artifact + metadata for `ml_model.model_loader`.
"""

import argparse
import json
import os
import tempfile
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score
from sklearn.model_selection import train_test_split

from .feature_extractor import (
    AUTHORITY_FEATURE_NAMES,
    extract_enriched_features,
    extract_features,
)
from .model_loader import clear_model_cache

DEFAULT_FEEDBACK_PATH = Path(__file__).resolve().parent / "data" / "feedback_dataset.csv"
DEFAULT_OUTPUT_DIR = Path(__file__).resolve().parent / "existing_model"
DEFAULT_CATBOOST_MODEL_PATH = DEFAULT_OUTPUT_DIR / "phishguard_catboost.cbm"
DEFAULT_CATBOOST_META_PATH = DEFAULT_OUTPUT_DIR / "phishguard_catboost_meta.json"

SAMPLE_LEXICAL_KEYS = list(extract_features("https://example.com").keys())
CATBOOST_FEATURE_COLUMNS = SAMPLE_LEXICAL_KEYS + AUTHORITY_FEATURE_NAMES


def _load_table(path: Path) -> pd.DataFrame:
    suffix = path.suffix.lower()
    if suffix == ".parquet":
        return pd.read_parquet(path)
    return pd.read_csv(path)


def _prepare_dataset_frame(
    df: pd.DataFrame,
    *,
    is_feedback: bool,
    sample_weight: float,
) -> Tuple[pd.DataFrame, pd.Series, np.ndarray]:
    if df.empty:
        return (
            pd.DataFrame(columns=CATBOOST_FEATURE_COLUMNS),
            pd.Series(dtype=int),
            np.array([], dtype=float),
        )

    if "label" not in df.columns:
        raise ValueError("Dataset must contain a binary 'label' column (0=safe, 1=malicious).")

    work = df.copy()

    # If a raw base dataset only has URLs and labels, extract lexical + subdomain_depth features
    missing_lexical = [col for col in SAMPLE_LEXICAL_KEYS if col not in work.columns]
    if missing_lexical and "url" in work.columns:
        extracted_rows = []
        for idx, row in work.iterrows():
            age = row["domain_age_days"] if "domain_age_days" in work.columns and pd.notna(row["domain_age_days"]) else None
            extracted_rows.append(extract_enriched_features(str(row["url"]), domain_age_days=age))
        extracted_df = pd.DataFrame(extracted_rows, index=work.index)
        for col in CATBOOST_FEATURE_COLUMNS:
            if col not in work.columns:
                work[col] = extracted_df[col]
    elif missing_lexical:
        raise ValueError(
            f"Dataset is missing required feature columns and 'url' column: {missing_lexical[:5]}..."
        )

    if "domain_age_days" not in work.columns:
        work["domain_age_days"] = -1.0
    if "is_established_domain" not in work.columns:
        ages = pd.to_numeric(work["domain_age_days"], errors="coerce").fillna(-1.0)
        work["is_established_domain"] = (ages > 365.0).astype(int)
    if "subdomain_depth" not in work.columns:
        work["subdomain_depth"] = pd.to_numeric(work.get("num_subdomains", 0), errors="coerce").fillna(0).astype(int)

    X = work[CATBOOST_FEATURE_COLUMNS].apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], 0).fillna(-1.0)
    y = pd.to_numeric(work["label"], errors="raise").astype(int)
    weights = np.full(len(work), float(sample_weight), dtype=float)
    return X, y, weights


def retrain_catboost(
    feedback_csv: Path = DEFAULT_FEEDBACK_PATH,
    original_data_path: Optional[Path] = None,
    output_model_path: Path = DEFAULT_CATBOOST_MODEL_PATH,
    output_meta_path: Path = DEFAULT_CATBOOST_META_PATH,
    feedback_weight: float = 10.0,
    base_weight: float = 1.0,
    threshold: float = 0.5,
    iterations: int = 350,
    learning_rate: float = 0.08,
    depth: int = 6,
    random_seed: int = 42,
) -> Dict[str, Any]:
    """Train or retrain a CatBoostClassifier by merging `feedback_dataset.csv`
    with an optional base dataset using strong sample weighting on feedback rows.
    """
    from catboost import CatBoostClassifier

    frames: List[pd.DataFrame] = []
    targets: List[pd.Series] = []
    weights_list: List[np.ndarray] = []
    original_count = 0
    feedback_count = 0

    if original_data_path is not None and Path(original_data_path).exists():
        orig_df = _load_table(Path(original_data_path))
        X_orig, y_orig, w_orig = _prepare_dataset_frame(
            orig_df, is_feedback=False, sample_weight=base_weight
        )
        if not X_orig.empty:
            frames.append(X_orig)
            targets.append(y_orig)
            weights_list.append(w_orig)
            original_count = len(X_orig)

    feedback_path = Path(feedback_csv)
    if feedback_path.exists() and feedback_path.stat().st_size > 0:
        fb_df = _load_table(feedback_path)
        X_fb, y_fb, w_fb = _prepare_dataset_frame(
            fb_df, is_feedback=True, sample_weight=feedback_weight
        )
        if not X_fb.empty:
            frames.append(X_fb)
            targets.append(y_fb)
            weights_list.append(w_fb)
            feedback_count = len(X_fb)

    if not frames:
        raise ValueError(
            f"No training samples found. Provide non-empty feedback CSV ({feedback_path}) "
            "or --original-data dataset."
        )

    X_all = pd.concat(frames, axis=0, ignore_index=True)
    y_all = pd.concat(targets, axis=0, ignore_index=True)
    sample_weights = np.concatenate(weights_list, axis=0)

    unique_classes = sorted(y_all.unique().tolist())
    if len(unique_classes) < 2:
        raise ValueError(
            f"CatBoost training requires at least 2 classes (0 and 1), found {unique_classes}. "
            "Include --original-data or collect feedback overrides for both classes."
        )

    metrics: Dict[str, Any] = {
        "total_samples": int(len(X_all)),
        "original_samples": int(original_count),
        "feedback_samples": int(feedback_count),
        "feedback_weight": float(feedback_weight),
    }

    # Evaluate on stratified holdout when class counts allow
    class_counts = y_all.value_counts()
    if len(X_all) >= 20 and int(class_counts.min()) >= 4:
        X_train, X_val, y_train, y_val, w_train, _ = train_test_split(
            X_all, y_all, sample_weights, test_size=0.2, stratify=y_all, random_state=random_seed
        )
        eval_model = CatBoostClassifier(
            iterations=iterations,
            learning_rate=learning_rate,
            depth=depth,
            loss_function="Logloss",
            eval_metric="AUC",
            random_seed=random_seed,
            verbose=False,
        )
        eval_model.fit(X_train, y_train, sample_weight=w_train)
        val_probs = eval_model.predict_proba(X_val)[:, 1]
        val_preds = (val_probs >= threshold).astype(int)
        metrics.update({
            "val_accuracy": round(float(accuracy_score(y_val, val_preds)), 4),
            "val_precision": round(float(precision_score(y_val, val_preds, zero_division=0)), 4),
            "val_recall": round(float(recall_score(y_val, val_preds, zero_division=0)), 4),
            "val_f1": round(float(f1_score(y_val, val_preds, zero_division=0)), 4),
            "val_roc_auc": round(float(roc_auc_score(y_val, val_probs)), 4) if len(y_val.unique()) > 1 else None,
        })

    # Fit final production CatBoost model on all weighted data
    final_model = CatBoostClassifier(
        iterations=iterations,
        learning_rate=learning_rate,
        depth=depth,
        loss_function="Logloss",
        random_seed=random_seed,
        verbose=False,
    )
    final_model.fit(X_all, y_all, sample_weight=sample_weights)

    output_model_path = Path(output_model_path)
    output_meta_path = Path(output_meta_path)
    output_model_path.parent.mkdir(parents=True, exist_ok=True)

    # Atomic write for model & metadata
    with tempfile.NamedTemporaryFile(
        dir=str(output_model_path.parent), suffix=".cbm", delete=False
    ) as tmp_m:
        tmp_model_name = tmp_m.name
    try:
        final_model.save_model(tmp_model_name)
        os.replace(tmp_model_name, output_model_path)
    except Exception:
        if os.path.exists(tmp_model_name):
            os.remove(tmp_model_name)
        raise

    metadata = {
        "model_type": "catboost",
        "model_version": "catboost_v1",
        "feature_names": CATBOOST_FEATURE_COLUMNS,
        "threshold": float(threshold),
        "metrics": metrics,
    }
    output_meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    clear_model_cache()
    return {
        "model_path": str(output_model_path),
        "meta_path": str(output_meta_path),
        **metadata,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Retrain AEGIS CatBoost URL classifier with LLM feedback.")
    parser.add_argument("--feedback", type=Path, default=DEFAULT_FEEDBACK_PATH, help="Path to feedback_dataset.csv")
    parser.add_argument("--original-data", type=Path, default=None, help="Optional path to original training CSV/Parquet")
    parser.add_argument("--output-model", type=Path, default=DEFAULT_CATBOOST_MODEL_PATH, help="Output .cbm path")
    parser.add_argument("--output-meta", type=Path, default=DEFAULT_CATBOOST_META_PATH, help="Output metadata JSON path")
    parser.add_argument("--feedback-weight", type=float, default=10.0, help="Sample weight for LLM feedback rows")
    parser.add_argument("--base-weight", type=float, default=1.0, help="Sample weight for base dataset rows")
    parser.add_argument("--threshold", type=float, default=0.5, help="Decision probability threshold")
    parser.add_argument("--iterations", type=int, default=350, help="CatBoost boosting iterations")
    args = parser.parse_args()

    result = retrain_catboost(
        feedback_csv=args.feedback,
        original_data_path=args.original_data,
        output_model_path=args.output_model,
        output_meta_path=args.output_meta,
        feedback_weight=args.feedback_weight,
        base_weight=args.base_weight,
        threshold=args.threshold,
        iterations=args.iterations,
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
