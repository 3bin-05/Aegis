from typing import Dict, Any, Optional
from pathlib import Path
import pandas as pd
import numpy as np

from .model_loader import get_loaded_model
from .feature_extractor import (
    feature_frame,
    canonicalize_domain_target,
    decompose_domain,
    extract_enriched_features,
    summarize_triggered_lexical_features,
)
from .exceptions import (
    InvalidURLError,
    IncompatibleSchemaError,
    PredictionError,
)

MODEL_VERSION = "xgboost_v6"


def predict_url(
    url: str,
    model_path: Optional[Path] = None,
    domain_age_days: Optional[float] = None,
) -> Dict[str, Any]:
    """Predict whether a URL is BENIGN or PHISHING using active CatBoost (if trained)
    or XGBoost V6 fallback, plus domain decomposition and triggered lexical attribution.
    """
    artifact = get_loaded_model(model_path=model_path)

    feature_names = artifact["feature_names"]
    selector = artifact.get("selector")
    model = artifact["model"]
    threshold = float(artifact["threshold"])
    model_type = artifact.get("model_type", "xgboost_v6")
    active_version = artifact.get("model_version", MODEL_VERSION)

    try:
        canonical = canonicalize_domain_target(url)
        target_for_ml = canonical["analysis_url"]
        decomp = decompose_domain(target_for_ml)
        if model_type == "catboost":
            enriched = extract_enriched_features(target_for_ml, domain_age_days=domain_age_days)
            features = pd.DataFrame([enriched]).replace([np.inf, -np.inf], 0).fillna(-1.0)
        else:
            features = feature_frame(target_for_ml)
            enriched = features.iloc[0].to_dict()
            enriched["subdomain_depth"] = decomp["subdomain_depth"]
    except InvalidURLError:
        raise
    except Exception as e:
        raise PredictionError(f"Failed to extract features for URL: {str(e)}") from e

    missing_features = set(feature_names) - set(features.columns)
    if missing_features:
        raise IncompatibleSchemaError(
            f"Extracted features are missing expected columns: {sorted(missing_features)}"
        )

    # Reindex columns to ensure exact feature ordering expected by saved model
    aligned_features = features.reindex(columns=feature_names, fill_value=0)

    try:
        if model_type == "catboost" or selector is None:
            proba_array = model.predict_proba(aligned_features)
        else:
            selected_features = selector.transform(aligned_features)
            proba_array = model.predict_proba(selected_features)
        probability = float(proba_array[0][1])
    except Exception as e:
        raise PredictionError(f"Model prediction inference failed: {str(e)}") from e

    prediction = int(probability >= threshold)
    label = "PHISHING" if prediction == 1 else "BENIGN"

    return {
        "prediction": prediction,
        "label": label,
        "probability": probability,
        "threshold": threshold,
        "model_version": active_version,
        "domain_decomposition": decomp,
        "triggered_features": summarize_triggered_lexical_features(enriched),
    }