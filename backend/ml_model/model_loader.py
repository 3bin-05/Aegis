import json
from pathlib import Path
import threading
from typing import Dict, Any, Optional

import joblib

try:
    from catboost import CatBoostClassifier
except ImportError:
    CatBoostClassifier = None

from .exceptions import (
    ModelNotFoundError,
    CorruptModelError,
    InvalidArtifactError,
)

DEFAULT_MODEL_PATH = (
    Path(__file__).resolve().parent
    / "existing_model"
    / "phishguard_xgb_v6.joblib"
)

DEFAULT_CATBOOST_MODEL_PATH = (
    Path(__file__).resolve().parent
    / "existing_model"
    / "phishguard_catboost.cbm"
)

DEFAULT_CATBOOST_META_PATH = (
    Path(__file__).resolve().parent
    / "existing_model"
    / "phishguard_catboost_meta.json"
)

REQUIRED_ARTIFACT_KEYS = {
    "model",
    "selector",
    "feature_names",
    "threshold",
}

_cached_artifact: Optional[Dict[str, Any]] = None
_model_lock = threading.Lock()


def validate_artifact(artifact: Any) -> Dict[str, Any]:
    """Validate that the loaded artifact is a dictionary with all required keys and methods."""
    if not isinstance(artifact, dict):
        raise InvalidArtifactError(
            f"Expected model artifact to be a dict, got {type(artifact).__name__}"
        )

    if artifact.get("model_type") == "catboost":
        if not hasattr(artifact.get("model"), "predict_proba"):
            raise InvalidArtifactError("CatBoost model object lacks 'predict_proba' method.")
        if not isinstance(artifact.get("feature_names"), list) or not artifact["feature_names"]:
            raise InvalidArtifactError("CatBoost artifact 'feature_names' must be a non-empty list.")
        return artifact

    missing_keys = REQUIRED_ARTIFACT_KEYS - set(artifact.keys())
    if missing_keys:
        raise InvalidArtifactError(
            f"Model artifact is missing required keys: {sorted(missing_keys)}"
        )

    if not hasattr(artifact["model"], "predict_proba"):
        raise InvalidArtifactError(
            "Model object inside artifact lacks 'predict_proba' method."
        )

    if not hasattr(artifact["selector"], "transform"):
        raise InvalidArtifactError(
            "Selector object inside artifact lacks 'transform' method."
        )

    if not isinstance(artifact["feature_names"], list) or not artifact["feature_names"]:
        raise InvalidArtifactError(
            "Artifact 'feature_names' must be a non-empty list."
        )

    artifact.setdefault("model_type", "xgboost_v6")
    artifact.setdefault("model_version", "xgboost_v6")
    return artifact


def _load_catboost_artifact(model_path: Path, meta_path: Optional[Path] = None) -> Dict[str, Any]:
    if CatBoostClassifier is None:
        raise CorruptModelError("catboost package is not installed in this environment.")

    resolved_meta = meta_path or model_path.with_name(f"{model_path.stem}_meta.json")
    if not resolved_meta.exists():
        resolved_meta = DEFAULT_CATBOOST_META_PATH

    try:
        cb_model = CatBoostClassifier()
        cb_model.load_model(str(model_path))
        meta: Dict[str, Any] = {}
        if resolved_meta.exists():
            meta = json.loads(resolved_meta.read_text(encoding="utf-8"))
        artifact = {
            "model_type": "catboost",
            "model_version": meta.get("model_version", "catboost_v1"),
            "model": cb_model,
            "selector": None,
            "feature_names": meta.get("feature_names") or list(getattr(cb_model, "feature_names_", []) or []),
            "threshold": float(meta.get("threshold", 0.5)),
            "metrics": meta.get("metrics", {}),
        }
    except Exception as e:
        raise CorruptModelError(
            f"Failed to load CatBoost model artifact from {model_path}: {str(e)}"
        ) from e

    return validate_artifact(artifact)


def load_model(model_path: Optional[Path] = None) -> Dict[str, Any]:
    """Load the active CatBoost (.cbm) model if trained, otherwise fall back to XGBoost V6 (.joblib)."""
    if model_path is None:
        if DEFAULT_CATBOOST_MODEL_PATH.exists() and DEFAULT_CATBOOST_META_PATH.exists():
            return _load_catboost_artifact(DEFAULT_CATBOOST_MODEL_PATH, DEFAULT_CATBOOST_META_PATH)
        target_path = DEFAULT_MODEL_PATH
    else:
        target_path = Path(model_path)

    if not target_path.exists():
        raise ModelNotFoundError(
            f"Model artifact file not found at: {target_path}"
        )

    if target_path.suffix.lower() == ".cbm":
        return _load_catboost_artifact(target_path)

    try:
        artifact = joblib.load(target_path)
    except Exception as e:
        raise CorruptModelError(
            f"Failed to deserialise model artifact from {target_path}: {str(e)}"
        ) from e

    return validate_artifact(artifact)


def get_loaded_model(
    model_path: Optional[Path] = None, force_reload: bool = False
) -> Dict[str, Any]:
    """Retrieve the cached model artifact, loading it lazily if not already cached."""
    global _cached_artifact

    if _cached_artifact is not None and not force_reload and model_path is None:
        return _cached_artifact

    with _model_lock:
        if _cached_artifact is None or force_reload or model_path is not None:
            loaded = load_model(model_path)
            if model_path is None:
                _cached_artifact = loaded
            return loaded
        return _cached_artifact


def clear_model_cache() -> None:
    """Clear cached model artifact (used for testing)."""
    global _cached_artifact
    with _model_lock:
        _cached_artifact = None