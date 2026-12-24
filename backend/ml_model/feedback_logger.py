import csv
import os
import logging
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from .feature_extractor import (
    decompose_domain,
    extract_enriched_features,
    extract_features,
    AUTHORITY_FEATURE_NAMES,
)

logger = logging.getLogger("aegis.feedback_logger")

DEFAULT_FEEDBACK_CSV = (
    Path(__file__).resolve().parent / "data" / "feedback_dataset.csv"
)

METADATA_COLUMNS = [
    "url",
    "full_hostname",
    "subdomain",
    "registered_domain",
    "suffix",
    "verified_entity",
    "llm_verdict",
    "llm_confidence",
    "ml_probability",
    "ml_prediction",
    "logged_at",
]


def _get_feedback_csv_path(custom_path: Optional[Path] = None) -> Path:
    if custom_path is not None:
        return Path(custom_path)
    env_path = os.getenv("AEGIS_FEEDBACK_CSV_PATH")
    if env_path:
        p = Path(env_path)
        if not p.is_absolute():
            return Path(__file__).resolve().parent.parent / p
        return p
    return DEFAULT_FEEDBACK_CSV


class FeedbackLogger:
    """Thread-safe continuous-learning logger that captures high-confidence LLM
    overrides of initial ML predictions to `feedback_dataset.csv` (and optional Firestore).
    """

    def __init__(
        self,
        csv_path: Optional[Path] = None,
        confidence_threshold: Optional[float] = None,
        firestore_client: Optional[Any] = None,
    ):
        self.csv_path = _get_feedback_csv_path(csv_path)
        self.confidence_threshold = (
            float(confidence_threshold)
            if confidence_threshold is not None
            else float(os.getenv("AEGIS_FEEDBACK_CONFIDENCE_THRESHOLD", "0.85"))
        )
        self.firestore_client = firestore_client
        self._lock = threading.Lock()
        self._seen_keys: set[str] = set()
        self._load_existing_keys()

    def _load_existing_keys(self) -> None:
        if not self.csv_path.exists():
            return
        try:
            with open(self.csv_path, "r", encoding="utf-8", newline="") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    key = f"{row.get('full_hostname', '')}|{row.get('label', '')}"
                    if key != "|":
                        self._seen_keys.add(key)
        except Exception:
            pass

    @staticmethod
    def should_log_override(
        ml_probability: float,
        ml_prediction: int,
        llm_verdict: Optional[str],
        llm_confidence: Optional[float],
        confidence_threshold: float = 0.85,
    ) -> Optional[int]:
        """Return target ground-truth label (0 safe, 1 malicious) if the LLM overrode
        the ML prediction with high confidence (>= threshold), else None.
        """
        if not llm_verdict or llm_confidence is None:
            return None

        verdict_norm = llm_verdict.strip().lower()
        if verdict_norm not in ("safe", "malicious"):
            return None

        if float(llm_confidence) < confidence_threshold:
            return None

        llm_label = 0 if verdict_norm == "safe" else 1
        ml_flagged = int(ml_prediction) == 1 or float(ml_probability) >= 0.30

        # Override cases:
        # 1) ML flagged risk (or suspicious >= 0.30) -> LLM adjudicated benign ("safe", label 0)
        # 2) ML missed benign prediction (prediction == 0) -> LLM adjudicated threat ("malicious", label 1)
        if llm_label == 0 and ml_flagged:
            return 0
        if llm_label == 1 and int(ml_prediction) == 0:
            return 1
        return None

    def log_override(
        self,
        *,
        url: str,
        ml_probability: float,
        ml_prediction: int,
        llm_verdict: Optional[str],
        llm_confidence: Optional[float],
        verified_entity: str = "Unknown",
        domain_age_days: Optional[float] = None,
    ) -> Optional[Dict[str, Any]]:
        """Persist a verified high-confidence LLM override row when criteria are met."""
        target_label = self.should_log_override(
            ml_probability=ml_probability,
            ml_prediction=ml_prediction,
            llm_verdict=llm_verdict,
            llm_confidence=llm_confidence,
            confidence_threshold=self.confidence_threshold,
        )
        if target_label is None:
            return None

        decomp = decompose_domain(url)
        full_hostname = decomp.get("full_hostname", "")
        dedup_key = f"{full_hostname}|{target_label}"

        enriched = extract_enriched_features(url, domain_age_days=domain_age_days)
        lexical_cols = list(extract_features(url).keys())
        fieldnames = METADATA_COLUMNS + lexical_cols + AUTHORITY_FEATURE_NAMES + ["label"]

        row: Dict[str, Any] = {
            "url": url,
            "full_hostname": full_hostname,
            "subdomain": decomp.get("subdomain", ""),
            "registered_domain": decomp.get("registered_domain", ""),
            "suffix": decomp.get("suffix", ""),
            "verified_entity": verified_entity or "Unknown",
            "llm_verdict": str(llm_verdict).strip().lower(),
            "llm_confidence": round(float(llm_confidence), 4),
            "ml_probability": round(float(ml_probability), 6),
            "ml_prediction": int(ml_prediction),
            "logged_at": datetime.now(timezone.utc).isoformat(),
            **enriched,
            "label": target_label,
        }

        with self._lock:
            if dedup_key in self._seen_keys:
                return None

            self.csv_path.parent.mkdir(parents=True, exist_ok=True)
            file_exists = self.csv_path.exists() and self.csv_path.stat().st_size > 0
            with open(self.csv_path, "a", encoding="utf-8", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                if not file_exists:
                    writer.writeheader()
                writer.writerow(row)
            self._seen_keys.add(dedup_key)

        # Optional Firestore collection logging when Firestore client is available
        if self.firestore_client is not None:
            try:
                doc_id = f"{full_hostname}_{target_label}".replace("/", "_")[:120]
                self.firestore_client.collection("aegis_ml_feedback").document(doc_id).set(row)
            except Exception as fb_err:
                logger.warning(f"Optional Firestore feedback logging failed: {fb_err}")

        return row
