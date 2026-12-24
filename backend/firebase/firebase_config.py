"""Firebase / Firestore client initialization reusing existing environment configuration."""

import logging
import os
from pathlib import Path
from typing import Optional, Any

logger = logging.getLogger("aegis.firebase")

_firestore_client: Optional[Any] = None
_init_attempted: bool = False


def get_firebase_project_id() -> str:
    return (os.getenv("FIREBASE_PROJECT_ID") or "").strip()


def get_firebase_api_key() -> str:
    return (os.getenv("FIREBASE_API_KEY") or "").strip()


def get_firestore_client() -> Optional[Any]:
    """Return a singleton google.cloud.firestore.Client if Admin SDK / ADC credentials exist."""
    global _firestore_client, _init_attempted
    if _firestore_client is not None:
        return _firestore_client
    if _init_attempted:
        return None

    _init_attempted = True
    project_id = get_firebase_project_id()
    if not project_id:
        return None

    cred_path = (os.getenv("FIREBASE_CREDENTIALS_PATH") or os.getenv("GOOGLE_APPLICATION_CREDENTIALS") or "").strip()

    try:
        import firebase_admin
        from firebase_admin import credentials, firestore

        if not firebase_admin._apps:
            if cred_path and Path(cred_path).is_file():
                cred = credentials.Certificate(cred_path)
                firebase_admin.initialize_app(cred, {"projectId": project_id})
            elif os.getenv("GOOGLE_APPLICATION_CREDENTIALS"):
                firebase_admin.initialize_app(options={"projectId": project_id})
            else:
                # No local service account file configured; skip Admin init and allow REST fallback
                return None

        _firestore_client = firestore.client()
        logger.info("Initialized Firebase Admin Firestore client for project '%s'.", project_id)
        return _firestore_client
    except Exception as err:
        logger.warning("Firebase Admin Firestore initialization skipped/failed: %s", err)
        return None


def reset_firestore_client() -> None:
    """Reset cached client reference (used in tests)."""
    global _firestore_client, _init_attempted
    _firestore_client = None
    _init_attempted = False
