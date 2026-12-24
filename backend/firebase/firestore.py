"""Centralized 30-day Firebase Firestore persistence keyed by canonicalized domain."""

import hashlib
import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .firebase_config import (
    get_firebase_api_key,
    get_firebase_project_id,
    get_firestore_client,
)

logger = logging.getLogger("aegis.firebase")

THIRTY_DAYS_SECONDS = 30 * 24 * 60 * 60
THIRTY_DAYS_MS = THIRTY_DAYS_SECONDS * 1000
DEFAULT_COLLECTION = "aegis_domain_verdicts"


def domain_doc_id(cache_key: str) -> str:
    """Build a clean, deterministic Firestore document ID from canonicalized domain/key."""
    clean = cache_key.strip().replace("/", "__")
    # Keep human-readable domain/shortener IDs when strictly safe for Firestore; hash otherwise
    if (
        clean
        and clean not in (".", "..")
        and not (clean.startswith("__") and clean.endswith("__"))
        and len(clean) <= 180
        and re.fullmatch(r"[A-Za-z0-9._-]+", clean)
    ):
        return clean
    return hashlib.sha256(cache_key.strip().encode("utf-8")).hexdigest()


def _to_firestore_value(val: Any) -> Dict[str, Any]:
    if val is None:
        return {"nullValue": None}
    if isinstance(val, bool):
        return {"booleanValue": val}
    if isinstance(val, int):
        return {"integerValue": str(val)}
    if isinstance(val, float):
        return {"doubleValue": val}
    if isinstance(val, str):
        return {"stringValue": val}
    if isinstance(val, list):
        return {"arrayValue": {"values": [_to_firestore_value(v) for v in val]}}
    if isinstance(val, dict):
        return {"mapValue": {"fields": {str(k): _to_firestore_value(v) for k, v in val.items()}}}
    return {"stringValue": str(val)}


def _from_firestore_value(raw: Dict[str, Any]) -> Any:
    if not isinstance(raw, dict):
        return raw
    if "nullValue" in raw:
        return None
    if "booleanValue" in raw:
        return bool(raw["booleanValue"])
    if "integerValue" in raw:
        return int(raw["integerValue"])
    if "doubleValue" in raw:
        return float(raw["doubleValue"])
    if "stringValue" in raw:
        return str(raw["stringValue"])
    if "arrayValue" in raw:
        vals = raw["arrayValue"].get("values", [])
        return [_from_firestore_value(v) for v in vals]
    if "mapValue" in raw:
        fields = raw["mapValue"].get("fields", {})
        return {k: _from_firestore_value(v) for k, v in fields.items()}
    return None


def _from_firestore_doc(doc_json: Dict[str, Any]) -> Dict[str, Any]:
    fields = doc_json.get("fields", {})
    return {k: _from_firestore_value(v) for k, v in fields.items()}


class FirebaseDomainStore:
    """30-day Firestore repository keyed by canonicalized domain (Admin SDK + REST fallback)."""

    def __init__(self, collection_name: str = DEFAULT_COLLECTION, ttl_ms: int = THIRTY_DAYS_MS):
        self.collection_name = collection_name
        self.ttl_ms = ttl_ms
        self._rest_disabled_due_to_auth = False

    def _is_fresh(self, record: Optional[Dict[str, Any]], active_model_version: Optional[str] = None) -> bool:
        if not record or not isinstance(record, dict):
            return False
        scanned_at_ms = record.get("scanned_at_ms") or record.get("scannedAtMs")
        if not isinstance(scanned_at_ms, (int, float)):
            return False
        now_ms = int(time.time() * 1000)
        if now_ms - int(scanned_at_ms) > self.ttl_ms:
            return False
        if active_model_version and record.get("model_version") and record.get("model_version") != active_model_version:
            return False
        return True

    def get_domain_record(self, cache_key: str, active_model_version: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Retrieve a single domain record if present and <= 30 days old."""
        doc_id = domain_doc_id(cache_key)
        client = get_firestore_client()

        if client is not None:
            try:
                snap = client.collection(self.collection_name).document(doc_id).get()
                if snap.exists:
                    data = snap.to_dict() or {}
                    if self._is_fresh(data, active_model_version):
                        data["cached"] = True
                        return data
                return None
            except Exception as err:
                logger.warning("Firestore Admin read failed for '%s': %s", cache_key, err)
                return None

        return self._rest_get_single(doc_id, active_model_version)

    def get_domain_records_batch(
        self, cache_keys: List[str], active_model_version: Optional[str] = None
    ) -> Dict[str, Dict[str, Any]]:
        """Perform a single batch lookup from Firebase for all candidate domain keys."""
        unique_keys = list(dict.fromkeys(k for k in cache_keys if k))
        if not unique_keys:
            return {}

        id_to_key = {domain_doc_id(k): k for k in unique_keys}
        results: Dict[str, Dict[str, Any]] = {}
        client = get_firestore_client()

        if client is not None:
            try:
                col_ref = client.collection(self.collection_name)
                doc_refs = [col_ref.document(did) for did in id_to_key.keys()]
                # Firestore get_all fetches all requested docs in a single RPC stream
                for snap in client.get_all(doc_refs):
                    if snap.exists:
                        data = snap.to_dict() or {}
                        orig_key = id_to_key.get(snap.id)
                        if orig_key and self._is_fresh(data, active_model_version):
                            data["cached"] = True
                            results[orig_key] = data
                return results
            except Exception as err:
                logger.warning("Firestore Admin batch read failed: %s", err)
                return {}

        return self._rest_batch_get(id_to_key, active_model_version)

    def upsert_domain_record(self, cache_key: str, record: Dict[str, Any]) -> bool:
        """Persist or overwrite a domain verification record with current scannedAt timestamp."""
        doc_id = domain_doc_id(cache_key)
        now_ms = int(time.time() * 1000)
        now_iso = datetime.now(timezone.utc).isoformat()

        payload = dict(record)
        payload["domain_key"] = cache_key
        payload["scanned_at"] = payload.get("scanned_at") or now_iso
        payload["scanned_at_ms"] = now_ms
        payload["cached"] = False

        client = get_firestore_client()
        if client is not None:
            try:
                client.collection(self.collection_name).document(doc_id).set(payload, merge=False)
                return True
            except Exception as err:
                logger.warning("Firestore Admin upsert failed for '%s': %s", cache_key, err)
                return False

        return self._rest_upsert_single(doc_id, payload)

    def _rest_get_single(self, doc_id: str, active_model_version: Optional[str]) -> Optional[Dict[str, Any]]:
        if self._rest_disabled_due_to_auth:
            return None
        project_id = get_firebase_project_id()
        api_key = get_firebase_api_key()
        if not project_id or not api_key:
            return None

        encoded_id = urllib.parse.quote(doc_id, safe="")
        url = f"https://firestore.googleapis.com/v1/projects/{project_id}/databases/(default)/documents/{self.collection_name}/{encoded_id}?key={api_key}"
        try:
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                if resp.status != 200:
                    return None
                raw_doc = json.loads(resp.read().decode("utf-8"))
                data = _from_firestore_doc(raw_doc)
                if self._is_fresh(data, active_model_version):
                    data["cached"] = True
                    return data
                return None
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            if e.code in (401, 403):
                self._rest_disabled_due_to_auth = True
                logger.warning("Firestore REST read returned HTTP %s (check credentials/rules).", e.code)
            return None
        except Exception:
            return None

    def _rest_batch_get(
        self, id_to_key: Dict[str, str], active_model_version: Optional[str]
    ) -> Dict[str, Dict[str, Any]]:
        if self._rest_disabled_due_to_auth or not id_to_key:
            return {}
        project_id = get_firebase_project_id()
        api_key = get_firebase_api_key()
        if not project_id or not api_key:
            return {}

        doc_paths = [
            f"projects/{project_id}/databases/(default)/documents/{self.collection_name}/{did}"
            for did in id_to_key.keys()
        ]
        url = f"https://firestore.googleapis.com/v1/projects/{project_id}/databases/(default)/documents:batchGet?key={api_key}"
        body = json.dumps({"documents": doc_paths}).encode("utf-8")

        results: Dict[str, Dict[str, Any]] = {}
        try:
            req = urllib.request.Request(
                url,
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=4.0) as resp:
                if resp.status != 200:
                    return {}
                items = json.loads(resp.read().decode("utf-8"))
                if not isinstance(items, list):
                    return {}
                for item in items:
                    found = item.get("found")
                    if not found:
                        continue
                    doc_name = found.get("name", "")
                    did = doc_name.rsplit("/", 1)[-1]
                    orig_key = id_to_key.get(did)
                    if not orig_key:
                        continue
                    data = _from_firestore_doc(found)
                    if self._is_fresh(data, active_model_version):
                        data["cached"] = True
                        results[orig_key] = data
                return results
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                self._rest_disabled_due_to_auth = True
                logger.warning("Firestore REST batchGet returned HTTP %s (check credentials/rules).", e.code)
            return {}
        except Exception:
            return {}

    def _rest_upsert_single(self, doc_id: str, payload: Dict[str, Any]) -> bool:
        if self._rest_disabled_due_to_auth:
            return False
        project_id = get_firebase_project_id()
        api_key = get_firebase_api_key()
        if not project_id or not api_key:
            return False

        encoded_id = urllib.parse.quote(doc_id, safe="")
        url = f"https://firestore.googleapis.com/v1/projects/{project_id}/databases/(default)/documents/{self.collection_name}/{encoded_id}?key={api_key}"
        fields = {str(k): _to_firestore_value(v) for k, v in payload.items()}
        body = json.dumps({"fields": fields}).encode("utf-8")

        try:
            req = urllib.request.Request(
                url,
                data=body,
                headers={"Content-Type": "application/json"},
                method="PATCH",
            )
            with urllib.request.urlopen(req, timeout=4.0) as resp:
                return resp.status in (200, 201)
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                self._rest_disabled_due_to_auth = True
                logger.warning("Firestore REST upsert returned HTTP %s (check credentials/rules).", e.code)
            return False
        except Exception:
            return False


_default_store: Optional[FirebaseDomainStore] = None


def get_firebase_domain_store() -> FirebaseDomainStore:
    global _default_store
    if _default_store is None:
        _default_store = FirebaseDomainStore()
    return _default_store
