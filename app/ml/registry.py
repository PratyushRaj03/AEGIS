"""Versioned ML artifact serialization, integrity validation, and flow inference."""

from __future__ import annotations

import hashlib
import json
from collections import OrderedDict
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock
from typing import Any
from uuid import uuid4

import joblib
import numpy as np
import pandas as pd

from app.core.exceptions import ModelCompatibilityError
from app.core.paths import ensure_within_directory, sanitize_filename_stem
from app.core.security import safe_load_model_bytes, validate_loaded_bundle_types
from app.ml.feature_pipeline import validate_schema_compatibility
from app.schemas.flow_schema import FLOW_SCHEMA_VERSION

_MAX_MODEL_ARTIFACT_BYTES = 512 * 1024 * 1024
_BUNDLE_CACHE_MAX_SIZE = 8
_BUNDLE_CACHE_LOCK = Lock()
_VERIFIED_BUNDLE_CACHE: OrderedDict[tuple[str, str], LoadedModelBundle] = OrderedDict()


def compute_artifact_sha256(path: Path) -> str:
    """Compute SHA-256 checksum for a serialized model artifact."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65_536):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass(slots=True)
class LoadedModelBundle:
    """Validated runtime model bundle ready for flow scoring."""

    model_name: str
    model_version: str
    model_type: str
    algorithm: str
    schema_version: str
    feature_columns: list[str]
    target_classes: list[str]
    decision_threshold: float | None
    preprocessor: Any
    estimator: Any
    label_encoder: Any | None


class ModelRegistry:
    """Saves, loads, and validates versioned scikit-learn bundles on local disk."""

    def __init__(self, models_dir: Path) -> None:
        self.models_dir = models_dir.resolve()
        self.models_dir.mkdir(parents=True, exist_ok=True)

    def save_bundle(
        self,
        *,
        model_name: str,
        model_version: str,
        model_type: str,
        algorithm: str,
        schema_version: str,
        feature_columns: list[str],
        target_classes: list[str],
        decision_threshold: float | None,
        preprocessor: Any,
        estimator: Any,
        label_encoder: Any | None,
        metadata: dict[str, Any],
    ) -> tuple[Path, str, Path]:
        """Serialize model pipeline with SHA-256 and sidecar metadata manifest."""
        validate_schema_compatibility(feature_columns, schema_version)

        safe_name = sanitize_filename_stem(model_name, fallback="aegis_model")
        safe_version = sanitize_filename_stem(model_version, fallback="v1")
        stem = f"{safe_name}_{safe_version}_{uuid4().hex[:8]}"
        artifact_path = ensure_within_directory(
            self.models_dir / f"{stem}.joblib",
            self.models_dir,
            label="model artifact destination",
        )
        metadata_path = ensure_within_directory(
            self.models_dir / f"{stem}.meta.json",
            self.models_dir,
            label="model metadata destination",
        )

        payload = {
            "model_name": model_name,
            "model_version": model_version,
            "model_type": model_type,
            "algorithm": algorithm,
            "schema_version": schema_version,
            "feature_columns": list(feature_columns),
            "target_classes": list(target_classes),
            "decision_threshold": decision_threshold,
            "preprocessor": preprocessor,
            "estimator": estimator,
            "label_encoder": label_encoder,
        }
        joblib.dump(payload, artifact_path, compress=3)
        sha256 = compute_artifact_sha256(artifact_path)

        manifest = {
            "model_name": model_name,
            "model_version": model_version,
            "model_type": model_type,
            "algorithm": algorithm,
            "schema_version": schema_version,
            "feature_columns": list(feature_columns),
            "target_classes": list(target_classes),
            "decision_threshold": decision_threshold,
            "artifact_sha256": sha256,
            "saved_at_utc": datetime.now(UTC).isoformat(timespec="seconds"),
            **metadata,
        }
        metadata_path.write_text(json.dumps(manifest, indent=2, default=str), encoding="utf-8")
        return artifact_path, sha256, metadata_path

    @staticmethod
    def load_and_validate(
        artifact_path: Path | str,
        *,
        expected_sha256: str | None = None,
        allowed_dir: Path | None = None,
        require_sha256: bool = True,
    ) -> LoadedModelBundle:
        """Load a model artifact, enforce path containment and SHA-256, and validate schema."""
        path = Path(artifact_path).expanduser().resolve()
        if allowed_dir is not None:
            resolved_dir = allowed_dir.expanduser().resolve()
            if not path.is_relative_to(resolved_dir):
                raise ModelCompatibilityError(
                    f"Refusing to load model artifact '{path.name}' outside permitted models dir."
                )

        if not path.exists() or not path.is_file():
            raise ModelCompatibilityError(f"Model artifact not found: {path}")

        size_bytes = path.stat().st_size
        if size_bytes <= 0:
            raise ModelCompatibilityError(f"Model artifact '{path.name}' is empty.")
        if size_bytes > _MAX_MODEL_ARTIFACT_BYTES:
            raise ModelCompatibilityError(
                f"Model artifact '{path.name}' exceeds 512 MB safety size limit."
            )

        if require_sha256 and not (expected_sha256 and expected_sha256.strip()):
            raise ModelCompatibilityError(
                f"Missing expected SHA-256 digest for '{path.name}'; "
                "refusing unverified joblib deserialization."
            )

        # Single-read TOCTOU-free verification: hash the exact bytes buffered into memory
        raw_bytes = path.read_bytes()
        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        if expected_sha256 and actual_sha != expected_sha256.strip().lower():
            raise ModelCompatibilityError(
                f"Model artifact checksum mismatch for '{path.name}'."
            )

        cache_key = (str(path), actual_sha)
        with _BUNDLE_CACHE_LOCK:
            cached_bundle = _VERIFIED_BUNDLE_CACHE.get(cache_key)
            if cached_bundle is not None:
                _VERIFIED_BUNDLE_CACHE.move_to_end(cache_key)
                return cached_bundle

        payload = safe_load_model_bytes(raw_bytes, artifact_name=path.name)

        required = {
            "model_name",
            "model_version",
            "model_type",
            "algorithm",
            "schema_version",
            "feature_columns",
            "target_classes",
            "preprocessor",
            "estimator",
        }
        missing = sorted(required - set(payload.keys()))
        if missing:
            raise ModelCompatibilityError(
                f"Model artifact '{path.name}' missing required keys: {missing}"
            )

        validate_schema_compatibility(
            payload["feature_columns"],
            str(payload["schema_version"]),
        )
        validate_loaded_bundle_types(payload, artifact_name=path.name)

        bundle = LoadedModelBundle(
            model_name=str(payload["model_name"]),
            model_version=str(payload["model_version"]),
            model_type=str(payload["model_type"]),
            algorithm=str(payload["algorithm"]),
            schema_version=str(payload["schema_version"]),
            feature_columns=list(payload["feature_columns"]),
            target_classes=list(payload["target_classes"]),
            decision_threshold=payload.get("decision_threshold"),
            preprocessor=payload["preprocessor"],
            estimator=payload["estimator"],
            label_encoder=payload.get("label_encoder"),
        )
        with _BUNDLE_CACHE_LOCK:
            _VERIFIED_BUNDLE_CACHE[cache_key] = bundle
            _VERIFIED_BUNDLE_CACHE.move_to_end(cache_key)
            while len(_VERIFIED_BUNDLE_CACHE) > _BUNDLE_CACHE_MAX_SIZE:
                _VERIFIED_BUNDLE_CACHE.popitem(last=False)
        return bundle

    @staticmethod
    def clear_cache() -> None:
        """Clear verified in-memory model bundle cache."""
        with _BUNDLE_CACHE_LOCK:
            _VERIFIED_BUNDLE_CACHE.clear()


def predict_with_bundle(
    bundle: LoadedModelBundle,
    x_df: pd.DataFrame,
) -> list[dict[str, Any]]:
    """Run inference on schema-aligned flow DataFrame without fabricating probabilities."""
    validate_schema_compatibility(list(x_df.columns), bundle.schema_version)
    if bundle.schema_version != FLOW_SCHEMA_VERSION:
        raise ModelCompatibilityError(
            f"Unsupported bundle schema version: {bundle.schema_version}"
        )
    if x_df.empty:
        return []

    aligned = x_df[bundle.feature_columns]
    x_trans = bundle.preprocessor.transform(aligned)
    results: list[dict[str, Any]] = []

    if bundle.model_type == "supervised":
        proba_matrix: np.ndarray | None = None
        if hasattr(bundle.estimator, "predict_proba"):
            proba_matrix = bundle.estimator.predict_proba(x_trans)

        if (
            len(bundle.target_classes) == 2
            and proba_matrix is not None
            and bundle.decision_threshold is not None
        ):
            pos_idx = 0 if bundle.target_classes[1] == "BENIGN" else 1
            raw_preds = np.where(
                proba_matrix[:, pos_idx] >= bundle.decision_threshold, pos_idx, 1 - pos_idx
            )
        else:
            raw_preds = bundle.estimator.predict(x_trans)

        for row_idx, pred_idx in enumerate(raw_preds):
            cls_idx = int(pred_idx)
            predicted_class = (
                bundle.target_classes[cls_idx]
                if 0 <= cls_idx < len(bundle.target_classes)
                else str(cls_idx)
            )
            conf: float | None = None
            prob_dict: dict[str, float] | None = None
            if proba_matrix is not None:
                row_probs = proba_matrix[row_idx]
                conf = round(float(np.max(row_probs)), 4)
                prob_dict = {
                    cls_name: round(float(prob), 4)
                    for cls_name, prob in zip(bundle.target_classes, row_probs, strict=False)
                }
            results.append(
                {
                    "predicted_class": predicted_class,
                    "anomaly_score": None,
                    "confidence_or_probability": conf,
                    "probabilities": prob_dict,
                    "decision_threshold": bundle.decision_threshold,
                    "schema_compatibility_ok": True,
                }
            )
    else:
        scores = -bundle.estimator.decision_function(x_trans)
        raw_preds = bundle.estimator.predict(x_trans)
        for score, raw_flag in zip(scores, raw_preds, strict=False):
            predicted_class = "ANOMALOUS" if int(raw_flag) == -1 else "NORMAL"
            results.append(
                {
                    "predicted_class": predicted_class,
                    "anomaly_score": round(float(score), 4),
                    "confidence_or_probability": None,
                    "probabilities": None,
                    "decision_threshold": bundle.decision_threshold,
                    "schema_compatibility_ok": True,
                }
            )

    return results
