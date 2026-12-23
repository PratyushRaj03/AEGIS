"""ML experiment orchestration, model registry management, and flow inference service."""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from threading import Event
from typing import Any
from uuid import uuid4

import pandas as pd
from sqlalchemy import select

from app.config.logging_config import get_logger, redact_nested_value, redact_sensitive_text
from app.core.exceptions import MLError, ModelCompatibilityError, WorkerCancelledError
from app.core.paths import AppPaths, ensure_within_directory
from app.core.security import run_best_effort
from app.database.database import DatabaseManager
from app.database.models.phase9 import ThreatIntelIOCRecord
from app.database.models.phase10 import (
    CuratedTrainingSampleRecord,
    IncidentRiskAssessmentRecord,
    RuleMatchRecord,
)
from app.database.models.telemetry import FlowFeature, NetworkFlow
from app.datasets.inspector import load_csv_dataframe
from app.datasets.normalizer import DatasetNormalizer
from app.ml.advanced_evaluation import evaluate_model_comprehensive
from app.ml.cross_dataset import evaluate_model_cross_dataset
from app.ml.feature_pipeline import extract_features_from_network_flows, prepare_dataset_frame
from app.ml.generalization import run_generalization_benchmark_suite
from app.ml.registry import ModelRegistry, compute_artifact_sha256, predict_with_bundle
from app.ml.trainer import TrainingConfig, train_ml_pipeline
from app.schemas.flow_schema import FLOW_SCHEMA_VERSION

logger = get_logger("services.ml")


class MLService:
    """Coordinates reproducible ML training, evaluation, model validation, and flow inference."""

    def __init__(self, database: DatabaseManager, paths: AppPaths) -> None:
        self._database = database
        self._paths = paths
        self._registry = ModelRegistry(paths.models_dir)

    def _resolve_safe_dataset_path(self, raw_file_path: str) -> Path:
        """Validate stored dataset CSV paths against missing files and directory escape."""
        candidate = Path(raw_file_path)
        resolved = candidate.expanduser().resolve()
        # Managed copies inside data/ must not escape via traversal or symlinks
        raw_text = str(raw_file_path).replace("\\", "/")
        if "data/raw_datasets" in raw_text or self._paths.data_dir.resolve() in resolved.parents:
            try:
                resolved = ensure_within_directory(
                    resolved,
                    self._paths.data_dir,
                    label="dataset storage path",
                )
            except ValueError as exc:
                raise MLError(str(exc)) from exc
        if not resolved.exists() or not resolved.is_file():
            raise MLError(
                f"Dataset source file is missing on disk: {resolved}. "
                "Re-import the CSV dataset before running ML operations."
            )
        if resolved.suffix.lower() != ".csv":
            raise MLError(f"Invalid dataset file extension '{resolved.suffix}'; expected .csv.")
        return resolved

    def list_available_datasets(self, limit: int = 25):
        """Return locally imported datasets available for ML training."""
        return self._database.list_dataset_imports(limit=limit)

    def list_experiments(self, limit: int = 50):
        """Return persisted ML experiments ordered newest first."""
        return self._database.list_ml_experiments(limit=limit)

    def get_experiment(self, experiment_id: int):
        """Return a single MLExperiment record."""
        return self._database.get_ml_experiment(experiment_id)

    def list_models(self, limit: int = 50):
        """Return registered TrainedModel records ordered newest first."""
        return self._database.list_trained_models(limit=limit)

    def get_latest_predictions_by_flow(self, flow_ids: list[int] | None = None):
        """Return latest FlowPrediction mapped by flow_id."""
        return self._database.get_latest_predictions_by_flow(flow_ids=flow_ids)

    def get_latest_predictions_for_model(self, model_id: int, flow_ids: list[int] | None = None):
        """Return latest FlowPrediction per flow_id scoped strictly to one model_id."""
        return self._database.get_predictions_for_model(model_id, flow_ids=flow_ids)

    def select_validated_model(
        self, model_id: int | None = None
    ) -> tuple[Any | None, dict[str, Any] | None]:
        """Select requested or active registered model and enforce SHA-256 + schema check."""
        models = self.list_models(limit=100)
        if not models:
            if model_id is not None:
                raise ModelCompatibilityError(f"Model #{model_id} does not exist.")
            return None, None

        target = None
        if model_id is not None:
            for item in models:
                if item.id == model_id:
                    target = item
                    break
            if target is None:
                raise ModelCompatibilityError(f"Model #{model_id} does not exist.")
        else:
            active = [m for m in models if m.is_active and m.validation_status == "validated"]
            if active:
                target = active[0]
            else:
                validated = [m for m in models if m.validation_status == "validated"]
                target = validated[0] if validated else models[0]

        validation = self.validate_registered_model(target.id)
        return target, validation

    def bootstrap_builtin_models(self) -> dict[str, int]:
        """Seed bundled trusted default models into user data storage when missing."""
        builtin_dir = self._paths.builtin_models_dir
        manifest_path = builtin_dir / "builtin_models_manifest.json"
        if not builtin_dir.is_dir() or not manifest_path.is_file():
            return {"seeded": 0, "skipped": 0, "errors": 0}

        try:
            payload = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.warning("Unable to read built-in models manifest: %s", exc)
            return {"seeded": 0, "skipped": 0, "errors": 1}

        entries = payload.get("models") if isinstance(payload, dict) else None
        if not isinstance(entries, list):
            return {"seeded": 0, "skipped": 0, "errors": 1}

        existing = self._database.list_trained_models(limit=500)
        existing_keys = {(m.model_name, m.model_version) for m in existing}
        active_types = {
            m.model_type for m in existing if m.is_active and m.validation_status == "validated"
        }

        seeded = 0
        skipped = 0
        errors = 0

        for entry in entries:
            if not isinstance(entry, dict):
                errors += 1
                continue
            model_name = str(entry.get("model_name", "")).strip()
            model_version = str(entry.get("model_version", "")).strip()
            artifact_name = str(entry.get("artifact_filename", "")).strip()
            metadata_name = str(entry.get("metadata_filename", "")).strip()
            expected_sha = str(entry.get("artifact_sha256", "")).strip()
            if not model_name or not model_version or not artifact_name or not expected_sha:
                errors += 1
                continue

            if (model_name, model_version) in existing_keys:
                skipped += 1
                continue

            try:
                src_artifact = ensure_within_directory(
                    builtin_dir / artifact_name,
                    builtin_dir,
                    label="built-in model artifact",
                )
                if not src_artifact.is_file():
                    raise ModelCompatibilityError(
                        f"Missing bundled artifact '{artifact_name}' in defaults/models."
                    )
                actual_src_sha = compute_artifact_sha256(src_artifact)
                if actual_src_sha != expected_sha:
                    raise ModelCompatibilityError(
                        f"Bundled model SHA-256 mismatch for '{artifact_name}'."
                    )

                dest_artifact = ensure_within_directory(
                    self._paths.models_dir / artifact_name,
                    self._paths.models_dir,
                    label="user model artifact",
                )
                if not dest_artifact.exists():
                    shutil.copy2(src_artifact, dest_artifact)

                dest_meta_str = ""
                if metadata_name:
                    src_meta = ensure_within_directory(
                        builtin_dir / metadata_name,
                        builtin_dir,
                        label="built-in model metadata",
                    )
                    dest_meta = ensure_within_directory(
                        self._paths.models_dir / metadata_name,
                        self._paths.models_dir,
                        label="user model metadata",
                    )
                    if src_meta.is_file() and not dest_meta.exists():
                        shutil.copy2(src_meta, dest_meta)
                    dest_meta_str = str(dest_meta)

                exp = self._database.create_ml_experiment(
                    dataset_import_id=None,
                    job_id=None,
                    model_name=model_name,
                    model_type=str(entry.get("model_type", "supervised")),
                    algorithm=str(entry.get("algorithm", "random_forest")),
                    dataset_name=str(entry.get("dataset_name", "built-in")),
                    dataset_version=str(entry.get("dataset_version", "built-in")),
                    schema_version=str(entry.get("schema_version", FLOW_SCHEMA_VERSION)),
                    random_seed=int(entry.get("random_seed", 42)),
                    split_strategy=str(entry.get("split_strategy", "auto")),
                    preprocessing_config={
                        "source": "bundled_builtin",
                        "fit_scope": "train_split_only",
                    },
                    training_config={"source": "bundled_builtin", "model_name": model_name},
                )
                self._database.complete_ml_experiment(
                    exp.id,
                    status="completed",
                    train_duration_sec=entry.get("train_duration_sec"),
                    eval_duration_sec=entry.get("eval_duration_sec"),
                    dataset_rows=entry.get("dataset_rows"),
                    feature_count=entry.get("feature_count"),
                    class_distribution=entry.get("class_distribution"),
                    train_metrics=entry.get("train_metrics"),
                    val_metrics=entry.get("val_metrics"),
                    test_metrics=entry.get("test_metrics"),
                    feature_importance=entry.get("feature_importance"),
                    decision_threshold=entry.get("decision_threshold"),
                    leakage_audit=entry.get("leakage_audit"),
                )
                model_type = str(entry.get("model_type", "supervised"))
                want_active = bool(entry.get("is_active", False)) and (
                    model_type not in active_types
                )
                registered = self._database.register_trained_model(
                    experiment_id=exp.id,
                    model_name=model_name,
                    model_type=model_type,
                    algorithm=str(entry.get("algorithm", "random_forest")),
                    schema_version=str(entry.get("schema_version", FLOW_SCHEMA_VERSION)),
                    artifact_path=str(dest_artifact),
                    artifact_sha256=expected_sha,
                    metadata_path=dest_meta_str,
                    dataset_name=str(entry.get("dataset_name", "built-in")),
                    target_classes=list(entry.get("target_classes", [])),
                    feature_columns=list(entry.get("feature_columns", [])),
                    validation_status="validated",
                    summary_metrics=dict(entry.get("summary_metrics", {})),
                    set_active=want_active,
                )
                if registered.is_active:
                    active_types.add(model_type)
                existing_keys.add((registered.model_name, registered.model_version))
                seeded += 1
            except Exception as exc:
                errors += 1
                logger.warning(
                    "Failed to seed built-in model %s %s: %s",
                    model_name,
                    model_version,
                    exc,
                )

        if seeded > 0:
            self._database.record_system_event(
                level="INFO",
                source="services.ml",
                title="Built-In Models Initialized",
                detail=f"Seeded {seeded} bundled validated model(s) into user workspace.",
                is_demo=False,
            )
        return {"seeded": seeded, "skipped": skipped, "errors": errors}

    def audit_persisted_models(self) -> dict[str, Any]:
        """Verify SHA-256 and schema integrity of all persisted models without crashing."""
        models = self.list_models(limit=500)
        validated = 0
        incompatible = 0
        issues: list[str] = []
        for model in models:
            try:
                self.validate_registered_model(model.id)
                validated += 1
            except Exception as exc:
                incompatible += 1
                issues.append(f"{model.model_name} {model.model_version}: {exc}")
        if incompatible > 0:
            logger.warning(
                "Detected %d incompatible or missing model artifact(s): %s",
                incompatible,
                "; ".join(issues[:3]),
            )
            self._database.record_system_event(
                level="WARNING",
                source="services.ml",
                title="Model Integrity Check Flagged Missing or Invalid Artifacts",
                detail="; ".join(issues[:4]),
                is_demo=False,
            )
        return {
            "total": len(models),
            "validated": validated,
            "incompatible": incompatible,
            "issues": issues,
        }

    def train_from_dataset_import(
        self,
        import_id: int,
        config: TrainingConfig,
        *,
        set_active: bool = True,
        progress_callback: Callable[[int, str], None] | None = None,
        cancel_event: Event | None = None,
    ) -> dict[str, Any]:
        """Train and evaluate an ML model from a locally imported CSV dataset."""
        imp = self._database.get_dataset_import(import_id)
        if imp is None:
            raise MLError(f"Dataset import #{import_id} was not found.")

        source_path = self._resolve_safe_dataset_path(imp.raw_file_path)

        job = self._database.create_processing_job(
            job_type="ml_training",
            target_name=f"{config.model_name} ({config.algorithm})",
            source_path=str(source_path),
        )
        exp = self._database.create_ml_experiment(
            dataset_import_id=imp.id,
            job_id=job.id,
            model_name=config.model_name,
            model_type=config.model_type,
            algorithm=config.algorithm,
            dataset_name=imp.dataset_key,
            dataset_version=imp.file_name,
            schema_version=FLOW_SCHEMA_VERSION,
            random_seed=config.random_seed,
            split_strategy=config.split_strategy,
            preprocessing_config={
                "schema_version": FLOW_SCHEMA_VERSION,
                "scale_numeric": config.scale_numeric,
                "deduplicate_before_split": config.deduplicate_before_split,
                "fit_scope": "train_split_only",
            },
            training_config=config.model_dump(),
        )

        def _report(pct: int, msg: str) -> None:
            self._database.update_processing_job(job.id, progress_pct=pct)
            if progress_callback is not None:
                progress_callback(pct, msg)

        try:
            _report(5, f"Loading dataset '{imp.file_name}' from local storage...")
            df = load_csv_dataframe(source_path, cancel_event=cancel_event)

            result = train_ml_pipeline(
                df,
                dataset_key=imp.dataset_key,
                config=config,
                label_column=imp.label_column,
                progress_callback=_report,
                cancel_event=cancel_event,
            )

            prep_audit = result.schema_report.get("preprocessing_audit", {})
            logger.info(
                "Preprocessing audit for %s: original=%s retained=%s rejected=%s "
                "zero_duration=%s schema=%s features=%s",
                imp.file_name,
                prep_audit.get("original_rows"),
                prep_audit.get("rows_retained"),
                prep_audit.get("rows_rejected"),
                prep_audit.get("zero_duration_flows"),
                prep_audit.get("schema_version"),
                prep_audit.get("final_feature_count"),
            )

            existing_same_name = [
                m
                for m in self._database.list_trained_models(limit=200)
                if m.model_name == config.model_name
            ]
            next_version = f"v{len(existing_same_name) + 1}"

            artifact_path, sha256, metadata_path = self._registry.save_bundle(
                model_name=config.model_name,
                model_version=next_version,
                model_type=config.model_type,
                algorithm=config.algorithm,
                schema_version=result.schema_version,
                feature_columns=result.feature_columns,
                target_classes=result.target_classes,
                decision_threshold=result.decision_threshold,
                preprocessor=result.preprocessor,
                estimator=result.estimator,
                label_encoder=result.label_encoder,
                metadata={
                    "experiment_uid": exp.experiment_uid,
                    "dataset_key": imp.dataset_key,
                    "dataset_file": imp.file_name,
                    "random_seed": config.random_seed,
                    "preprocessing_audit": prep_audit,
                    "val_metrics": result.val_metrics,
                    "test_metrics": result.test_metrics,
                },
            )

            summary_metrics = {
                "val_f1_weighted": result.val_metrics.get("f1_weighted"),
                "test_f1_weighted": result.test_metrics.get("f1_weighted"),
                "test_accuracy": result.test_metrics.get("accuracy"),
                "test_roc_auc": result.test_metrics.get("roc_auc"),
                "test_anomaly_rate": result.test_metrics.get("anomaly_rate"),
            }
            registered = self._database.register_trained_model(
                experiment_id=exp.id,
                model_name=config.model_name,
                model_type=config.model_type,
                algorithm=config.algorithm,
                schema_version=result.schema_version,
                artifact_path=str(artifact_path),
                artifact_sha256=sha256,
                metadata_path=str(metadata_path),
                dataset_name=f"{imp.dataset_key}:{imp.file_name}",
                target_classes=result.target_classes,
                feature_columns=result.feature_columns,
                validation_status="validated",
                summary_metrics=summary_metrics,
                set_active=set_active,
            )

            self._database.complete_ml_experiment(
                exp.id,
                status="completed",
                train_duration_sec=result.train_duration_sec,
                eval_duration_sec=result.eval_duration_sec,
                dataset_rows=result.dataset_rows_used,
                feature_count=len(result.feature_columns),
                class_distribution=result.class_distribution,
                train_metrics=result.train_metrics,
                val_metrics=result.val_metrics,
                test_metrics=result.test_metrics,
                feature_importance=result.feature_importance,
                decision_threshold=result.decision_threshold,
                leakage_audit=result.leakage_audit.to_dict(),
                preprocessing_config={
                    "schema_version": FLOW_SCHEMA_VERSION,
                    "scale_numeric": config.scale_numeric,
                    "deduplicate_before_split": config.deduplicate_before_split,
                    "fit_scope": "train_split_only",
                    "preprocessing_audit": prep_audit,
                },
            )
            self._database.update_processing_job(
                job.id,
                status="completed",
                progress_pct=100,
                items_processed=result.dataset_rows_used,
                items_total=result.dataset_rows_used,
                completed=True,
            )
            self._database.record_system_event(
                level="INFO",
                source="services.ml",
                title=f"Model Trained: {registered.model_name} {registered.model_version}",
                detail=(
                    f"{config.algorithm} ({config.model_type}) trained on {imp.file_name} "
                    f"[{result.dataset_rows_used} rows, "
                    f"split={result.leakage_audit.applied_strategy}]."
                ),
                is_demo=False,
            )
            _report(100, f"Training complete: {registered.model_name} {registered.model_version}")

            return {
                "experiment_id": exp.id,
                "model_id": registered.id,
                "model_name": registered.model_name,
                "model_version": registered.model_version,
                "model_type": registered.model_type,
                "algorithm": registered.algorithm,
                "artifact_path": registered.artifact_path,
                "preprocessing_audit": prep_audit,
                "test_metrics": result.test_metrics,
            }

        except WorkerCancelledError as exc:
            safe_err = redact_sensitive_text(str(exc))
            run_best_effort(
                logger,
                "complete_ml_experiment(cancelled)",
                self._database.complete_ml_experiment,
                exp.id,
                status="cancelled",
                error_message=safe_err,
            )
            run_best_effort(
                logger,
                "update_processing_job(cancelled)",
                self._database.update_processing_job,
                job.id,
                status="cancelled",
                error_message=safe_err,
                completed=True,
            )
            run_best_effort(
                logger,
                "record_system_event(ml_cancelled)",
                self._database.record_system_event,
                level="WARNING",
                source="services.ml",
                title=f"ML Training Cancelled: {config.model_name}",
                detail=safe_err,
                is_demo=False,
            )
            raise
        except Exception as exc:
            safe_err = redact_sensitive_text(str(exc))
            run_best_effort(
                logger,
                "complete_ml_experiment(failed)",
                self._database.complete_ml_experiment,
                exp.id,
                status="failed",
                error_message=safe_err,
            )
            run_best_effort(
                logger,
                "update_processing_job(failed)",
                self._database.update_processing_job,
                job.id,
                status="failed",
                error_message=safe_err,
                completed=True,
            )
            run_best_effort(
                logger,
                "record_system_event(ml_failed)",
                self._database.record_system_event,
                level="ERROR",
                source="services.ml",
                title=f"ML Training Failed: {config.model_name}",
                detail=safe_err,
                is_demo=False,
            )
            logger.error("ML training failed for %s: %s", config.model_name, safe_err)
            if isinstance(exc, MLError):
                raise
            raise MLError(safe_err) from exc

    def _load_validated_bundle_for_record(self, model: Any):
        """Load a registered model bundle with containment, SHA-256, and DB cross-check."""
        bundle = ModelRegistry.load_and_validate(
            model.artifact_path,
            expected_sha256=model.artifact_sha256,
            allowed_dir=self._paths.models_dir,
        )
        if (
            bundle.model_name != model.model_name
            or bundle.model_version != model.model_version
            or bundle.model_type != model.model_type
            or bundle.schema_version != model.schema_version
        ):
            raise ModelCompatibilityError(
                f"Model metadata mismatch between SQLite record (#{model.id}) and "
                f"serialized artifact '{Path(model.artifact_path).name}'."
            )
        return bundle

    def validate_registered_model(self, model_id: int) -> dict[str, Any]:
        """Validate model artifact integrity and schema compatibility."""
        model = self._database.get_trained_model(model_id)
        if model is None:
            raise ModelCompatibilityError(f"Model #{model_id} does not exist.")
        try:
            bundle = self._load_validated_bundle_for_record(model)
            self._database.update_model_validation_status(model.id, validation_status="validated")
            return {
                "model_id": model.id,
                "model_name": bundle.model_name,
                "model_version": bundle.model_version,
                "algorithm": model.algorithm,
                "sha256": model.artifact_sha256,
                "schema_version": bundle.schema_version,
                "validation_status": "validated",
            }
        except ModelCompatibilityError as exc:
            self._database.update_model_validation_status(
                model.id, validation_status="incompatible", is_active=False
            )
            raise ModelCompatibilityError(str(exc)) from exc

    def set_active_model(self, model_id: int) -> dict[str, Any]:
        """Validate and mark a trained model as active for its model type."""
        info = self.validate_registered_model(model_id)
        self._database.update_model_validation_status(
            model_id, validation_status="validated", is_active=True
        )
        return info

    def evaluate_network_flows(
        self,
        model_id: int,
        flow_ids: list[int] | None = None,
        *,
        capture_id: int | None = None,
        flow_limit: int = 500,
        force_re_evaluate: bool = False,
        progress_callback: Callable[[int, str], None] | None = None,
        cancel_event: Event | None = None,
    ) -> dict[str, Any]:
        """Evaluate persisted NetworkFlow rows using a validated trained model cleanly."""
        if cancel_event is not None and cancel_event.is_set():
            raise WorkerCancelledError("Flow inference cancelled by user.")

        model = self._database.get_trained_model(model_id)
        if model is None:
            raise ModelCompatibilityError(f"Trained model #{model_id} not found.")

        if progress_callback:
            progress_callback(15, f"Validating model {model.model_name} {model.model_version}...")

        try:
            bundle = self._load_validated_bundle_for_record(model)
            self._database.update_model_validation_status(model.id, validation_status="validated")
        except ModelCompatibilityError:
            self._database.update_model_validation_status(
                model.id, validation_status="incompatible", is_active=False
            )
            raise

        flows = self._database.list_flows_by_ids(
            flow_ids=flow_ids, capture_id=capture_id, limit=max(1, int(flow_limit))
        )
        if not flows:
            raise MLError("No persisted network flows found to evaluate.")

        if cancel_event is not None and cancel_event.is_set():
            raise WorkerCancelledError("Flow inference cancelled by user.")

        ordered_flow_ids = [f.id for f in flows]
        existing_preds = self._database.get_predictions_for_model(
            model.id, flow_ids=ordered_flow_ids
        )
        pending_flows = (
            flows
            if force_re_evaluate
            else [flow for flow in flows if flow.id not in existing_preds]
        )

        eval_uid = f"eval_{uuid4().hex[:12]}"
        saved = 0
        if pending_flows:
            if progress_callback:
                progress_callback(
                    50,
                    f"Scoring {len(pending_flows)} flow(s) via {bundle.schema_version}...",
                )
            x_df, ordered_ids = extract_features_from_network_flows(pending_flows)
            preds = predict_with_bundle(bundle, x_df)

            rows_to_save: list[dict[str, Any]] = []
            for fid, pred in zip(ordered_ids, preds, strict=False):
                rows_to_save.append(
                    {
                        "flow_id": fid,
                        "model_id": model.id,
                        "experiment_id": model.experiment_id,
                        "evaluation_uid": eval_uid,
                        "model_name": model.model_name,
                        "model_version": model.model_version,
                        "model_type": model.model_type,
                        **pred,
                    }
                )
            saved = self._database.save_flow_predictions(rows_to_save)
            existing_preds = self._database.get_predictions_for_model(
                model.id, flow_ids=ordered_flow_ids
            )
        else:
            eval_uid = "reused_cached"
            if progress_callback:
                progress_callback(
                    70,
                    f"Reusing {len(existing_preds)} existing validated predictions "
                    "(no duplicates).",
                )

        class_counts: dict[str, int] = {}
        suspicious_count = 0
        for fid in ordered_flow_ids:
            pred_row = existing_preds.get(fid)
            if pred_row is None:
                continue
            cls_name = pred_row.predicted_class
            class_counts[cls_name] = class_counts.get(cls_name, 0) + 1
            if cls_name.upper() not in {"BENIGN", "NORMAL"} and pred_row.schema_compatibility_ok:
                suspicious_count += 1

        exp = self._database.get_ml_experiment(model.experiment_id)
        top_importances: list[dict[str, Any]] = []
        if exp is not None and exp.feature_importance_json:
            try:
                raw_imp = json.loads(exp.feature_importance_json)
                if isinstance(raw_imp, list):
                    top_importances = [
                        item for item in raw_imp[:8] if isinstance(item, dict) and "feature" in item
                    ]
            except json.JSONDecodeError:
                top_importances = []

        reused_count = max(0, len(ordered_flow_ids) - len(pending_flows))
        self._database.record_system_event(
            level="INFO",
            source="services.ml",
            title=(
                f"Evaluated {len(existing_preds)} Flows ({model.model_name} {model.model_version})"
            ),
            detail=(
                f"new={saved} | reused={reused_count} | suspicious={suspicious_count} | "
                f"breakdown={json.dumps(class_counts)}"
            ),
            is_demo=False,
        )
        if progress_callback:
            progress_callback(100, f"Evaluated {len(existing_preds)} flows.")

        return {
            "model_id": model.id,
            "model_name": model.model_name,
            "model_version": model.model_version,
            "model_type": model.model_type,
            "algorithm": model.algorithm,
            "experiment_id": model.experiment_id,
            "schema_version": bundle.schema_version,
            "decision_threshold": bundle.decision_threshold,
            "score_type": (
                "anomaly_score" if model.model_type == "anomaly_detection" else "probability"
            ),
            "target_classes": list(bundle.target_classes),
            "evaluation_uid": eval_uid,
            "evaluated_count": len(existing_preds),
            "newly_evaluated_count": saved,
            "reused_count": reused_count,
            "suspicious_count": suspicious_count,
            "class_counts": class_counts,
            "top_feature_importances": top_importances,
        }

    def list_cross_dataset_evaluations(self, limit: int = 50):
        """Return cross-dataset evaluation audits ordered newest first."""
        return self._database.list_cross_dataset_evaluations(limit=limit)

    def get_cross_dataset_evaluation(self, evaluation_id: int):
        """Fetch a persisted CrossDatasetEvaluation record by ID."""
        return self._database.get_cross_dataset_evaluation(evaluation_id)

    def evaluate_model_across_datasets(
        self,
        *,
        source_model_id: int,
        external_import_id: int,
        experiment_name: str = "",
        label_map: dict[str, str] | None = None,
        progress_callback: Callable[[int, str], None] | None = None,
        cancel_event: Event | None = None,
    ) -> dict[str, Any]:
        """Evaluate an existing validated model on a separate unseen dataset without refitting."""
        model = self._database.get_trained_model(source_model_id)
        if model is None:
            raise ModelCompatibilityError(f"Model #{source_model_id} does not exist.")

        ext_imp = self._database.get_dataset_import(external_import_id)
        if ext_imp is None:
            raise MLError(f"External dataset import #{external_import_id} was not found.")

        ext_path = self._resolve_safe_dataset_path(ext_imp.raw_file_path)

        src_exp = self._database.get_ml_experiment(model.experiment_id)
        src_import_id = src_exp.dataset_import_id if src_exp is not None else None
        if src_import_id is not None and src_import_id == external_import_id:
            raise MLError(
                "Cross-dataset evaluation requires distinct source training and external "
                "evaluation datasets."
            )

        src_imp = self._database.get_dataset_import(src_import_id) if src_import_id else None
        source_name = (
            f"{src_imp.file_name} ({src_imp.dataset_key})"
            if src_imp is not None
            else model.dataset_name
        )
        external_name = f"{ext_imp.file_name} ({ext_imp.dataset_key})"
        eval_title = experiment_name.strip() or (
            f"{model.model_name} {model.model_version}: {source_name} -> {ext_imp.file_name}"
        )

        record = self._database.create_cross_dataset_evaluation(
            experiment_name=eval_title,
            source_experiment_id=src_exp.id if src_exp else None,
            source_model_id=model.id,
            source_dataset_import_id=src_import_id,
            external_dataset_import_id=ext_imp.id,
            model_name=model.model_name,
            model_version=model.model_version,
            source_dataset_name=source_name,
            external_dataset_name=external_name,
            schema_version=model.schema_version,
        )

        try:
            bundle = self._load_validated_bundle_for_record(model)

            try:
                in_domain_metrics = json.loads(src_exp.test_metrics_json or "{}") if src_exp else {}
            except json.JSONDecodeError:
                in_domain_metrics = {}
            train_dur = src_exp.train_duration_sec if src_exp else None

            x_src_ref = None
            y_src_ref = None
            g_src_ref = None
            if src_imp is not None and Path(src_imp.raw_file_path).exists():
                src_path = self._resolve_safe_dataset_path(src_imp.raw_file_path)
                if progress_callback:
                    progress_callback(
                        8, f"Loading source feature statistics ({src_imp.file_name})..."
                    )
                df_src = load_csv_dataframe(src_path, cancel_event=cancel_event)
                x_src_ref, y_src_ref, g_src_ref, _ = prepare_dataset_frame(
                    df_src,
                    dataset_key=src_imp.dataset_key,
                    label_column=src_imp.label_column,
                    require_labels=True,
                    label_mapping_mode="binary_attack",
                    binary_label_map=label_map,
                    strict_label_map=False,
                    cancel_event=cancel_event,
                )

            if progress_callback:
                progress_callback(22, f"Loading unseen external capture ({ext_imp.file_name})...")
            df_ext = load_csv_dataframe(ext_path, cancel_event=cancel_event)

            report = evaluate_model_cross_dataset(
                bundle,
                df_ext,
                external_dataset_key=ext_imp.dataset_key,
                external_label_column=ext_imp.label_column,
                source_dataset_name=source_name,
                external_dataset_name=external_name,
                in_domain_test_metrics=in_domain_metrics,
                train_duration_sec=train_dur,
                x_source_ref=x_src_ref,
                y_source_ref=y_src_ref,
                groups_source_ref=g_src_ref,
                label_map=label_map,
                progress_callback=progress_callback,
                cancel_event=cancel_event,
            )

            self._database.complete_cross_dataset_evaluation(
                record.id,
                status="completed",
                train_duration_sec=report["train_duration_sec"],
                eval_duration_sec=report["eval_duration_sec"],
                decision_threshold=report["decision_threshold"],
                label_mapping=report["label_mapping"],
                in_domain_metrics=report["in_domain_metrics"],
                cross_metrics=report["cross_metrics"],
                performance_delta=report["performance_delta"],
                confusion_matrix=report["confusion_matrix"],
                distribution_shift=report["distribution_shift"],
                leakage_audit=report["leakage_audit"],
                preprocessing_audit=report["preprocessing_audit"],
                limitations=report["limitations"],
            )
            self._database.record_system_event(
                level="INFO",
                source="services.ml",
                title=f"Cross-Dataset Audit Completed: {model.model_name} {model.model_version}",
                detail=(
                    f"{source_name} -> {external_name} | "
                    f"acc={report['cross_metrics']['accuracy']} "
                    f"f1_macro={report['cross_metrics']['f1_macro']} "
                    f"fpr={report['cross_metrics']['benign_false_positive_rate']} "
                    f"fnr={report['cross_metrics']['attack_false_negative_rate']}"
                ),
                is_demo=False,
            )
            if progress_callback:
                progress_callback(100, f"Cross-dataset audit complete: {eval_title}")
            return {"evaluation_id": record.id, "experiment_name": eval_title, **report}

        except WorkerCancelledError as exc:
            self._database.complete_cross_dataset_evaluation(
                record.id, status="cancelled", error_message=str(exc)
            )
            raise
        except Exception as exc:
            self._database.complete_cross_dataset_evaluation(
                record.id, status="failed", error_message=str(exc)
            )
            logger.error("Cross-dataset evaluation failed (%s): %s", eval_title, exc)
            if isinstance(exc, (MLError, ModelCompatibilityError)):
                raise
            raise MLError(str(exc)) from exc

    def run_binary_cross_dataset_experiment(
        self,
        *,
        source_import_id: int,
        external_import_id: int,
        experiment_name: str = "",
        config: TrainingConfig | None = None,
        label_map: dict[str, str] | None = None,
        progress_callback: Callable[[int, str], None] | None = None,
        cancel_event: Event | None = None,
    ) -> dict[str, Any]:
        """Train a dedicated binary BENIGN/ATTACK model on source and test on unseen external."""
        if source_import_id == external_import_id:
            raise MLError(
                "Source training dataset and external evaluation dataset must be distinct."
            )
        src_imp = self._database.get_dataset_import(source_import_id)
        ext_imp = self._database.get_dataset_import(external_import_id)
        if src_imp is None or ext_imp is None:
            raise MLError("Source or external dataset import was not found.")

        base_cfg = config or TrainingConfig(
            model_name=f"cross_eval_src{source_import_id}_binary_rf",
            algorithm="random_forest",
            n_estimators=40,
            max_depth=12,
            random_seed=42,
        )
        binary_cfg = base_cfg.model_copy(
            update={
                "label_mapping_mode": "binary_attack",
                "strict_label_map": True,
            }
        )

        def _train_cb(pct: int, msg: str) -> None:
            if progress_callback:
                progress_callback(int(pct * 0.55), f"[Train] {msg}")

        def _eval_cb(pct: int, msg: str) -> None:
            if progress_callback:
                progress_callback(55 + int(pct * 0.45), f"[Cross-Eval] {msg}")

        train_summary = self.train_from_dataset_import(
            source_import_id,
            binary_cfg,
            set_active=False,
            progress_callback=_train_cb,
            cancel_event=cancel_event,
        )
        return self.evaluate_model_across_datasets(
            source_model_id=int(train_summary["model_id"]),
            external_import_id=external_import_id,
            experiment_name=experiment_name,
            label_map=label_map,
            progress_callback=_eval_cb,
            cancel_event=cancel_event,
        )

    def list_generalization_reports(self, limit: int = 25):
        """Return Phase 3.5 generalization investigation records ordered newest first."""
        return self._database.list_generalization_reports(limit=limit)

    def get_generalization_report(self, report_id: int):
        """Fetch a single GeneralizationReportRecord by ID."""
        return self._database.get_generalization_report(report_id)

    def run_generalization_investigation(
        self,
        *,
        dataset_a_import_id: int,
        dataset_b_import_id: int,
        random_seed: int = 42,
        fast_mode: bool = False,
        progress_callback: Callable[[int, str], None] | None = None,
        cancel_event: Event | None = None,
    ) -> dict[str, Any]:
        """Run Phase 3.5 split audit + cross-attack benchmark suite without mutating models."""
        if dataset_a_import_id == dataset_b_import_id:
            raise MLError("Select two distinct dataset imports for generalization comparison.")

        imp_a = self._database.get_dataset_import(dataset_a_import_id)
        imp_b = self._database.get_dataset_import(dataset_b_import_id)
        if imp_a is None or imp_b is None:
            raise MLError("One or both dataset imports were not found.")

        path_a = self._resolve_safe_dataset_path(imp_a.raw_file_path)
        path_b = self._resolve_safe_dataset_path(imp_b.raw_file_path)

        if progress_callback:
            progress_callback(4, f"Loading {imp_a.file_name} & {imp_b.file_name}...")
        df_a = load_csv_dataframe(path_a, cancel_event=cancel_event)
        df_b = load_csv_dataframe(path_b, cancel_event=cancel_event)

        report = run_generalization_benchmark_suite(
            df_a,
            df_b,
            dataset_a_key=imp_a.dataset_key,
            dataset_b_key=imp_b.dataset_key,
            dataset_a_name=imp_a.file_name,
            dataset_b_name=imp_b.file_name,
            label_col_a=imp_a.label_column,
            label_col_b=imp_b.label_column,
            random_seed=random_seed,
            fast_mode=fast_mode,
            progress_callback=progress_callback,
            cancel_event=cancel_event,
        )
        title = f"Phase 3.5 Audit: {imp_a.file_name} <-> {imp_b.file_name}"
        rec = self._database.save_generalization_report(
            dataset_a_import_id=imp_a.id,
            dataset_b_import_id=imp_b.id,
            title=title,
            report=report,
        )
        self._database.record_system_event(
            level="INFO",
            source="services.ml",
            title=f"ML Generalization Investigation Completed (#{rec.id})",
            detail=(
                f"{title} | candidates={len(report.get('candidates', []))} | "
                f"splits_audited={len(report.get('split_strategy_audits', []))}"
            ),
            is_demo=False,
        )
        if progress_callback:
            progress_callback(100, f"Generalization investigation complete: {title}")
        return {"report_id": rec.id, "title": title, **report}

    def query_detections(
        self,
        *,
        search_text: str = "",
        predicted_class: str = "ALL",
        model_id: int | None = None,
        protocol: str = "ALL",
        date_from: datetime | None = None,
        date_to: datetime | None = None,
        suspicious_only: bool = False,
        limit: int = 250,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Search and filter persisted FlowPrediction + NetworkFlow detections."""
        return self._database.query_flow_predictions(
            search_text=search_text,
            predicted_class=predicted_class,
            model_id=model_id,
            protocol=protocol,
            date_from=date_from,
            date_to=date_to,
            suspicious_only=suspicious_only,
            limit=limit,
            offset=offset,
        )

    def get_detection_detail_bundle(self, prediction_id: int) -> dict[str, Any] | None:
        """Return full flow, feature, model explanation, and case provenance for a detection."""
        return self._database.get_detection_detail_bundle(prediction_id)

    def export_detections(
        self,
        rows: list[dict[str, Any]],
        *,
        output_path: Path | str,
        fmt: str = "csv",
        allow_overwrite: bool = False,
    ) -> Path:
        """Export filtered detection records cleanly with formula neutralization & redaction."""
        target_fmt = fmt.strip().lower()
        if target_fmt not in {"csv", "json"}:
            raise MLError(f"Unsupported detection export format '{fmt}'. Expected csv or json.")
        raw_out = Path(output_path).expanduser()
        if raw_out.suffix.lower() != f".{target_fmt}":
            raw_out = raw_out.with_suffix(f".{target_fmt}")
        dest = raw_out.resolve()

        protected_dirs = (
            self._paths.root_dir / "app",
            self._paths.models_dir,
            self._paths.threat_intel_dir,
            self._paths.raw_datasets_dir,
        )
        for pdir in protected_dirs:
            if dest.is_relative_to(pdir.resolve()):
                raise MLError(
                    f"Security policy blocked export inside protected directory '{pdir.name}'."
                )
        if dest == self._paths.database_file.resolve():
            raise MLError("Security policy blocked overwriting the AEGIS SQLite database.")
        if dest.exists() and not allow_overwrite:
            raise MLError(f"Refusing to overwrite existing export file '{dest.name}'.")

        dest.parent.mkdir(parents=True, exist_ok=True)

        sanitized_rows = [redact_nested_value(row) for row in rows]
        if target_fmt == "json":
            payload = {
                "schema": "aegis.detections.export.v1",
                "record_count": len(sanitized_rows),
                "detections": sanitized_rows,
            }
            dest.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
            return dest

        df = pd.DataFrame(sanitized_rows)
        if df.empty:
            df = pd.DataFrame(
                columns=[
                    "flow_id",
                    "src_ip",
                    "dst_ip",
                    "src_port",
                    "dst_port",
                    "protocol",
                    "predicted_class",
                    "confidence_or_probability",
                    "anomaly_score",
                    "model_name",
                    "model_version",
                    "model_type",
                    "predicted_at",
                ]
            )
        numeric_cols = {col for col in df.columns if pd.api.types.is_numeric_dtype(df[col].dtype)}
        safe_df = DatasetNormalizer._neutralize_csv_formulas(df, numeric_cols=numeric_cols)
        safe_df.to_csv(dest, index=False, encoding="utf-8")
        return dest

    # ------------------------------------------------------------------
    # Phase 9.1: Advanced Evaluation, Calibration, Drift & Governance
    # ------------------------------------------------------------------

    def evaluate_model_on_dataset_advanced(
        self,
        *,
        model_id: int,
        dataset_import_id: int,
        custom_threshold: float | None = None,
        apply_platt_calibration: bool = False,
        progress_callback: Callable[[int, str], None] | None = None,
        cancel_event: Event | None = None,
    ) -> dict[str, Any]:
        """Run comprehensive Phase 9.1 evaluation, FP/FN audit, calibration, and drift check."""
        model = self._database.get_trained_model(model_id)
        if model is None:
            raise ModelCompatibilityError(f"Model #{model_id} does not exist.")
        imp = self._database.get_dataset_import(dataset_import_id)
        if imp is None:
            raise MLError(f"Dataset import #{dataset_import_id} was not found.")

        if (
            custom_threshold is not None
            and (custom_threshold < 0.0 or custom_threshold > 1.0)
            and model.model_type == "supervised"
        ):
            raise MLError("Supervised alert threshold must be between 0.0 and 1.0.")

        target_path = self._resolve_safe_dataset_path(imp.raw_file_path)
        bundle = self._load_validated_bundle_for_record(model)

        if progress_callback:
            progress_callback(15, f"Loading dataset '{imp.file_name}' for deep audit...")
        df_target = load_csv_dataframe(target_path, cancel_event=cancel_event)

        df_ref = None
        ref_key = None
        ref_label_col = None
        exp = self._database.get_ml_experiment(model.experiment_id)
        if exp is not None and exp.dataset_import_id:
            ref_imp = self._database.get_dataset_import(exp.dataset_import_id)
            if ref_imp is not None and Path(ref_imp.raw_file_path).exists():
                try:
                    ref_path = self._resolve_safe_dataset_path(ref_imp.raw_file_path)
                    df_ref = load_csv_dataframe(ref_path, cancel_event=cancel_event)
                    ref_key = ref_imp.dataset_key
                    ref_label_col = ref_imp.label_column
                except Exception as exc:
                    logger.warning("Reference baseline load skipped for drift: %s", exc)

        if progress_callback:
            progress_callback(
                55,
                f"Evaluating {model.model_name} {model.model_version} (calibration & drift)...",
            )
        result = evaluate_model_comprehensive(
            bundle,
            df_target,
            dataset_key=imp.dataset_key,
            dataset_name=imp.file_name,
            label_column=imp.label_column,
            custom_threshold=custom_threshold,
            apply_platt_calibration=apply_platt_calibration,
            df_reference=df_ref,
            ref_dataset_key=ref_key,
            ref_label_column=ref_label_col,
            cancel_event=cancel_event,
        )

        rec = self._database.save_model_evaluation_report(
            model_id=model.id,
            dataset_import_id=imp.id,
            model_name=model.model_name,
            model_version=model.model_version,
            dataset_name=f"{imp.dataset_key}:{imp.file_name}",
            sample_count=result.sample_count,
            decision_threshold=result.decision_threshold,
            calibrated_used=result.calibrated_used,
            calibration_method=result.calibration_method,
            accuracy=result.metrics.get("accuracy"),
            precision_weighted=result.metrics.get("precision_weighted"),
            recall_weighted=result.metrics.get("recall_weighted"),
            f1_weighted=result.metrics.get("f1_weighted"),
            f1_macro=result.metrics.get("f1_macro"),
            roc_auc=result.metrics.get("roc_auc"),
            pr_auc=result.metrics.get("pr_auc"),
            brier_score=result.metrics.get("brier_score"),
            ece_score=result.metrics.get("ece_score"),
            drift_psi=result.drift_summary.get("overall_psi"),
            drift_status=str(result.drift_summary.get("drift_status", "unavailable")),
            imbalance_ratio=result.imbalance_analysis.get("imbalance_ratio"),
            leakage_passed=bool(result.leakage_audit.get("leakage_passed", True)),
            metrics={
                **result.metrics,
                "imbalance_analysis": result.imbalance_analysis,
                "leakage_audit": result.leakage_audit,
                "score_samples": result.score_samples,
            },
            fp_fn_analysis=result.fp_fn_analysis,
            drift_details=result.drift_summary,
        )

        if custom_threshold is not None or result.calibrated_used:
            self._database.update_model_governance(
                model.id,
                custom_threshold=custom_threshold,
                is_calibrated=result.calibrated_used if result.calibrated_used else None,
                calibration_method=result.calibration_method if result.calibrated_used else None,
            )

        self._database.record_system_event(
            level="INFO",
            source="services.ml",
            title=f"Phase 9 ML Audit: {model.model_name} {model.model_version}",
            detail=(
                f"dataset={imp.file_name} | f1_macro={result.metrics.get('f1_macro')} | "
                f"fp={result.fp_fn_analysis.get('false_positives')} "
                f"fn={result.fp_fn_analysis.get('false_negatives')} | "
                f"drift={result.drift_summary.get('drift_status')}"
            ),
            is_demo=False,
        )
        if progress_callback:
            progress_callback(100, f"Deep evaluation finished for {model.model_name}.")

        return {
            "report_id": rec.id,
            "evaluation_uid": rec.evaluation_uid,
            "model_id": model.id,
            "model_name": model.model_name,
            "model_version": model.model_version,
            "model_type": model.model_type,
            "sample_count": result.sample_count,
            "decision_threshold": result.decision_threshold,
            "calibrated_used": result.calibrated_used,
            "calibration_method": result.calibration_method,
            "metrics": result.metrics,
            "fp_fn_analysis": result.fp_fn_analysis,
            "imbalance_analysis": result.imbalance_analysis,
            "leakage_audit": result.leakage_audit,
            "drift_summary": result.drift_summary,
            "score_samples": result.score_samples,
        }

    def benchmark_all_models_on_dataset(
        self,
        *,
        dataset_import_id: int,
        custom_threshold: float | None = None,
        apply_platt_calibration: bool = False,
        progress_callback: Callable[[int, str], None] | None = None,
        cancel_event: Event | None = None,
    ) -> dict[str, Any]:
        """Evaluate every validated model compatible with aegis.flow.v1 side-by-side."""
        models = self.list_models(limit=100)
        eligible = [m for m in models if m.schema_version == FLOW_SCHEMA_VERSION]
        if not eligible:
            raise MLError("No registered models compatible with aegis.flow.v1 are available.")

        results: list[dict[str, Any]] = []
        skipped: list[dict[str, str]] = []
        total = len(eligible)
        for idx, model in enumerate(eligible, start=1):
            if cancel_event is not None and cancel_event.is_set():
                raise WorkerCancelledError("Model benchmark suite cancelled.")
            pct = int(((idx - 1) / total) * 90) + 5
            if progress_callback:
                progress_callback(
                    pct,
                    f"Benchmarking {model.model_name} {model.model_version} ({idx}/{total})...",
                )
            try:
                summary = self.evaluate_model_on_dataset_advanced(
                    model_id=model.id,
                    dataset_import_id=dataset_import_id,
                    custom_threshold=custom_threshold,
                    apply_platt_calibration=apply_platt_calibration,
                    cancel_event=cancel_event,
                )
                results.append(summary)
            except WorkerCancelledError:
                raise
            except Exception as exc:
                skipped.append(
                    {
                        "model": f"{model.model_name} {model.model_version}",
                        "reason": str(exc),
                    }
                )

        results.sort(
            key=lambda r: float((r.get("metrics") or {}).get("f1_macro") or -1.0),
            reverse=True,
        )
        if progress_callback:
            progress_callback(100, f"Benchmarked {len(results)} model(s) cleanly.")
        return {
            "dataset_import_id": dataset_import_id,
            "evaluated_count": len(results),
            "skipped_count": len(skipped),
            "benchmarks": results,
            "skipped": skipped,
        }

    def list_evaluation_reports(self, *, model_id: int | None = None, limit: int = 50):
        """Return persisted Phase 9.1 evaluation & drift reports."""
        return self._database.list_model_evaluation_reports(model_id=model_id, limit=limit)

    def promote_model(
        self,
        model_id: int,
        *,
        stage: str = "production",
        set_active: bool = True,
    ) -> dict[str, Any]:
        """Analyst-controlled model promotion; verifies SHA-256 and evaluation history."""
        if stage not in {"candidate", "staging", "production", "archived"}:
            raise MLError(f"Invalid promotion stage '{stage}'.")
        info = self.validate_registered_model(model_id)
        if stage == "production":
            reports = self._database.list_model_evaluation_reports(model_id=model_id, limit=5)
            model = self._database.get_trained_model(model_id)
            exp = self._database.get_ml_experiment(model.experiment_id) if model else None
            has_eval = bool(reports) or (exp is not None and exp.status == "completed")
            if not has_eval:
                raise MLError(
                    "Model must have at least one completed evaluation before production promotion."
                )
        updated = self._database.update_model_governance(model_id, promotion_stage=stage)
        if stage == "production" and set_active:
            self.set_active_model(model_id)
        self._database.record_system_event(
            level="INFO",
            source="services.ml",
            title=f"Analyst Model Promotion: {info['model_name']} {info['model_version']}",
            detail=f"Promoted to stage='{stage}' (set_active={set_active}).",
            is_demo=False,
        )
        return {
            **info,
            "promotion_stage": updated.promotion_stage if updated else stage,
            "is_active": set_active and stage == "production",
        }

    def record_detection_feedback(
        self,
        *,
        prediction_id: int,
        verdict: str,
        analyst_name: str = "Local Analyst",
        notes: str = "",
    ):
        """Persist analyst feedback (TP/FP/FN/Benign Verified/Needs Review) for a detection."""
        allowed = {
            "true_positive",
            "false_positive",
            "false_negative",
            "benign_verified",
            "needs_review",
            "needs_investigation",
            "insufficient_evidence",
        }
        clean_verdict = verdict.strip().lower()
        if clean_verdict not in allowed:
            raise MLError(f"Unsupported feedback verdict '{verdict}'.")
        detail = self._database.get_detection_detail_bundle(prediction_id)
        if detail is None:
            raise MLError(f"Detection prediction #{prediction_id} not found.")
        pred = detail["prediction"]
        return self._database.record_detection_feedback(
            prediction_id=pred.id,
            flow_id=pred.flow_id,
            model_id=pred.model_id,
            verdict=clean_verdict,
            analyst_name=analyst_name,
            notes=notes,
        )

    def list_detection_feedback(
        self, *, prediction_id: int | None = None, model_id: int | None = None, limit: int = 100
    ):
        return self._database.list_detection_feedback(
            prediction_id=prediction_id, model_id=model_id, limit=limit
        )

    def get_detection_feedback_summary(self, *, model_id: int | None = None) -> dict[str, int]:
        return self._database.get_detection_feedback_summary(model_id=model_id)

    # ------------------------------------------------------------------
    # Phase 10.6 — Complete Explainability & Controlled Curation Loop
    # ------------------------------------------------------------------

    def get_full_detection_explainability(self, prediction_id: int) -> dict[str, Any]:
        """Assemble complete end-to-end explainability bundle for one flow prediction."""
        bundle = self._database.get_detection_detail_bundle(prediction_id)
        if bundle is None:
            raise MLError(f"Detection prediction #{prediction_id} not found.")
        pred = bundle["prediction"]
        flow = bundle["flow"]
        feat = bundle["flow_feature"]
        model = bundle["model"]
        exp = bundle["experiment"]

        try:
            probs = json.loads(pred.probabilities_json or "{}")
        except json.JSONDecodeError:
            probs = {}
        top_feats: list[dict[str, Any]] = []
        if model and getattr(model, "feature_importances_json", None):
            try:
                imp_map = json.loads(model.feature_importances_json or "{}")
                if isinstance(imp_map, dict):
                    top_feats = [
                        {"feature": k, "importance": v}
                        for k, v in list(imp_map.items())[:8]
                    ]
            except json.JSONDecodeError:
                top_feats = []

        feature_snapshot: dict[str, float] = {}
        if feat is not None and feat.normalized_features_json:
            try:
                norm_map = json.loads(feat.normalized_features_json)
            except json.JSONDecodeError:
                norm_map = {}
            for col in (
                "duration_sec",
                "total_packets",
                "total_bytes",
                "packets_per_sec",
                "bytes_per_sec",
                "pkt_size_mean",
                "syn_flag_count",
                "ack_flag_count",
                "rst_flag_count",
            ):
                val = norm_map.get(col)
                if isinstance(val, (int, float)):
                    feature_snapshot[col] = round(float(val), 4)

        with self._database.session_scope() as session:
            rule_matches = list(
                session.scalars(
                    select(RuleMatchRecord)
                    .where(
                        (RuleMatchRecord.flow_id == flow.id)
                        | (RuleMatchRecord.src_ip == flow.src_ip)
                    )
                    .order_by(RuleMatchRecord.id.desc())
                    .limit(10)
                ).all()
            )
            matched_iocs = list(
                session.scalars(
                    select(ThreatIntelIOCRecord).where(
                        ThreatIntelIOCRecord.canonical_value.in_(
                            [flow.src_ip.strip().lower(), flow.dst_ip.strip().lower()]
                        ),
                        ThreatIntelIOCRecord.is_active.is_(True),
                    )
                ).all()
            )
            latest_risk = session.scalar(
                select(IncidentRiskAssessmentRecord)
                .order_by(IncidentRiskAssessmentRecord.id.desc())
                .limit(1)
            )
        feedback_rows = self._database.list_detection_feedback(
            prediction_id=prediction_id, limit=10
        )

        is_cal = bool(getattr(model, "is_calibrated", False)) if model else False
        cal_method = getattr(model, "calibration_method", None) if model else None
        threshold_val = (
            getattr(model, "custom_threshold", None)
            or getattr(pred, "decision_threshold", None)
            or 0.5
        )
        uncertainties: list[str] = []
        if not is_cal:
            uncertainties.append(
                "Model probabilities are uncalibrated raw classifier scores "
                "(Platt calibration not yet applied)."
            )
        if not matched_iocs:
            uncertainties.append("No matching Threat Intelligence IOC cached for these endpoints.")
        if not rule_matches:
            uncertainties.append(
                "No deterministic behavioral rule hit linked directly to this flow."
            )

        return {
            "prediction_id": pred.id,
            "flow_id": flow.id,
            "endpoint": (
                f"{flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port} ({flow.protocol})"
            ),
            "predicted_class": pred.predicted_class,
            "malicious_probability": pred.confidence_or_probability,
            "anomaly_score": pred.anomaly_score,
            "probabilities": probs,
            "model_attribution": {
                "model_id": model.id if model else pred.model_id,
                "model_name": pred.model_name,
                "model_version": pred.model_version,
                "model_type": model.model_type if model else "unknown",
                "promotion_stage": getattr(model, "promotion_stage", "candidate")
                if model
                else "unknown",
                "experiment_uid": exp.experiment_uid if exp else None,
            },
            "calibration_and_threshold": {
                "is_calibrated": is_cal,
                "calibration_method": cal_method or "uncalibrated",
                "decision_threshold": float(threshold_val),
                "threshold_decision": (
                    "ABOVE_THRESHOLD"
                    if pred.confidence_or_probability is not None
                    and float(pred.confidence_or_probability) >= float(threshold_val)
                    else ("ANOMALY_SCORE" if pred.anomaly_score is not None else "BELOW_THRESHOLD")
                ),
            },
            "top_features": top_feats,
            "canonical_feature_values": feature_snapshot,
            "matched_rules": [
                {
                    "rule_uid": rm.rule_uid,
                    "severity": rm.severity,
                    "explanation": rm.explanation,
                }
                for rm in rule_matches
            ],
            "matched_iocs": [
                {
                    "indicator": ioc.canonical_value,
                    "source": ioc.source_feed,
                    "threat_type": f"{ioc.ioc_type} ({ioc.severity})",
                }
                for ioc in matched_iocs
            ],
            "related_incidents_count": len(bundle["related_incidents"]),
            "related_investigations_count": len(bundle["related_investigations"]),
            "latest_risk_score": float(latest_risk.risk_score) if latest_risk else None,
            "feedback_count": len(feedback_rows),
            "uncertainty_notes": uncertainties,
            "non_causal_warning": (
                "Explanation attributes features used by the classifier/rules; "
                "it does not establish root causality without human investigation."
            ),
        }

    def queue_curation_sample(
        self,
        *,
        prediction_id: int,
        proposed_label: str,
        analyst_verdict: str,
        reviewer: str = "Local Analyst",
        notes: str = "",
    ) -> CuratedTrainingSampleRecord:
        """Queue feedback into controlled curation; NEVER alters models automatically."""
        bundle = self._database.get_detection_detail_bundle(prediction_id)
        if bundle is None:
            raise MLError(f"Detection prediction #{prediction_id} not found.")
        pred = bundle["prediction"]
        clean_label = str(proposed_label or "").strip()
        if not clean_label:
            raise MLError("proposed_label is required for curation sample.")

        sample_uid = str(uuid4())
        with self._database.session_scope() as session:
            rec = CuratedTrainingSampleRecord(
                sample_uid=sample_uid,
                prediction_id=pred.id,
                flow_id=pred.flow_id,
                proposed_label=clean_label[:64],
                analyst_verdict=analyst_verdict.strip().lower()[:32],
                review_status="pending_review",
                reviewer=reviewer.strip()[:64] or "Local Analyst",
                notes=notes.strip(),
            )
            session.add(rec)
            session.flush()
            session.refresh(rec)
            return rec

    def review_curation_sample(
        self,
        sample_id: int,
        *,
        review_status: str,
        reviewer: str = "Local Analyst",
        notes: str | None = None,
    ) -> CuratedTrainingSampleRecord | None:
        """Approve or reject a queued curation sample without touching production models."""
        if review_status not in {"pending_review", "approved_for_training", "rejected"}:
            raise MLError(f"Unsupported curation review_status '{review_status}'.")
        with self._database.session_scope() as session:
            rec = session.get(CuratedTrainingSampleRecord, sample_id)
            if rec is None:
                return None
            rec.review_status = review_status
            rec.reviewer = reviewer.strip()[:64] or "Local Analyst"
            if notes is not None:
                rec.notes = notes.strip()
            rec.reviewed_at = datetime.now(UTC)
            session.flush()
            session.refresh(rec)
            return rec

    def list_curation_samples(
        self, *, review_status: str | None = None, limit: int = 100
    ) -> list[CuratedTrainingSampleRecord]:
        with self._database.session_scope() as session:
            stmt = (
                select(CuratedTrainingSampleRecord)
                .order_by(CuratedTrainingSampleRecord.id.desc())
                .limit(limit)
            )
            if review_status and review_status != "all":
                stmt = stmt.where(CuratedTrainingSampleRecord.review_status == review_status)
            return list(session.scalars(stmt).all())

    def export_approved_curation_dataset(self, *, export_dir: Path | None = None) -> dict[str, Any]:
        """Export explicitly analyst-approved curation samples as CSV inside datasets dir."""
        target_dir = (export_dir or self._paths.processed_datasets_dir).resolve()
        target_dir.mkdir(parents=True, exist_ok=True)
        with self._database.session_scope() as session:
            approved = list(
                session.scalars(
                    select(CuratedTrainingSampleRecord).where(
                        CuratedTrainingSampleRecord.review_status == "approved_for_training"
                    )
                ).all()
            )
            if not approved:
                raise MLError(
                    "No analyst-approved curation samples are available for export."
                )
            batch_uid = str(uuid4())
            rows: list[dict[str, Any]] = []
            for item in approved:
                flow = session.get(NetworkFlow, item.flow_id)
                feat = session.scalar(
                    select(FlowFeature).where(FlowFeature.flow_id == item.flow_id)
                )
                try:
                    norm_map = json.loads(feat.normalized_features_json) if feat else {}
                except json.JSONDecodeError:
                    norm_map = {}
                row = {
                    "sample_uid": item.sample_uid,
                    "flow_id": item.flow_id,
                    "prediction_id": item.prediction_id,
                    "protocol": flow.protocol if flow else "UNKNOWN",
                    "dst_port": flow.dst_port if flow else 0,
                    "packet_count": flow.total_packets if flow else 0,
                    "total_bytes": flow.total_bytes if flow else 0,
                    "duration_sec": flow.duration_sec if flow else 0.0,
                    "packets_per_sec": norm_map.get("packets_per_sec", 0.0),
                    "bytes_per_sec": norm_map.get("bytes_per_sec", 0.0),
                    "proposed_label": item.proposed_label,
                    "analyst_verdict": item.analyst_verdict,
                    "reviewer": item.reviewer,
                }
                rows.append(row)
                item.export_batch_uid = batch_uid

        out_path = ensure_within_directory(
            target_dir / f"curated_training_{batch_uid[:8]}.csv",
            self._paths.processed_datasets_dir,
            label="curated training dataset export",
        )
        pd.DataFrame(rows).to_csv(out_path, index=False)
        return {
            "batch_uid": batch_uid,
            "exported_count": len(rows),
            "file_path": str(out_path),
            "note": (
                "Exported curated samples require manual training invocation; "
                "models are never modified automatically."
            ),
        }
