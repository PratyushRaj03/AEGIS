"""ML experiment orchestration, model registry management, and flow inference service."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from threading import Event
from typing import Any

from app.config.logging_config import get_logger
from app.core.exceptions import MLError, ModelCompatibilityError, WorkerCancelledError
from app.core.paths import AppPaths
from app.database.database import DatabaseManager
from app.datasets.inspector import load_csv_dataframe
from app.ml.feature_pipeline import extract_features_from_network_flows
from app.ml.registry import ModelRegistry, predict_with_bundle
from app.ml.trainer import TrainingConfig, train_ml_pipeline
from app.schemas.flow_schema import FLOW_SCHEMA_VERSION

logger = get_logger("services.ml")


class MLService:
    """Coordinates reproducible ML training, evaluation, model validation, and flow inference."""

    def __init__(self, database: DatabaseManager, paths: AppPaths) -> None:
        self._database = database
        self._paths = paths
        self._registry = ModelRegistry(paths.models_dir)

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

    def train_from_dataset_import(
        self,
        import_id: int,
        config: TrainingConfig,
        *,
        progress_callback: Callable[[int, str], None] | None = None,
        cancel_event: Event | None = None,
    ) -> dict[str, Any]:
        """Train and evaluate an ML model from a locally imported CSV dataset."""
        imp = self._database.get_dataset_import(import_id)
        if imp is None:
            raise MLError(f"Dataset import #{import_id} was not found.")

        source_path = Path(imp.raw_file_path)
        if not source_path.exists():
            raise MLError(
                f"Dataset source file is missing on disk: {source_path}. "
                "Re-import the CSV dataset before training."
            )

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
                m for m in self._database.list_trained_models(limit=200)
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
                set_active=True,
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
            self._database.complete_ml_experiment(
                exp.id, status="cancelled", error_message=str(exc)
            )
            self._database.update_processing_job(
                job.id, status="cancelled", error_message=str(exc), completed=True
            )
            self._database.record_system_event(
                level="WARNING",
                source="services.ml",
                title=f"ML Training Cancelled: {config.model_name}",
                detail=str(exc),
                is_demo=False,
            )
            raise
        except Exception as exc:
            self._database.complete_ml_experiment(
                exp.id, status="failed", error_message=str(exc)
            )
            self._database.update_processing_job(
                job.id, status="failed", error_message=str(exc), completed=True
            )
            self._database.record_system_event(
                level="ERROR",
                source="services.ml",
                title=f"ML Training Failed: {config.model_name}",
                detail=str(exc),
                is_demo=False,
            )
            logger.error("ML training failed for %s: %s", config.model_name, exc)
            if isinstance(exc, MLError):
                raise
            raise MLError(str(exc)) from exc

    def validate_registered_model(self, model_id: int) -> dict[str, Any]:
        """Validate model artifact integrity and schema compatibility."""
        model = self._database.get_trained_model(model_id)
        if model is None:
            raise ModelCompatibilityError(f"Model #{model_id} does not exist.")
        try:
            bundle = ModelRegistry.load_and_validate(
                model.artifact_path,
                expected_sha256=model.artifact_sha256,
            )
            self._database.update_model_validation_status(
                model.id, validation_status="validated"
            )
            return {
                "model_id": model.id,
                "model_name": bundle.model_name,
                "model_version": bundle.model_version,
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
        progress_callback: Callable[[int, str], None] | None = None,
        cancel_event: Event | None = None,
    ) -> dict[str, Any]:
        """Evaluate persisted NetworkFlow rows using a validated trained model."""
        if cancel_event is not None and cancel_event.is_set():
            raise WorkerCancelledError("Flow inference cancelled by user.")

        model = self._database.get_trained_model(model_id)
        if model is None:
            raise ModelCompatibilityError(f"Trained model #{model_id} not found.")

        if progress_callback:
            progress_callback(15, f"Validating model {model.model_name} {model.model_version}...")

        bundle = ModelRegistry.load_and_validate(
            model.artifact_path,
            expected_sha256=model.artifact_sha256,
        )

        flows = self._database.list_flows_by_ids(flow_ids=flow_ids, limit=500)
        if not flows:
            raise MLError("No persisted network flows found to evaluate.")

        if cancel_event is not None and cancel_event.is_set():
            raise WorkerCancelledError("Flow inference cancelled by user.")

        if progress_callback:
            progress_callback(50, f"Scoring {len(flows)} flows via {bundle.schema_version}...")

        x_df, ordered_ids = extract_features_from_network_flows(flows)
        preds = predict_with_bundle(bundle, x_df)

        rows_to_save: list[dict[str, Any]] = []
        class_counts: dict[str, int] = {}
        for fid, pred in zip(ordered_ids, preds, strict=False):
            cls_name = pred["predicted_class"]
            class_counts[cls_name] = class_counts.get(cls_name, 0) + 1
            rows_to_save.append(
                {
                    "flow_id": fid,
                    "model_id": model.id,
                    "model_name": model.model_name,
                    "model_version": model.model_version,
                    "model_type": model.model_type,
                    **pred,
                }
            )

        saved = self._database.save_flow_predictions(rows_to_save)
        self._database.record_system_event(
            level="INFO",
            source="services.ml",
            title=f"Evaluated {saved} Flows ({model.model_name} {model.model_version})",
            detail=f"Prediction breakdown: {json.dumps(class_counts)}",
            is_demo=False,
        )
        if progress_callback:
            progress_callback(100, f"Evaluated {saved} flows.")

        return {
            "model_id": model.id,
            "model_name": model.model_name,
            "model_version": model.model_version,
            "model_type": model.model_type,
            "evaluated_count": saved,
            "class_counts": class_counts,
        }
