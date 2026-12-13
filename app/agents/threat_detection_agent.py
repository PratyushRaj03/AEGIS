"""Agent 2: Threat Detection Agent integrating trained Phase 3 ML models."""

from __future__ import annotations

import json
from threading import Event
from typing import Any

from app.agents.base import AgentDraftOutput, BaseSecurityAgent, ProgressCallback
from app.agents.llm_client import OllamaClient
from app.agents.schemas import AgentFinding, AgentInput, AgentMetadata, EvidenceItem
from app.core.exceptions import AgentError, MLError, ModelCompatibilityError
from app.database.database import DatabaseManager
from app.services.ml_service import MLService


class ThreatDetectionAgent(BaseSecurityAgent):
    """Evaluates registered ML model predictions without retraining or fabricating alerts."""

    def __init__(
        self,
        *,
        database: DatabaseManager,
        ml_service: MLService,
        llm_client: OllamaClient | None = None,
    ) -> None:
        super().__init__(llm_client=llm_client)
        self._database = database
        self._ml_service = ml_service

    @property
    def metadata(self) -> AgentMetadata:
        return AgentMetadata(
            agent_id="threat_detection",
            name="Threat Detection Agent",
            role="ML Inference & Explanation Analyst",
            description=(
                "Validates SHA-256 integrity of trained Phase 3 models, evaluates flow "
                "predictions, strictly separates anomaly scores from probabilities, "
                "and explains suspicious classifications using model feature importances."
            ),
            data_sources=("trained_models", "ml_experiments", "flow_predictions", "flow_features"),
            default_parameters={
                "model_id": None,
                "run_inference_if_missing": True,
                "flow_limit": 200,
                "min_confidence": 0.5,
            },
        )

    def _validate_parameters(self, parameters: dict[str, Any]) -> None:
        flow_limit = int(parameters.get("flow_limit", 200))
        if flow_limit < 1 or flow_limit > 2000:
            raise AgentError("flow_limit must be between 1 and 2000.")
        min_conf = float(parameters.get("min_confidence", 0.5))
        if min_conf < 0.0 or min_conf > 1.0:
            raise AgentError("min_confidence must be between 0.0 and 1.0.")

    def _select_target_model(self, requested_model_id: int | None):
        models = self._ml_service.list_models(limit=50)
        if not models:
            return None
        if requested_model_id is not None:
            for item in models:
                if item.id == requested_model_id:
                    return item
            raise AgentError(f"Requested trained model #{requested_model_id} does not exist.")
        active = [m for m in models if m.is_active and m.validation_status == "validated"]
        if active:
            return active[0]
        validated = [m for m in models if m.validation_status == "validated"]
        return validated[0] if validated else models[0]

    def _analyze(
        self,
        agent_input: AgentInput,
        *,
        progress_callback: ProgressCallback | None = None,
        cancel_event: Event | None = None,
    ) -> AgentDraftOutput:
        params = agent_input.parameters
        req_model_id = int(params["model_id"]) if params.get("model_id") is not None else None
        run_if_missing = bool(params.get("run_inference_if_missing", True))
        flow_limit = int(params.get("flow_limit", 200))
        min_conf = float(params.get("min_confidence", 0.5))

        if progress_callback:
            progress_callback(20, "[Threat Detection] Inspecting trained ML model registry...")

        model = self._select_target_model(req_model_id)
        if model is None:
            return AgentDraftOutput(
                summary=(
                    "No trained Phase 3 ML models are registered locally. Train and validate a "
                    "model in Model Laboratory before invoking ML threat evaluation."
                ),
                findings=[],
                evidence=[],
                reasoning_steps=["Checked TrainedModel registry: 0 models registered."],
                metrics={"models_available": 0, "flows_evaluated": 0},
                warnings=["No registered ML model available; never fabricating detections."],
            )

        try:
            validation = self._ml_service.validate_registered_model(model.id)
        except ModelCompatibilityError as exc:
            raise AgentError(
                f"Selected model '{model.model_name} {model.model_version}' failed integrity/"
                f"schema check: {exc}"
            ) from exc

        self._check_cancelled(cancel_event)
        reasoning_steps = [
            f"Validated model #{model.id}: {model.model_name} {model.model_version} "
            f"({model.model_type}/{model.algorithm}, schema={validation['schema_version']}, "
            f"SHA-256 verified).",
        ]

        flows = self._database.list_flows_by_ids(limit=flow_limit)
        if not flows:
            return AgentDraftOutput(
                summary=(
                    f"Validated model {model.model_name} {model.model_version}, but 0 network "
                    "flows exist in SQLite to score."
                ),
                findings=[],
                evidence=[],
                reasoning_steps=[*reasoning_steps, "Checked NetworkFlow table: 0 flows present."],
                metrics={
                    "model_id": model.id,
                    "model_name": f"{model.model_name} {model.model_version}",
                    "flows_evaluated": 0,
                },
                warnings=["No imported network flows available for ML scoring."],
            )

        flow_ids = [f.id for f in flows]
        latest_preds = self._ml_service.get_latest_predictions_by_flow(flow_ids)
        matching_preds = {
            fid: pred for fid, pred in latest_preds.items() if pred.model_id == model.id
        }

        if not matching_preds and run_if_missing:
            if progress_callback:
                progress_callback(
                    50,
                    f"[Threat Detection] Evaluating {len(flows)} flow(s) with {model.model_name}.",
                )
            try:
                self._ml_service.evaluate_network_flows(
                    model.id,
                    flow_ids=flow_ids,
                    cancel_event=cancel_event,
                )
            except MLError as exc:
                raise AgentError(f"ML flow evaluation failed: {exc}") from exc
            latest_preds = self._ml_service.get_latest_predictions_by_flow(flow_ids)
            matching_preds = {
                fid: pred for fid, pred in latest_preds.items() if pred.model_id == model.id
            }
            reasoning_steps.append(
                f"Executed validated inference pipeline on {len(matching_preds)} persisted flow(s)."
            )
        else:
            reasoning_steps.append(
                f"Loaded {len(matching_preds)} existing FlowPrediction record(s) from SQLite."
            )

        self._check_cancelled(cancel_event)

        # Retrieve top feature importances from parent experiment (read-only metadata)
        exp = self._database.get_ml_experiment(model.experiment_id)
        top_importances: list[tuple[str, float]] = []
        if exp is not None and exp.feature_importance_json:
            try:
                raw_imp = json.loads(exp.feature_importance_json)
                if isinstance(raw_imp, list):
                    for item in raw_imp[:5]:
                        if isinstance(item, dict) and "feature" in item:
                            top_importances.append(
                                (str(item["feature"]), float(item.get("importance", 0.0)))
                            )
            except json.JSONDecodeError:
                pass

        flows_by_id = {f.id: f for f in flows}
        findings: list[AgentFinding] = []
        evidence: list[EvidenceItem] = []
        warnings: list[str] = []
        suspicious_count = 0

        is_anomaly_model = model.model_type == "anomaly_detection"
        if is_anomaly_model:
            warnings.append(
                "IsolationForest outputs continuous anomaly scores, "
                "NOT calibrated attack probabilities."
            )

        if progress_callback:
            progress_callback(75, "[Threat Detection] Explaining suspicious classifications...")

        for flow_id, pred in sorted(matching_preds.items(), key=lambda kv: kv[0], reverse=True):
            self._check_cancelled(cancel_event)
            flow = flows_by_id.get(flow_id)
            label_upper = pred.predicted_class.upper()
            is_flagged = label_upper not in {"BENIGN", "NORMAL"} and pred.schema_compatibility_ok
            if not is_flagged:
                continue

            if (
                not is_anomaly_model
                and pred.confidence_or_probability is not None
                and pred.confidence_or_probability < min_conf
            ):
                continue

            suspicious_count += 1
            _, flow_feat = self._database.get_flow_with_feature(flow_id)
            feat_map: dict[str, Any] = {}
            if flow_feat is not None:
                try:
                    feat_map = json.loads(flow_feat.normalized_features_json)
                except json.JSONDecodeError:
                    feat_map = {}

            driver_notes: list[str] = []
            for feat_name, imp_val in top_importances[:4]:
                base_col = feat_name.removeprefix("num__").removeprefix("cat__")
                if base_col in feat_map:
                    driver_notes.append(f"{base_col}={feat_map[base_col]} (imp={imp_val:.3f})")
            if not driver_notes and feat_map:
                for key in ("dst_port", "protocol", "packets_per_sec", "fwd_bytes", "bwd_bytes"):
                    if key in feat_map:
                        driver_notes.append(f"{key}={feat_map[key]}")

            score_desc = (
                f"anomaly_score={pred.anomaly_score:.4f}"
                if is_anomaly_model and pred.anomaly_score is not None
                else f"probability={pred.confidence_or_probability:.4f} "
                f"(threshold={pred.decision_threshold})"
                if pred.confidence_or_probability is not None
                else f"class={pred.predicted_class}"
            )
            endpoint = (
                f"{flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port} ({flow.protocol})"
                if flow is not None
                else f"flow #{flow_id}"
            )
            ev_id = f"ev_ml_pred_{pred.id}"
            evidence.append(
                EvidenceItem(
                    evidence_id=ev_id,
                    source_type="flow_prediction",
                    source_id=pred.id,
                    timestamp=pred.predicted_at.isoformat() if pred.predicted_at else None,
                    summary=f"{endpoint} predicted '{pred.predicted_class}' ({score_desc}).",
                    details={
                        "prediction_id": pred.id,
                        "flow_id": flow_id,
                        "model_id": model.id,
                        "model_version": model.model_version,
                        "model_type": model.model_type,
                        "predicted_class": pred.predicted_class,
                        "probability": pred.confidence_or_probability,
                        "anomaly_score": pred.anomaly_score,
                        "decision_threshold": pred.decision_threshold,
                        "feature_drivers": driver_notes,
                    },
                )
            )
            conf_value = (
                float(pred.confidence_or_probability)
                if (not is_anomaly_model and pred.confidence_or_probability is not None)
                else 0.65
            )
            conf_value = max(0.0, min(1.0, conf_value))
            findings.append(
                AgentFinding(
                    finding_id=f"ml_flag_{pred.id}",
                    title=f"ML Flag '{pred.predicted_class}' on {endpoint}",
                    severity="high" if not is_anomaly_model and conf_value >= 0.8 else "medium",
                    confidence=conf_value,
                    category="anomaly_score_outlier"
                    if is_anomaly_model
                    else "ml_threat_prediction",
                    description=(
                        f"Model {model.model_name} {model.model_version} flagged flow #{flow_id} "
                        f"as '{pred.predicted_class}' ({score_desc})."
                    ),
                    reasoning=(
                        (
                            "Unsupervised anomaly threshold exceeded (not a probability). "
                            if is_anomaly_model
                            else "Supervised probability exceeded saved validation threshold. "
                        )
                        + (
                            "Key feature drivers: " + "; ".join(driver_notes)
                            if driver_notes
                            else "Flow conformed to aegis.flow.v1 schema."
                        )
                    ),
                    evidence_refs=[ev_id],
                    recommended_next_step=(
                        "Cross-check source/destination IPs in Threat Intelligence and verify "
                        "dataset transfer domain limitations before escalating."
                    ),
                    metadata={
                        "flow_id": flow_id,
                        "model_id": model.id,
                        "entity_ip": flow.src_ip if flow is not None else None,
                    },
                )
            )

        summary = (
            f"Evaluated {len(matching_preds)} flow(s) using validated model "
            f"{model.model_name} {model.model_version} ({model.algorithm}). "
            f"Surfaced {len(findings)} suspicious classification(s)."
        )
        return AgentDraftOutput(
            summary=summary,
            findings=findings,
            evidence=evidence,
            reasoning_steps=reasoning_steps,
            metrics={
                "model_id": model.id,
                "model_name": f"{model.model_name} {model.model_version}",
                "model_type": model.model_type,
                "algorithm": model.algorithm,
                "flows_evaluated": len(matching_preds),
                "suspicious_flagged": suspicious_count,
            },
            warnings=warnings,
        )
