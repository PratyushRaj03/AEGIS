"""Agent 2: Threat Detection Agent integrating trained Phase 3 ML models."""

from __future__ import annotations

import json
from collections import defaultdict
from threading import Event
from typing import TYPE_CHECKING, Any

from app.agents.base import AgentDraftOutput, BaseSecurityAgent, ProgressCallback
from app.agents.llm_client import OllamaClient
from app.agents.schemas import AgentFinding, AgentInput, AgentMetadata, EvidenceItem
from app.config.logging_config import get_logger
from app.core.exceptions import AgentError, MLError, ModelCompatibilityError
from app.database.database import DatabaseManager

logger = get_logger("agents.threat_detection")

if TYPE_CHECKING:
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
                "capture_id": None,
                "run_inference_if_missing": True,
                "force_re_evaluate": False,
                "flow_limit": 200,
                "min_confidence": 0.5,
            },
        )

    def _validate_parameters(self, parameters: dict[str, Any]) -> None:
        if parameters.get("model_id") is not None:
            self._parse_int_param(parameters, "model_id", 1, min_val=1)
        if parameters.get("capture_id") is not None:
            self._parse_int_param(parameters, "capture_id", 1, min_val=1)
        self._parse_int_param(parameters, "flow_limit", 200, min_val=1, max_val=2000)
        self._parse_float_param(parameters, "min_confidence", 0.5, min_val=0.0, max_val=1.0)

    def _select_target_model(self, requested_model_id: int | None):
        models = self._ml_service.list_models(limit=50)
        if not models:
            if requested_model_id is not None:
                raise AgentError(f"Requested trained model #{requested_model_id} does not exist.")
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

    @staticmethod
    def _explain_uncertainty(
        *,
        is_anomaly_model: bool,
        probability: float | None,
        anomaly_score: float | None,
        threshold: float | None,
    ) -> tuple[str, bool]:
        """Distinguish probability confidence vs uncertainty margin vs anomaly score."""
        if is_anomaly_model:
            return (
                f"Uncalibrated IsolationForest outlier score ({anomaly_score:.4f}); "
                "not a calibrated attack probability.",
                True,
            )
        if probability is None:
            return ("Classifier did not emit calibrated class probabilities.", True)
        if threshold is not None and abs(probability - threshold) < 0.12:
            return (
                f"Elevated uncertainty: probability ({probability:.4f}) is within 0.12 of "
                f"threshold ({threshold:.2f}).",
                True,
            )
        return (
            f"Probability ({probability:.4f}) exceeds decision threshold ({threshold}); "
            "still subject to capture-domain shift until independently verified.",
            False,
        )

    def _analyze(
        self,
        agent_input: AgentInput,
        *,
        progress_callback: ProgressCallback | None = None,
        cancel_event: Event | None = None,
    ) -> AgentDraftOutput:
        params = agent_input.parameters
        req_model_id = int(params["model_id"]) if params.get("model_id") is not None else None
        req_capture_id = (
            int(params["capture_id"]) if params.get("capture_id") is not None else None
        )
        run_if_missing = self._parse_bool_param(params, "run_inference_if_missing", True)
        force_re_evaluate = self._parse_bool_param(params, "force_re_evaluate", False)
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
                metrics={"models_available": 0, "flows_evaluated": 0, "suspicious_flagged": 0},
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
            f"({model.model_type}/{model.algorithm}, experiment=#{model.experiment_id}, "
            f"schema={validation['schema_version']}, SHA-256 verified).",
        ]

        flows = self._database.list_flows_by_ids(capture_id=req_capture_id, limit=flow_limit)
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
                    "experiment_id": model.experiment_id,
                    "model_name": f"{model.model_name} {model.model_version}",
                    "flows_evaluated": 0,
                    "suspicious_flagged": 0,
                },
                warnings=["No imported network flows available for ML scoring."],
            )

        flow_ids = [f.id for f in flows]
        matching_preds = self._ml_service.get_latest_predictions_for_model(model.id, flow_ids)
        missing_flow_ids = [fid for fid in flow_ids if fid not in matching_preds]

        if (missing_flow_ids or force_re_evaluate) and run_if_missing:
            if progress_callback:
                progress_callback(
                    50,
                    f"[Threat Detection] Evaluating {len(flows)} flow(s) with {model.model_name}.",
                )
            try:
                inf_res = self._ml_service.evaluate_network_flows(
                    model.id,
                    flow_ids=flow_ids,
                    capture_id=req_capture_id,
                    force_re_evaluate=force_re_evaluate,
                    cancel_event=cancel_event,
                )
            except MLError as exc:
                raise AgentError(f"ML flow evaluation failed: {exc}") from exc
            matching_preds = self._ml_service.get_latest_predictions_for_model(model.id, flow_ids)
            reasoning_steps.append(
                f"Executed validated inference pipeline on {len(matching_preds)} persisted flow(s) "
                f"(new={inf_res.get('newly_evaluated_count', 0)}, "
                f"reused={inf_res.get('reused_count', 0)})."
            )
        else:
            reasoning_steps.append(
                f"Loaded {len(matching_preds)} existing FlowPrediction record(s) for "
                f"model #{model.id} from SQLite (no duplicate rows created)."
            )

        self._check_cancelled(cancel_event)

        # Retrieve top feature importances from parent experiment (read-only metadata)
        exp = self._database.get_ml_experiment(model.experiment_id)
        top_importances: list[tuple[str, float]] = []
        if exp is not None and exp.feature_importance_json:
            try:
                raw_imp = json.loads(exp.feature_importance_json)
                if isinstance(raw_imp, list):
                    for item in raw_imp[:6]:
                        if isinstance(item, dict) and "feature" in item:
                            top_importances.append(
                                (str(item["feature"]), float(item.get("importance", 0.0)))
                            )
            except json.JSONDecodeError as exc:
                logger.warning(
                    "Corrupt feature_importance_json on experiment #%s: %s",
                    exp.id,
                    exc,
                )

        flows_by_id = {f.id: f for f in flows}
        findings: list[AgentFinding] = []
        evidence: list[EvidenceItem] = []
        warnings: list[str] = [
            "ML outputs are statistical model predictions, "
            "NOT independently verified security incidents."
        ]
        suspicious_count = 0
        uncertain_count = 0
        filtered_below_conf = 0
        class_counts: dict[str, int] = defaultdict(int)

        # Attribute clusters for statistical multi-flow co-occurrence correlation
        src_clusters: dict[str, list[tuple[int, str, str]]] = defaultdict(list)
        dst_clusters: dict[str, list[tuple[int, str, str]]] = defaultdict(list)
        port_clusters: dict[str, list[tuple[int, str, str]]] = defaultdict(list)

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
            class_counts[pred.predicted_class] += 1
            label_upper = pred.predicted_class.upper()
            is_flagged = label_upper not in {"BENIGN", "NORMAL"} and pred.schema_compatibility_ok
            if not is_flagged:
                continue

            if (
                not is_anomaly_model
                and pred.confidence_or_probability is not None
                and pred.confidence_or_probability < min_conf
            ):
                filtered_below_conf += 1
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

            uncertainty_note, is_uncertain = self._explain_uncertainty(
                is_anomaly_model=is_anomaly_model,
                probability=pred.confidence_or_probability,
                anomaly_score=pred.anomaly_score,
                threshold=pred.decision_threshold,
            )
            if is_uncertain:
                uncertain_count += 1

            score_desc = (
                f"anomaly_score={pred.anomaly_score:.4f} (uncalibrated outlier score)"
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
                    summary=(
                        f"[ML Prediction] {endpoint} -> '{pred.predicted_class}' ({score_desc})."
                    ),
                    details={
                        "prediction_id": pred.id,
                        "prediction_uid": pred.prediction_uid,
                        "evaluation_uid": pred.evaluation_uid,
                        "flow_id": flow_id,
                        "src_ip": flow.src_ip if flow is not None else None,
                        "dst_ip": flow.dst_ip if flow is not None else None,
                        "dst_port": flow.dst_port if flow is not None else None,
                        "protocol": flow.protocol if flow is not None else None,
                        "model_id": model.id,
                        "experiment_id": model.experiment_id,
                        "model_name": model.model_name,
                        "model_version": model.model_version,
                        "model_type": model.model_type,
                        "predicted_class": pred.predicted_class,
                        "probability": pred.confidence_or_probability,
                        "anomaly_score": pred.anomaly_score,
                        "decision_threshold": pred.decision_threshold,
                        "uncertainty_note": uncertainty_note,
                        "is_uncertain": is_uncertain,
                        "is_verified_incident": False,
                        "feature_drivers": driver_notes,
                    },
                )
            )
            if flow is not None:
                src_clusters[flow.src_ip].append((flow_id, ev_id, pred.predicted_class))
                dst_clusters[flow.dst_ip].append((flow_id, ev_id, pred.predicted_class))
                port_clusters[f"{flow.protocol}/{flow.dst_port}"].append(
                    (flow_id, ev_id, pred.predicted_class)
                )

            conf_value = (
                float(pred.confidence_or_probability)
                if (not is_anomaly_model and pred.confidence_or_probability is not None)
                else 0.55
            )
            conf_value = max(0.0, min(1.0, conf_value))
            findings.append(
                AgentFinding(
                    finding_id=f"ml_flag_{pred.id}",
                    title=f"ML Prediction '{pred.predicted_class}' on {endpoint}",
                    severity=(
                        "high"
                        if not is_anomaly_model and conf_value >= 0.8 and not is_uncertain
                        else "medium"
                    ),
                    confidence=conf_value,
                    category="anomaly_score_outlier"
                    if is_anomaly_model
                    else "ml_threat_prediction",
                    description=(
                        f"Model {model.model_name} {model.model_version} (experiment "
                        f"#{model.experiment_id}) predicted flow #{flow_id} as "
                        f"'{pred.predicted_class}' ({score_desc}). "
                        "Treat as model evidence requiring external/log corroboration."
                    ),
                    reasoning=(
                        f"{uncertainty_note} "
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
                        "prediction_id": pred.id,
                        "prediction_uid": pred.prediction_uid,
                        "model_id": model.id,
                        "experiment_id": model.experiment_id,
                        "entity_ip": flow.src_ip if flow is not None else None,
                        "src_ip": flow.src_ip if flow is not None else None,
                        "dst_ip": flow.dst_ip if flow is not None else None,
                        "dst_port": flow.dst_port if flow is not None else None,
                        "is_uncertain": is_uncertain,
                        "is_verified_incident": False,
                    },
                )
            )

        # Statistical multi-flow co-occurrence correlation (never invent causality)
        for attr_label, clusters in (
            ("Source IP", src_clusters),
            ("Destination IP", dst_clusters),
            ("Protocol/Port", port_clusters),
        ):
            for key_val, items in sorted(clusters.items()):
                if len(items) < 2:
                    continue
                cluster_refs = [item[1] for item in items[:12]]
                cluster_classes = sorted({item[2] for item in items})
                findings.append(
                    AgentFinding(
                        finding_id=f"ml_cluster_{len(findings) + 1}",
                        title=(
                            f"Correlated Suspicious ML Flows Sharing {attr_label}: {key_val} "
                            f"({len(items)} flows)"
                        ),
                        severity="high" if len(items) >= 4 else "medium",
                        confidence=min(0.88, 0.55 + 0.05 * len(items)),
                        category="ml_attribute_cluster",
                        description=(
                            f"{len(items)} suspicious ML predictions share {attr_label.lower()} "
                            f"'{key_val}' (predicted label(s): {', '.join(cluster_classes)})."
                        ),
                        reasoning=(
                            "Statistical co-occurrence across persisted FlowPrediction records; "
                            "no causal attack narrative inferred without corroborating logs or TI."
                        ),
                        evidence_refs=cluster_refs,
                        recommended_next_step=(
                            f"Inspect all flows involving {key_val} in Network Monitor and "
                            "submit indicator to Threat Intelligence Agent."
                        ),
                        metadata={
                            "shared_attribute": attr_label,
                            "shared_value": key_val,
                            "cluster_flow_count": len(items),
                            "flow_ids": [item[0] for item in items[:25]],
                            "entity_ip": key_val if "IP" in attr_label else None,
                            "is_verified_incident": False,
                        },
                    )
                )

        if len(matching_preds) > 0 and suspicious_count == 0:
            reasoning_steps.append(
                f"All {len(matching_preds)} evaluated flow(s) scored BENIGN/NORMAL or below "
                f"confidence threshold ({min_conf}); no suspicious predictions flagged."
            )
            summary = (
                f"Evaluated {len(matching_preds)} flow(s) using validated model "
                f"{model.model_name} {model.model_version} ({model.algorithm}): "
                "0 suspicious predictions flagged (clean verdict)."
            )
        else:
            summary = (
                f"Evaluated {len(matching_preds)} flow(s) using validated model "
                f"{model.model_name} {model.model_version} ({model.algorithm}). "
                f"Surfaced {suspicious_count} suspicious prediction(s) and "
                f"{len(findings) - suspicious_count} attribute cluster(s)."
            )

        return AgentDraftOutput(
            summary=summary,
            findings=findings,
            evidence=evidence,
            reasoning_steps=reasoning_steps,
            metrics={
                "model_id": model.id,
                "experiment_id": model.experiment_id,
                "model_name": f"{model.model_name} {model.model_version}",
                "model_type": model.model_type,
                "algorithm": model.algorithm,
                "schema_version": model.schema_version,
                "score_type": "anomaly_score" if is_anomaly_model else "probability",
                "decision_threshold": exp.decision_threshold if exp is not None else None,
                "flows_evaluated": len(matching_preds),
                "suspicious_flagged": suspicious_count,
                "uncertain_flagged": uncertain_count,
                "filtered_below_min_confidence": filtered_below_conf,
                "clean_verdict": len(matching_preds) > 0 and suspicious_count == 0,
                "class_counts": dict(class_counts),
                "top_feature_importances": [
                    {"feature": fn, "importance": imp} for fn, imp in top_importances
                ],
            },
            warnings=warnings,
        )
