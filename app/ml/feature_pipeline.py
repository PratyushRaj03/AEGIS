"""Schema-aligned feature preprocessing and leakage guards for aegis.flow.v1."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from app.core.exceptions import DataLeakageError, MLError, ModelCompatibilityError
from app.schemas.flow_schema import (
    FLOW_SCHEMA_VERSION,
    FlowFeatureEnvelope,
    map_cicids2017_row_to_standard,
    map_generic_row_to_standard,
    map_pcap_flow_to_standard,
    map_unsw_nb15_row_to_standard,
)

CATEGORICAL_FLOW_FEATURES: tuple[str, ...] = ("protocol",)

NUMERIC_FLOW_FEATURES: tuple[str, ...] = (
    "src_port",
    "dst_port",
    "duration_sec",
    "fwd_packets",
    "bwd_packets",
    "total_packets",
    "fwd_bytes",
    "bwd_bytes",
    "total_bytes",
    "packets_per_sec",
    "bytes_per_sec",
    "pkt_size_min",
    "pkt_size_max",
    "pkt_size_mean",
    "pkt_size_std",
    "iat_min",
    "iat_max",
    "iat_mean",
    "iat_std",
    "syn_flag_count",
    "ack_flag_count",
    "fin_flag_count",
    "rst_flag_count",
)

ALL_FLOW_FEATURE_COLUMNS: tuple[str, ...] = CATEGORICAL_FLOW_FEATURES + NUMERIC_FLOW_FEATURES

FORBIDDEN_FEATURE_TOKENS: frozenset[str] = frozenset(
    {
        "label",
        "attack_cat",
        "aegis_normalized_label",
        "target",
        "ground_truth_label",
        "y",
        "src_ip",
        "dst_ip",
        "flow_uid",
        "id",
        "capture_id",
        "dataset_import_id",
        "file_name",
        "raw_file_path",
        "first_seen",
        "last_seen",
    }
)

_NORMAL_LABEL_SYNONYMS = {"benign", "normal", "0", "0.0", "legitimate"}


def assert_no_forbidden_features(columns: Sequence[str]) -> None:
    """Reject target labels, identifiers, or raw endpoint/file attributes in model features."""
    lowered = {col.strip().lower(): col for col in columns}
    violations = sorted(
        lowered[tok] for tok in FORBIDDEN_FEATURE_TOKENS if tok in lowered
    )
    if violations:
        raise DataLeakageError(
            f"Forbidden label or identifier columns detected in feature matrix: {violations}"
        )


def validate_schema_compatibility(
    feature_columns: Sequence[str],
    schema_version: str,
) -> None:
    """Verify that model artifacts strictly align with the active aegis.flow.v1 schema."""
    if schema_version != FLOW_SCHEMA_VERSION:
        raise ModelCompatibilityError(
            f"Incompatible feature schema '{schema_version}'. Expected '{FLOW_SCHEMA_VERSION}'."
        )
    unknown = [col for col in feature_columns if col not in ALL_FLOW_FEATURE_COLUMNS]
    if unknown:
        raise ModelCompatibilityError(
            f"Model expects unsupported feature columns outside {FLOW_SCHEMA_VERSION}: {unknown}"
        )


def normalize_target_label(raw_label: Any) -> str | None:
    """Standardize benign labels to 'BENIGN' while preserving attack category names."""
    if raw_label is None:
        return None
    text = str(raw_label).strip()
    if not text or text.lower() in {"nan", "none", "unknown", "<missing>"}:
        return None
    if text.lower() in _NORMAL_LABEL_SYNONYMS:
        return "BENIGN"
    return text


def _map_row(
    row: dict[str, Any],
    dataset_key: str,
    label_column: str | None,
) -> FlowFeatureEnvelope:
    if dataset_key == "cicids2017":
        return map_cicids2017_row_to_standard(row)
    if dataset_key == "unsw_nb15":
        return map_unsw_nb15_row_to_standard(row)
    return map_generic_row_to_standard(row, label_column=label_column)


def prepare_dataset_frame(
    df: pd.DataFrame,
    *,
    dataset_key: str,
    label_column: str | None = None,
    require_labels: bool = True,
) -> tuple[pd.DataFrame, pd.Series | None, pd.Series | None, dict[str, Any]]:
    """Map an imported dataset DataFrame into aegis.flow.v1 features + isolated targets."""
    if df.empty:
        raise MLError("Cannot prepare ML features from an empty dataset.")

    work = df.copy()
    work.columns = [str(c).strip() for c in work.columns]
    if "aegis_normalized_label" in work.columns and label_column is None:
        label_column = "aegis_normalized_label"

    feature_rows: list[dict[str, Any]] = []
    labels: list[str | None] = []
    groups: list[str | None] = []
    mapped_col_counts: dict[str, int] = {col: 0 for col in ALL_FLOW_FEATURE_COLUMNS}

    for row in work.to_dict(orient="records"):
        env = _map_row(row, dataset_key=dataset_key, label_column=label_column)
        feat_dict = env.normalized_features.model_dump()
        feature_rows.append(feat_dict)
        for col, val in feat_dict.items():
            if val is not None:
                mapped_col_counts[col] += 1

        raw_lbl = env.ground_truth_label
        if raw_lbl is None and label_column and label_column in row:
            raw_lbl = row.get(label_column)
        labels.append(normalize_target_label(raw_lbl))

        src_ip = env.metadata.src_ip
        dst_ip = env.metadata.dst_ip
        if src_ip and dst_ip:
            pair = tuple(sorted((src_ip, dst_ip)))
            groups.append(f"{pair[0]}<->{pair[1]}")
        else:
            groups.append(None)

    x_df = pd.DataFrame(feature_rows, columns=list(ALL_FLOW_FEATURE_COLUMNS))
    for num_col in NUMERIC_FLOW_FEATURES:
        x_df[num_col] = pd.to_numeric(x_df[num_col], errors="coerce").astype("float64")
    x_df["protocol"] = x_df["protocol"].fillna("UNKNOWN").astype(str)

    assert_no_forbidden_features(list(x_df.columns))

    y_series = pd.Series(labels, name="ground_truth_label", dtype="object")
    if require_labels:
        valid_mask = y_series.notna()
        dropped = int((~valid_mask).sum())
        if dropped > 0:
            x_df = x_df.loc[valid_mask].reset_index(drop=True)
            y_series = y_series.loc[valid_mask].reset_index(drop=True)
            groups = [g for g, keep in zip(groups, valid_mask, strict=False) if keep]
        if x_df.empty:
            raise MLError(
                "No valid ground-truth labels found in the selected dataset for supervised training."
            )
    else:
        dropped = 0
        if y_series.isna().all():
            y_series = None

    group_series: pd.Series | None = None
    if any(g is not None for g in groups):
        group_series = pd.Series(
            [g if g is not None else f"row_{idx}" for idx, g in enumerate(groups)],
            name="endpoint_group",
        )

    populated_cols = [c for c, cnt in mapped_col_counts.items() if cnt > 0]
    missing_cols = [c for c, cnt in mapped_col_counts.items() if cnt == 0]
    schema_report = {
        "schema_version": FLOW_SCHEMA_VERSION,
        "total_mapped_rows": int(len(x_df)),
        "rows_dropped_missing_label": dropped,
        "populated_features": populated_cols,
        "unavailable_features": missing_cols,
        "feature_count": len(ALL_FLOW_FEATURE_COLUMNS),
    }
    return x_df, y_series, group_series, schema_report


def extract_features_from_network_flows(flows: Sequence[Any]) -> tuple[pd.DataFrame, list[int]]:
    """Convert persisted NetworkFlow ORM rows into schema-aligned inference DataFrame."""
    feature_rows: list[dict[str, Any]] = []
    flow_ids: list[int] = []

    for flow in flows:
        tcp_counts: dict[str, int] = {}
        if getattr(flow, "tcp_flags", None):
            for token in str(flow.tcp_flags).split(","):
                if ":" in token:
                    k, v = token.split(":", 1)
                    try:
                        tcp_counts[k.strip()] = int(v.strip())
                    except ValueError:
                        continue

        flow_dict = {
            "src_ip": flow.src_ip,
            "dst_ip": flow.dst_ip,
            "src_port": flow.src_port,
            "dst_port": flow.dst_port,
            "protocol": flow.protocol,
            "first_seen": flow.first_seen,
            "last_seen": flow.last_seen,
            "duration_sec": flow.duration_sec,
            "fwd_packets": flow.fwd_packets,
            "bwd_packets": flow.bwd_packets,
            "fwd_bytes": flow.fwd_bytes,
            "bwd_bytes": flow.bwd_bytes,
            "total_packets": flow.total_packets,
            "total_bytes": flow.total_bytes,
            "tcp_flags_counts": tcp_counts,
            "pkt_size_min": flow.pkt_size_min,
            "pkt_size_max": flow.pkt_size_max,
            "pkt_size_mean": flow.pkt_size_mean,
            "pkt_size_std": flow.pkt_size_std,
            "iat_min": flow.iat_min,
            "iat_max": flow.iat_max,
            "iat_mean": flow.iat_mean,
            "iat_std": flow.iat_std,
        }
        env = map_pcap_flow_to_standard(flow_dict, source_provenance=flow.source_provenance)
        feature_rows.append(env.normalized_features.model_dump())
        flow_ids.append(int(flow.id))

    if not feature_rows:
        return pd.DataFrame(columns=list(ALL_FLOW_FEATURE_COLUMNS)), []

    x_df = pd.DataFrame(feature_rows, columns=list(ALL_FLOW_FEATURE_COLUMNS))
    for num_col in NUMERIC_FLOW_FEATURES:
        x_df[num_col] = pd.to_numeric(x_df[num_col], errors="coerce").astype("float64")
    x_df["protocol"] = x_df["protocol"].fillna("UNKNOWN").astype(str)
    assert_no_forbidden_features(list(x_df.columns))
    return x_df, flow_ids


def build_sklearn_preprocessor(*, scale_numeric: bool = False) -> ColumnTransformer:
    """Create a scikit-learn ColumnTransformer strictly fitted on training splits."""
    num_steps: list[tuple[str, Any]] = [
        ("imputer", SimpleImputer(strategy="median", keep_empty_features=True))
    ]
    if scale_numeric:
        num_steps.append(("scaler", StandardScaler()))

    cat_pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="constant", fill_value="UNKNOWN")),
            ("encoder", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
        ]
    )

    return ColumnTransformer(
        transformers=[
            ("num", Pipeline(steps=num_steps), list(NUMERIC_FLOW_FEATURES)),
            ("cat", cat_pipeline, list(CATEGORICAL_FLOW_FEATURES)),
        ],
        remainder="drop",
        verbose_feature_names_out=False,
    )


def get_transformed_feature_names(preprocessor: ColumnTransformer) -> list[str]:
    """Return ordered output feature names after ColumnTransformer fitting."""
    try:
        names = preprocessor.get_feature_names_out()
        return [str(n) for n in names]
    except Exception:
        return list(ALL_FLOW_FEATURE_COLUMNS)
