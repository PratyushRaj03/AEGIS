"""Schema-aligned feature preprocessing and leakage guards for aegis.flow.v1."""

from __future__ import annotations

import re
from collections.abc import Sequence
from threading import Event
from typing import Any, Literal

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, RobustScaler, StandardScaler

from app.core.exceptions import (
    DataLeakageError,
    MLError,
    ModelCompatibilityError,
    WorkerCancelledError,
)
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

PORT_AGNOSTIC_NUMERIC_FEATURES: tuple[str, ...] = tuple(
    col for col in NUMERIC_FLOW_FEATURES if col not in {"src_port", "dst_port"}
)

PORT_AGNOSTIC_FEATURE_COLUMNS: tuple[str, ...] = (
    CATEGORICAL_FLOW_FEATURES + PORT_AGNOSTIC_NUMERIC_FEATURES
)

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

# Semantic attack label taxonomy: alias key -> (canonical multiclass label, attack family)
_CANONICAL_ATTACK_ALIASES: dict[str, tuple[str, str]] = {
    "bot": ("Bot", "Botnet"),
    "botnet": ("Bot", "Botnet"),
    "ddos": ("DDoS", "DDoS"),
    "dos slowloris": ("DoS slowloris", "DoS"),
    "slowloris": ("DoS slowloris", "DoS"),
    "dos slowhttptest": ("DoS Slowhttptest", "DoS"),
    "slowhttptest": ("DoS Slowhttptest", "DoS"),
    "dos hulk": ("DoS Hulk", "DoS"),
    "hulk": ("DoS Hulk", "DoS"),
    "dos goldeneye": ("DoS GoldenEye", "DoS"),
    "goldeneye": ("DoS GoldenEye", "DoS"),
    "dos": ("DoS", "DoS"),
    "heartbleed": ("Heartbleed", "Exploitation"),
    "portscan": ("PortScan", "Reconnaissance"),
    "port scan": ("PortScan", "Reconnaissance"),
    "port-scan": ("PortScan", "Reconnaissance"),
    "ftp-patator": ("FTP-Patator", "Brute Force"),
    "ftp patator": ("FTP-Patator", "Brute Force"),
    "ssh-patator": ("SSH-Patator", "Brute Force"),
    "ssh patator": ("SSH-Patator", "Brute Force"),
    "infiltration": ("Infiltration", "Infiltration"),
    "infilteration": ("Infiltration", "Infiltration"),
    "web attack - brute force": ("Web Attack - Brute Force", "Web Attack"),
    "web attack brute force": ("Web Attack - Brute Force", "Web Attack"),
    "web attack - xss": ("Web Attack - XSS", "Web Attack"),
    "web attack xss": ("Web Attack - XSS", "Web Attack"),
    "web attack - sql injection": ("Web Attack - Sql Injection", "Web Attack"),
    "web attack sql injection": ("Web Attack - Sql Injection", "Web Attack"),
    "web attack - sqli": ("Web Attack - Sql Injection", "Web Attack"),
    "fuzzers": ("Fuzzers", "Fuzzing"),
    "fuzzer": ("Fuzzers", "Fuzzing"),
    "analysis": ("Analysis", "Analysis"),
    "backdoor": ("Backdoor", "Backdoor"),
    "backdoors": ("Backdoors", "Backdoor"),
    "exploits": ("Exploits", "Exploitation"),
    "exploit": ("Exploits", "Exploitation"),
    "generic": ("Generic", "Generic"),
    "reconnaissance": ("Reconnaissance", "Reconnaissance"),
    "shellcode": ("Shellcode", "Exploitation"),
    "worms": ("Worms", "Malware"),
    "attack": ("ATTACK", "Attack"),
    "1": ("ATTACK", "Attack"),
    "1.0": ("ATTACK", "Attack"),
}

ATTACK_FAMILY_MAP: dict[str, str] = {
    "BENIGN": "BENIGN",
    **{canon: family for canon, family in _CANONICAL_ATTACK_ALIASES.values()},
}


def _canonicalize_label_lookup_key(raw_text: str) -> str:
    """Normalize Unicode dashes, replacement characters, and spacing for safe taxonomy matching."""
    cleaned = (
        raw_text.replace("\u0096", "-")
        .replace("\u2013", "-")
        .replace("\u2014", "-")
        .replace("\u2212", "-")
        .replace("\ufffd", "-")
    )
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    cleaned = re.sub(r"\s*-\s*", " - ", cleaned)
    cleaned = re.sub(r"^ftp\s*-\s*patator$", "ftp-patator", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"^ssh\s*-\s*patator$", "ssh-patator", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"^port\s*-\s*scan$", "port-scan", cleaned, flags=re.IGNORECASE)
    # Collapse double spaces around Web Attack separator without erasing hyphens elsewhere
    cleaned = re.sub(
        r"^web\s+attack\s*-\s*(.+)$",
        r"web attack - \1",
        cleaned,
        flags=re.IGNORECASE,
    )
    return re.sub(r"\s+", " ", cleaned).strip().lower()

_DATASET_FEATURE_SOURCE_COLUMNS: dict[str, dict[str, tuple[str, ...]]] = {
    "cicids2017": {
        "protocol": ("Protocol", "protocol"),
        "src_port": ("Source Port", "Src Port", "src_port"),
        "dst_port": ("Destination Port", "Dst Port", "dst_port"),
        "duration_sec": ("Flow Duration", "duration_sec"),
        "fwd_packets": ("Total Fwd Packets", "Tot Fwd Pkts", "fwd_packets"),
        "bwd_packets": ("Total Backward Packets", "Tot Bwd Pkts", "bwd_packets"),
        "fwd_bytes": ("Total Length of Fwd Packets", "TotLen Fwd Pkts", "fwd_bytes"),
        "bwd_bytes": ("Total Length of Bwd Packets", "TotLen Bwd Pkts", "bwd_bytes"),
        "packets_per_sec": ("Flow Packets/s", "Flow Pkts/s", "packets_per_sec"),
        "bytes_per_sec": ("Flow Bytes/s", "Flow Byts/s", "bytes_per_sec"),
        "pkt_size_min": ("Min Packet Length", "Pkt Len Min", "pkt_size_min"),
        "pkt_size_max": ("Max Packet Length", "Pkt Len Max", "pkt_size_max"),
        "pkt_size_mean": ("Packet Length Mean", "Pkt Len Mean", "pkt_size_mean"),
        "pkt_size_std": ("Packet Length Std", "Pkt Len Std", "pkt_size_std"),
        "iat_min": ("Flow IAT Min", "iat_min"),
        "iat_max": ("Flow IAT Max", "iat_max"),
        "iat_mean": ("Flow IAT Mean", "iat_mean"),
        "iat_std": ("Flow IAT Std", "iat_std"),
        "syn_flag_count": ("SYN Flag Count", "SYN Flag Cnt", "syn_flag_count"),
        "ack_flag_count": ("ACK Flag Count", "ACK Flag Cnt", "ack_flag_count"),
        "fin_flag_count": ("FIN Flag Count", "FIN Flag Cnt", "fin_flag_count"),
        "rst_flag_count": ("RST Flag Count", "RST Flag Cnt", "rst_flag_count"),
    },
    "unsw_nb15": {
        "protocol": ("proto", "protocol"),
        "src_port": ("sport", "src_port"),
        "dst_port": ("dsport", "dst_port"),
        "duration_sec": ("dur", "duration_sec"),
        "fwd_packets": ("spkts", "fwd_packets"),
        "bwd_packets": ("dpkts", "bwd_packets"),
        "fwd_bytes": ("sbytes", "fwd_bytes"),
        "bwd_bytes": ("dbytes", "bwd_bytes"),
        "iat_mean": ("sinpkt", "iat_mean"),
    },
}

_MISSING_STRINGS = frozenset({"", "nan", "none", "null", "na"})


def _audit_raw_feature_quality(
    work: pd.DataFrame,
    *,
    dataset_key: str,
) -> dict[str, dict[str, int]]:
    """Inspect mapped columns for missing, infinite, negative sentinel, and non-numeric values."""
    missing_counts: dict[str, int] = {}
    infinite_counts: dict[str, int] = {}
    invalid_counts: dict[str, int] = {}
    negative_counts: dict[str, int] = {}

    source_map = _DATASET_FEATURE_SOURCE_COLUMNS.get(dataset_key, {})
    columns_present = set(work.columns)

    for feature_col in ALL_FLOW_FEATURE_COLUMNS:
        candidates = source_map.get(feature_col, (feature_col,))
        matched_col = next((c for c in candidates if c in columns_present), None)
        if matched_col is None and feature_col in columns_present:
            matched_col = feature_col
        if matched_col is None:
            continue

        raw_series = work[matched_col]
        str_lower = raw_series.astype(str).str.strip().str.lower()
        is_missing = raw_series.isna() | str_lower.isin(_MISSING_STRINGS)

        if feature_col == "protocol":
            miss_n = int(is_missing.sum())
            if miss_n > 0:
                missing_counts[feature_col] = miss_n
            continue

        numeric = pd.to_numeric(raw_series, errors="coerce")
        is_inf = pd.Series(np.isinf(numeric.fillna(0.0).to_numpy()), index=raw_series.index)
        is_neg = (numeric < 0) & pd.Series(
            np.isfinite(numeric.fillna(0.0).to_numpy()), index=raw_series.index
        )
        is_non_numeric = numeric.isna() & ~is_missing

        miss_n = int(is_missing.sum())
        inf_n = int(is_inf.sum())
        neg_n = int(is_neg.sum())
        inv_n = neg_n + int(is_non_numeric.sum())

        if miss_n > 0:
            missing_counts[feature_col] = miss_n
        if inf_n > 0:
            infinite_counts[feature_col] = inf_n
        if neg_n > 0:
            negative_counts[feature_col] = neg_n
        if inv_n > 0:
            invalid_counts[feature_col] = inv_n

    return {
        "missing_values_per_feature": missing_counts,
        "infinite_values_per_feature": infinite_counts,
        "invalid_values_per_feature": invalid_counts,
        "negative_sentinel_counts_per_feature": negative_counts,
    }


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
    if not feature_columns:
        raise ModelCompatibilityError(
            f"Model defines zero feature columns for {FLOW_SCHEMA_VERSION}."
        )
    unknown = [col for col in feature_columns if col not in ALL_FLOW_FEATURE_COLUMNS]
    if unknown:
        raise ModelCompatibilityError(
            f"Model expects unsupported feature columns outside {FLOW_SCHEMA_VERSION}: {unknown}"
        )


def normalize_target_label(raw_label: Any) -> str | None:
    """Standardize benign labels and recognized attack taxonomy names cleanly."""
    if raw_label is None:
        return None
    raw_text = re.sub(r"\s+", " ", str(raw_label)).strip()
    if not raw_text or raw_text.lower() in {"nan", "none", "unknown", "<missing>"}:
        return None
    lookup_key = _canonicalize_label_lookup_key(raw_text)
    if lookup_key in _NORMAL_LABEL_SYNONYMS:
        return "BENIGN"
    canonical = _CANONICAL_ATTACK_ALIASES.get(lookup_key)
    if canonical is not None:
        return canonical[0]
    return raw_text


def get_attack_family(raw_label: Any) -> str | None:
    """Return the coarse security attack family for a label while distinguishing attack classes."""
    canon = normalize_target_label(raw_label)
    if canon is None:
        return None
    return ATTACK_FAMILY_MAP.get(canon, canon)


DEFAULT_BINARY_MAPPING_SPEC: dict[str, str] = {
    "BENIGN": "BENIGN",
    **{
        canon: "ATTACK"
        for canon, _ in sorted(_CANONICAL_ATTACK_ALIASES.values(), key=lambda x: x[0])
    },
}

BINARY_ATTACK_LABEL_MAP: dict[str, str] = {
    "BENIGN": "BENIGN",
    **{alias.upper(): "ATTACK" for alias in _CANONICAL_ATTACK_ALIASES},
    **{canon.upper(): "ATTACK" for canon, _ in _CANONICAL_ATTACK_ALIASES.values()},
}


def map_binary_attack_label(
    raw_label: Any,
    *,
    label_map: dict[str, str] | None = None,
    strict: bool = True,
) -> str | None:
    """Map documented source labels into binary BENIGN/ATTACK, failing loudly on unknown labels."""
    base = normalize_target_label(raw_label)
    if base is None:
        return None

    source_spec = label_map or BINARY_ATTACK_LABEL_MAP
    lookup = {
        _canonicalize_label_lookup_key(k): v.strip().upper()
        for k, v in source_spec.items()
    }
    key = _canonicalize_label_lookup_key(base)
    if key in lookup:
        return lookup[key]
    raw_upper_key = base.strip().lower()
    if raw_upper_key in lookup:
        return lookup[raw_upper_key]
    if strict:
        raise ModelCompatibilityError(
            f"Unsupported class label '{base}' for binary cross-dataset mapping. "
            f"Supported labels: {sorted((label_map or DEFAULT_BINARY_MAPPING_SPEC).keys())}."
        )
    raise ModelCompatibilityError(
        f"Unrecognized class label '{base}' cannot be safely mapped without explicit specification."
    )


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
    label_mapping_mode: Literal["preserve", "binary_attack"] = "preserve",
    binary_label_map: dict[str, str] | None = None,
    strict_label_map: bool = False,
    cancel_event: Event | None = None,
) -> tuple[pd.DataFrame, pd.Series | None, pd.Series | None, dict[str, Any]]:
    """Map an imported dataset DataFrame into aegis.flow.v1 features + isolated targets."""
    if df.empty:
        raise MLError("Cannot prepare ML features from an empty dataset.")

    work = df.copy()
    work.columns = [str(c).strip() for c in work.columns]
    if "aegis_normalized_label" in work.columns and label_column is None:
        label_column = "aegis_normalized_label"

    original_rows = int(len(work))
    raw_quality = _audit_raw_feature_quality(work, dataset_key=dataset_key)

    feature_rows: list[dict[str, Any]] = []
    labels: list[str | None] = []
    original_labels: list[str | None] = []
    groups: list[str | None] = []
    retained_row_indices: list[int] = []
    mapped_col_counts: dict[str, int] = {col: 0 for col in ALL_FLOW_FEATURE_COLUMNS}

    rows_rejected_mapping = 0
    rows_rejected_invalid_label = 0
    rejection_reasons: list[str] = []
    max_reasons = 25

    col_names = list(work.columns)
    for row_idx, values in enumerate(work.itertuples(index=False, name=None)):
        if cancel_event is not None and row_idx % 5000 == 0 and cancel_event.is_set():
            raise WorkerCancelledError("ML preprocessing cancelled by user.")

        row = dict(zip(col_names, values, strict=False))
        try:
            env = _map_row(row, dataset_key=dataset_key, label_column=label_column)
        except Exception as exc:
            rows_rejected_mapping += 1
            if len(rejection_reasons) < max_reasons:
                rejection_reasons.append(
                    f"row {row_idx}: mapping rejected ({type(exc).__name__}: {exc})"
                )
            continue

        raw_lbl = env.ground_truth_label
        if raw_lbl is None and label_column and label_column in row:
            raw_lbl = row.get(label_column)
        orig_lbl = normalize_target_label(raw_lbl)
        if label_mapping_mode == "binary_attack":
            norm_lbl = map_binary_attack_label(
                raw_lbl,
                label_map=binary_label_map,
                strict=strict_label_map,
            )
        else:
            norm_lbl = orig_lbl

        if require_labels and norm_lbl is None:
            rows_rejected_invalid_label += 1
            if len(rejection_reasons) < max_reasons:
                rejection_reasons.append(
                    f"row {row_idx}: rejected due to missing/invalid label ({raw_lbl!r})"
                )
            continue

        feat_dict = env.normalized_features.model_dump()
        feature_rows.append(feat_dict)
        retained_row_indices.append(row_idx)
        for col, val in feat_dict.items():
            if val is not None:
                mapped_col_counts[col] += 1

        labels.append(norm_lbl)
        original_labels.append(orig_lbl)

        src_ip = env.metadata.src_ip
        dst_ip = env.metadata.dst_ip
        if src_ip and dst_ip:
            pair = tuple(sorted((src_ip, dst_ip)))
            groups.append(f"{pair[0]}<->{pair[1]}")
        else:
            groups.append(None)

    if not feature_rows:
        reason_hint = rejection_reasons[0] if rejection_reasons else "no valid rows remained"
        raise MLError(
            f"No valid rows remained after schema mapping and label validation ({reason_hint})."
        )

    x_df = pd.DataFrame(feature_rows, columns=list(ALL_FLOW_FEATURE_COLUMNS))
    for num_col in NUMERIC_FLOW_FEATURES:
        x_df[num_col] = pd.to_numeric(x_df[num_col], errors="coerce").astype("float64")
    x_df["protocol"] = x_df["protocol"].fillna("UNKNOWN").astype(str)

    assert_no_forbidden_features(list(x_df.columns))

    y_series: pd.Series | None = pd.Series(labels, name="ground_truth_label", dtype="object")
    if y_series is not None and not require_labels and y_series.isna().all():
        y_series = None

    class_distribution: dict[str, int] = {}
    original_class_distribution: dict[str, int] = {}
    valid_label_count = 0
    if y_series is not None:
        valid_labels = y_series.dropna().astype(str)
        valid_label_count = int(len(valid_labels))
        class_distribution = {str(k): int(v) for k, v in valid_labels.value_counts().items()}
        orig_series = pd.Series(original_labels, dtype="object").dropna().astype(str)
        original_class_distribution = {
            str(k): int(v) for k, v in orig_series.value_counts().items()
        }

    group_series: pd.Series | None = None
    if any(g is not None for g in groups):
        group_series = pd.Series(
            [g if g is not None else f"row_{idx}" for idx, g in enumerate(groups)],
            name="endpoint_group",
        )

    zero_duration_flows = int((x_df["duration_sec"] == 0.0).sum())
    post_map_missing_per_feature = {
        col: int(x_df[col].isna().sum())
        for col in NUMERIC_FLOW_FEATURES
        if int(x_df[col].isna().sum()) > 0
    }
    populated_cols = [c for c, cnt in mapped_col_counts.items() if cnt > 0]
    missing_cols = [c for c, cnt in mapped_col_counts.items() if cnt == 0]
    rows_retained = int(len(x_df))
    rows_rejected = rows_rejected_mapping + rows_rejected_invalid_label

    preprocessing_audit: dict[str, Any] = {
        "schema_version": FLOW_SCHEMA_VERSION,
        "dataset_key": dataset_key,
        "label_mapping_mode": label_mapping_mode,
        "original_rows": original_rows,
        "rows_retained": rows_retained,
        "rows_rejected": rows_rejected,
        "rows_rejected_mapping": rows_rejected_mapping,
        "rows_rejected_invalid_label": rows_rejected_invalid_label,
        "rejection_reasons": rejection_reasons,
        "zero_duration_flows": zero_duration_flows,
        "valid_label_count": valid_label_count,
        "class_distribution": class_distribution,
        "original_class_distribution": original_class_distribution,
        "final_feature_count": len(ALL_FLOW_FEATURE_COLUMNS),
        **raw_quality,
        "post_map_missing_per_feature": post_map_missing_per_feature,
    }

    schema_report = {
        "schema_version": FLOW_SCHEMA_VERSION,
        "total_mapped_rows": rows_retained,
        "rows_dropped_missing_label": rows_rejected_invalid_label,
        "rows_rejected_mapping": rows_rejected_mapping,
        "populated_features": populated_cols,
        "unavailable_features": missing_cols,
        "feature_count": len(ALL_FLOW_FEATURE_COLUMNS),
        "retained_row_indices": retained_row_indices,
        "preprocessing_audit": preprocessing_audit,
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


def build_sklearn_preprocessor(
    *,
    numeric_features: Sequence[str] | None = None,
    scale_numeric: bool = False,
    scaler_type: Literal["none", "standard", "robust"] = "none",
) -> ColumnTransformer:
    """Create a scikit-learn ColumnTransformer strictly fitted on training splits."""
    selected_numeric = list(numeric_features or NUMERIC_FLOW_FEATURES)
    num_steps: list[tuple[str, Any]] = [
        ("imputer", SimpleImputer(strategy="median", keep_empty_features=True))
    ]
    effective_scaler = scaler_type
    if effective_scaler == "none" and scale_numeric:
        effective_scaler = "standard"
    if effective_scaler == "standard":
        num_steps.append(("scaler", StandardScaler()))
    elif effective_scaler == "robust":
        num_steps.append(("scaler", RobustScaler()))

    cat_pipeline = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="constant", fill_value="UNKNOWN")),
            ("encoder", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
        ]
    )

    return ColumnTransformer(
        transformers=[
            ("num", Pipeline(steps=num_steps), selected_numeric),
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
