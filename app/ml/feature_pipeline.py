"""Schema-aligned feature preprocessing and leakage guards for aegis.flow.v1."""

from __future__ import annotations

import re
from collections.abc import Sequence
from functools import lru_cache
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
    _PROTOCOL_MAP,
    FLOW_SCHEMA_VERSION,
    FlowFeatureEnvelope,
    _derive_rates,
    _normalize_protocol,
    _safe_non_negative_float,
    _safe_non_negative_int,
    _safe_port,
    map_cicids2017_row_to_standard,
    map_generic_row_to_standard,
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


@lru_cache(maxsize=4096)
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
        num_arr = numeric.to_numpy(dtype="float64", copy=False)
        is_inf_arr = np.isinf(num_arr)
        is_neg_arr = np.isfinite(num_arr) & (num_arr < 0.0)
        is_non_numeric = np.isnan(num_arr) & ~is_missing.to_numpy()

        miss_n = int(is_missing.sum())
        inf_n = int(np.count_nonzero(is_inf_arr))
        neg_n = int(np.count_nonzero(is_neg_arr))
        inv_n = neg_n + int(np.count_nonzero(is_non_numeric))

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


@lru_cache(maxsize=4096)
def _normalize_target_label_str(raw_text: str) -> str | None:
    cleaned_ws = re.sub(r"\s+", " ", raw_text).strip()
    if not cleaned_ws or cleaned_ws.lower() in {"nan", "none", "unknown", "<missing>"}:
        return None
    lookup_key = _canonicalize_label_lookup_key(cleaned_ws)
    if lookup_key in _NORMAL_LABEL_SYNONYMS:
        return "BENIGN"
    canonical = _CANONICAL_ATTACK_ALIASES.get(lookup_key)
    if canonical is not None:
        return canonical[0]
    return cleaned_ws


def normalize_target_label(raw_label: Any) -> str | None:
    """Standardize benign labels and recognized attack taxonomy names cleanly."""
    if raw_label is None:
        return None
    if isinstance(raw_label, float) and np.isnan(raw_label):
        return None
    return _normalize_target_label_str(str(raw_label))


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


def _col_series(work: pd.DataFrame, col_name: str) -> pd.Series | None:
    if col_name not in work.columns:
        return None
    val = work[col_name]
    if isinstance(val, pd.DataFrame):
        return val.iloc[:, 0]
    return val


def _vec_non_negative_float(series: pd.Series | None, n_rows: int) -> np.ndarray:
    if series is None:
        return np.full(n_rows, np.nan, dtype="float64")
    if pd.api.types.is_numeric_dtype(series.dtype):
        arr = series.to_numpy(dtype="float64", copy=True)
    else:
        arr = pd.to_numeric(series, errors="coerce").to_numpy(dtype="float64", copy=True)
    arr[~np.isfinite(arr) | (arr < 0.0)] = np.nan
    return arr


def _vec_non_negative_int(series: pd.Series | None, n_rows: int) -> np.ndarray:
    arr = _vec_non_negative_float(series, n_rows)
    valid = np.isfinite(arr)
    if np.any(valid):
        arr[valid] = np.rint(arr[valid])
    return arr


def _vec_port(series: pd.Series | None, n_rows: int) -> np.ndarray:
    arr = _vec_non_negative_int(series, n_rows)
    arr[arr > 65535.0] = np.nan
    return arr


def _vec_protocol(series: pd.Series | None, n_rows: int) -> pd.Series:
    if series is None:
        return pd.Series(["UNKNOWN"] * n_rows, dtype="object")
    unique_vals = series.unique()
    lut: dict[Any, str] = {}
    for val in unique_vals:
        if val is None or (isinstance(val, float) and np.isnan(val)):
            lut[val] = "UNKNOWN"
            continue
        key = str(val).strip().lower()
        if not key or key in {"nan", "none", "<missing>"}:
            lut[val] = "UNKNOWN"
        else:
            if key.endswith(".0") and key[:-2].isdigit():
                key = key[:-2]
            lut[val] = _PROTOCOL_MAP.get(key, key.upper())
    return series.map(lut).fillna("UNKNOWN").astype(str)


def _prepare_structured_dataframe_fast(
    work: pd.DataFrame,
    *,
    dataset_key: str,
    label_column: str | None,
    require_labels: bool,
    label_mapping_mode: Literal["preserve", "binary_attack"],
    binary_label_map: dict[str, str] | None,
    strict_label_map: bool,
    cancel_event: Event | None,
) -> tuple[pd.DataFrame, pd.Series | None, pd.Series | None, dict[str, Any]]:
    """Vectorized schema alignment matching single-row Pydantic adapters bit-for-bit."""
    if cancel_event is not None and cancel_event.is_set():
        raise WorkerCancelledError("ML preprocessing cancelled by user.")

    n_rows = len(work)
    raw_quality = _audit_raw_feature_quality(work, dataset_key=dataset_key)
    data: dict[str, Any] = {}

    if dataset_key == "cicids2017":
        dur = _vec_non_negative_float(_col_series(work, "Flow Duration"), n_rows)
        valid_dur = np.isfinite(dur)
        dur[valid_dur] = np.round(dur[valid_dur] / 1_000_000.0, 6)

        fwd_pkts = _vec_non_negative_int(_col_series(work, "Total Fwd Packets"), n_rows)
        bwd_pkts = _vec_non_negative_int(_col_series(work, "Total Backward Packets"), n_rows)
        tot_pkts = np.where(
            np.isfinite(fwd_pkts) & np.isfinite(bwd_pkts), fwd_pkts + bwd_pkts, np.nan
        )

        fwd_bytes = _vec_non_negative_int(_col_series(work, "Total Length of Fwd Packets"), n_rows)
        bwd_bytes = _vec_non_negative_int(_col_series(work, "Total Length of Bwd Packets"), n_rows)
        tot_bytes = np.where(
            np.isfinite(fwd_bytes) & np.isfinite(bwd_bytes), fwd_bytes + bwd_bytes, np.nan
        )

        pos_dur = np.isfinite(dur) & (dur > 0.0)
        pps = np.where(
            pos_dur, _vec_non_negative_float(_col_series(work, "Flow Packets/s"), n_rows), np.nan
        )
        bps = np.where(
            pos_dur, _vec_non_negative_float(_col_series(work, "Flow Bytes/s"), n_rows), np.nan
        )

        iat_min = _vec_non_negative_float(_col_series(work, "Flow IAT Min"), n_rows)
        iat_max = _vec_non_negative_float(_col_series(work, "Flow IAT Max"), n_rows)
        iat_mean = _vec_non_negative_float(_col_series(work, "Flow IAT Mean"), n_rows)
        iat_std = _vec_non_negative_float(_col_series(work, "Flow IAT Std"), n_rows)
        for iat_arr in (iat_min, iat_max, iat_mean, iat_std):
            m = np.isfinite(iat_arr)
            iat_arr[m] = np.round(iat_arr[m] / 1_000_000.0, 6)

        data = {
            "protocol": _vec_protocol(_col_series(work, "Protocol"), n_rows),
            "src_port": _vec_port(_col_series(work, "Source Port"), n_rows),
            "dst_port": _vec_port(_col_series(work, "Destination Port"), n_rows),
            "duration_sec": dur,
            "fwd_packets": fwd_pkts,
            "bwd_packets": bwd_pkts,
            "total_packets": tot_pkts,
            "fwd_bytes": fwd_bytes,
            "bwd_bytes": bwd_bytes,
            "total_bytes": tot_bytes,
            "packets_per_sec": pps,
            "bytes_per_sec": bps,
            "pkt_size_min": _vec_non_negative_float(_col_series(work, "Min Packet Length"), n_rows),
            "pkt_size_max": _vec_non_negative_float(_col_series(work, "Max Packet Length"), n_rows),
            "pkt_size_mean": _vec_non_negative_float(
                _col_series(work, "Packet Length Mean"), n_rows
            ),
            "pkt_size_std": _vec_non_negative_float(_col_series(work, "Packet Length Std"), n_rows),
            "iat_min": iat_min,
            "iat_max": iat_max,
            "iat_mean": iat_mean,
            "iat_std": iat_std,
            "syn_flag_count": _vec_non_negative_int(_col_series(work, "SYN Flag Count"), n_rows),
            "ack_flag_count": _vec_non_negative_int(_col_series(work, "ACK Flag Count"), n_rows),
            "fin_flag_count": _vec_non_negative_int(_col_series(work, "FIN Flag Count"), n_rows),
            "rst_flag_count": _vec_non_negative_int(_col_series(work, "RST Flag Count"), n_rows),
        }
        src_ip_s = _col_series(work, "Source IP")
        dst_ip_s = _col_series(work, "Destination IP")
        raw_lbl_s = _col_series(work, label_column) if label_column else _col_series(work, "Label")
        if label_column and raw_lbl_s is None:
            raw_lbl_s = _col_series(work, "Label")
    else:  # unsw_nb15
        dur = _vec_non_negative_float(_col_series(work, "dur"), n_rows)
        fwd_pkts = _vec_non_negative_int(_col_series(work, "spkts"), n_rows)
        bwd_pkts = _vec_non_negative_int(_col_series(work, "dpkts"), n_rows)
        tot_pkts = np.where(
            np.isfinite(fwd_pkts) & np.isfinite(bwd_pkts), fwd_pkts + bwd_pkts, np.nan
        )
        fwd_bytes = _vec_non_negative_int(_col_series(work, "sbytes"), n_rows)
        bwd_bytes = _vec_non_negative_int(_col_series(work, "dbytes"), n_rows)
        tot_bytes = np.where(
            np.isfinite(fwd_bytes) & np.isfinite(bwd_bytes), fwd_bytes + bwd_bytes, np.nan
        )
        pos_dur = np.isfinite(dur) & (dur > 0.0)
        safe_dur = np.where(pos_dur, dur, 1.0)
        pps_derived = np.where(
            pos_dur & np.isfinite(tot_pkts), np.round(tot_pkts / safe_dur, 6), np.nan
        )
        bps_derived = np.where(
            pos_dur & np.isfinite(tot_bytes), np.round(tot_bytes / safe_dur, 6), np.nan
        )
        rate_arr = _vec_non_negative_float(_col_series(work, "rate"), n_rows)
        pps = np.where(pos_dur, np.where(np.isfinite(rate_arr), rate_arr, pps_derived), np.nan)
        bps = bps_derived

        smean = _vec_non_negative_float(_col_series(work, "smean"), n_rows)
        dmean = _vec_non_negative_float(_col_series(work, "dmean"), n_rows)
        pkt_mean = np.where(
            np.isfinite(smean) & np.isfinite(dmean),
            np.round((smean + dmean) / 2.0, 4),
            np.where(np.isfinite(smean), smean, dmean),
        )
        sinpkt = _vec_non_negative_float(_col_series(work, "sinpkt"), n_rows)
        dinpkt = _vec_non_negative_float(_col_series(work, "dinpkt"), n_rows)
        iat_mean = np.where(
            np.isfinite(sinpkt) & np.isfinite(dinpkt),
            np.round(((sinpkt / 1000.0) + (dinpkt / 1000.0)) / 2.0, 6),
            np.where(
                np.isfinite(sinpkt),
                np.round(sinpkt / 1000.0, 6),
                np.where(np.isfinite(dinpkt), np.round(dinpkt / 1000.0, 6), np.nan),
            ),
        )
        nan_vec = np.full(n_rows, np.nan, dtype="float64")
        data = {
            "protocol": _vec_protocol(_col_series(work, "proto"), n_rows),
            "src_port": _vec_port(_col_series(work, "sport"), n_rows),
            "dst_port": _vec_port(_col_series(work, "dsport"), n_rows),
            "duration_sec": dur,
            "fwd_packets": fwd_pkts,
            "bwd_packets": bwd_pkts,
            "total_packets": tot_pkts,
            "fwd_bytes": fwd_bytes,
            "bwd_bytes": bwd_bytes,
            "total_bytes": tot_bytes,
            "packets_per_sec": pps,
            "bytes_per_sec": bps,
            "pkt_size_min": nan_vec.copy(),
            "pkt_size_max": nan_vec.copy(),
            "pkt_size_mean": pkt_mean,
            "pkt_size_std": nan_vec.copy(),
            "iat_min": nan_vec.copy(),
            "iat_max": nan_vec.copy(),
            "iat_mean": iat_mean,
            "iat_std": nan_vec.copy(),
            "syn_flag_count": nan_vec.copy(),
            "ack_flag_count": nan_vec.copy(),
            "fin_flag_count": nan_vec.copy(),
            "rst_flag_count": nan_vec.copy(),
        }
        src_ip_s = _col_series(work, "srcip")
        dst_ip_s = _col_series(work, "dstip")

        # Exact UNSW label precedence (attack_cat -> label 0=Normal/1=Attack -> label_column)
        ac_s = _col_series(work, "attack_cat")
        bin_s = _col_series(work, "label")
        if label_column and label_column not in {"attack_cat", "label"}:
            raw_lbl_s = _col_series(work, label_column)
        elif ac_s is not None or bin_s is not None:
            raw_lbl_s = None  # compute combined UNSW raw labels below
        else:
            raw_lbl_s = None

    if cancel_event is not None and cancel_event.is_set():
        raise WorkerCancelledError("ML preprocessing cancelled by user.")

    # Resolve raw labels fast via unique-value lookup tables
    if dataset_key == "unsw_nb15" and raw_lbl_s is None:
        ac_s = _col_series(work, "attack_cat")
        bin_s = _col_series(work, "label")
        ac_str = (
            ac_s.fillna("").astype(str).str.strip()
            if ac_s is not None
            else pd.Series([""] * n_rows, index=work.index)
        )
        ac_valid = ~ac_str.isin({"", "nan", "None"})
        if bin_s is not None:
            b_str = bin_s.fillna("").astype(str).str.strip()
            b_valid = ~b_str.isin({"", "nan", "None"})
            b_norm = np.where(b_str.isin({"0", "0.0"}), "Normal", "Attack")
            raw_labels_arr = np.where(ac_valid, ac_str, np.where(b_valid, b_norm, None))
        else:
            raw_labels_arr = np.where(ac_valid, ac_str, None)
        raw_lbl_s = pd.Series(raw_labels_arr, index=work.index, dtype="object")
    elif raw_lbl_s is None:
        raw_lbl_s = pd.Series([None] * n_rows, index=work.index, dtype="object")

    unique_raw = raw_lbl_s.unique()
    orig_lut: dict[Any, str | None] = {}
    norm_lut: dict[Any, str | None] = {}
    for val in unique_raw:
        if val is None or (isinstance(val, float) and np.isnan(val)):
            orig_lbl = None
        else:
            s_val = str(val).strip()
            orig_lbl = (
                normalize_target_label(s_val)
                if s_val and s_val.lower() not in {"nan", "none", "null", "<missing>"}
                else None
            )
        orig_lut[val] = orig_lbl
        if label_mapping_mode == "binary_attack":
            norm_lut[val] = map_binary_attack_label(
                orig_lbl, label_map=binary_label_map, strict=strict_label_map
            )
        else:
            norm_lut[val] = orig_lbl

    orig_lbl_s = raw_lbl_s.map(orig_lut).astype("object")
    norm_lbl_s = raw_lbl_s.map(norm_lut).astype("object")

    keep_mask = norm_lbl_s.notna().to_numpy() if require_labels else np.ones(n_rows, dtype=bool)
    rows_rejected_invalid_label = int(n_rows - np.count_nonzero(keep_mask))

    rejection_reasons: list[str] = []
    if rows_rejected_invalid_label > 0:
        bad_indices = np.flatnonzero(~keep_mask)[:25]
        raw_arr = raw_lbl_s.to_numpy()
        for r_idx in bad_indices:
            rejection_reasons.append(
                f"row {int(r_idx)}: rejected due to missing/invalid label ({raw_arr[r_idx]!r})"
            )

    if not np.any(keep_mask):
        hint = rejection_reasons[0] if rejection_reasons else "no valid rows remained"
        raise MLError(
            f"No valid rows remained after schema mapping and label validation ({hint})."
        )

    x_full = pd.DataFrame(data, columns=list(ALL_FLOW_FEATURE_COLUMNS))
    for num_col in NUMERIC_FLOW_FEATURES:
        x_full[num_col] = x_full[num_col].astype("float64")

    if rows_rejected_invalid_label > 0:
        x_df = x_full.loc[keep_mask].reset_index(drop=True)
        y_retained = norm_lbl_s.to_numpy()[keep_mask]
        orig_retained = orig_lbl_s.to_numpy()[keep_mask]
        retained_row_indices = np.flatnonzero(keep_mask).tolist()
    else:
        x_df = x_full
        y_retained = norm_lbl_s.to_numpy()
        orig_retained = orig_lbl_s.to_numpy()
        retained_row_indices = list(range(n_rows))

    assert_no_forbidden_features(list(x_df.columns))

    y_series: pd.Series | None = pd.Series(y_retained, name="ground_truth_label", dtype="object")
    if not require_labels and y_series.isna().all():
        y_series = None

    class_distribution: dict[str, int] = {}
    original_class_distribution: dict[str, int] = {}
    valid_label_count = 0
    if y_series is not None:
        valid_labels = y_series.dropna().astype(str)
        valid_label_count = int(len(valid_labels))
        class_distribution = {str(k): int(v) for k, v in valid_labels.value_counts().items()}
        orig_valid = pd.Series(orig_retained, dtype="object").dropna().astype(str)
        original_class_distribution = {str(k): int(v) for k, v in orig_valid.value_counts().items()}

    group_series: pd.Series | None = None
    if src_ip_s is not None and dst_ip_s is not None:
        src_vals = src_ip_s.fillna("").astype(str).str.strip().to_numpy()[keep_mask]
        dst_vals = dst_ip_s.fillna("").astype(str).str.strip().to_numpy()[keep_mask]
        has_both = (src_vals != "") & (dst_vals != "")
        if np.any(has_both):
            lo = np.where(src_vals <= dst_vals, src_vals, dst_vals)
            hi = np.where(src_vals <= dst_vals, dst_vals, src_vals)
            grp_list = [
                f"{a}<->{b}" if ok else f"row_{idx}"
                for idx, (a, b, ok) in enumerate(zip(lo, hi, has_both, strict=False))
            ]
            group_series = pd.Series(grp_list, name="endpoint_group")

    rows_retained = int(len(x_df))
    mapped_col_counts: dict[str, int] = {}
    for col in ALL_FLOW_FEATURE_COLUMNS:
        if col == "protocol":
            proto_raw = (
                _col_series(work, "Protocol")
                if dataset_key == "cicids2017"
                else _col_series(work, "proto")
            )
            if proto_raw is None:
                mapped_col_counts[col] = 0
            else:
                # protocol column counts non-UNKNOWN mapped rows
                s_vals = x_df["protocol"].to_numpy()
                mapped_col_counts[col] = int(np.count_nonzero(s_vals != "UNKNOWN"))
        else:
            mapped_col_counts[col] = int(np.count_nonzero(np.isfinite(x_df[col].to_numpy())))

    zero_duration_flows = int(np.count_nonzero(x_df["duration_sec"].to_numpy() == 0.0))
    post_map_missing_per_feature = {
        col: int(np.count_nonzero(np.isnan(x_df[col].to_numpy())))
        for col in NUMERIC_FLOW_FEATURES
        if int(np.count_nonzero(np.isnan(x_df[col].to_numpy()))) > 0
    }
    populated_cols = [c for c, cnt in mapped_col_counts.items() if cnt > 0]
    missing_cols = [c for c, cnt in mapped_col_counts.items() if cnt == 0]

    preprocessing_audit: dict[str, Any] = {
        "schema_version": FLOW_SCHEMA_VERSION,
        "dataset_key": dataset_key,
        "label_mapping_mode": label_mapping_mode,
        "original_rows": n_rows,
        "rows_retained": rows_retained,
        "rows_rejected": rows_rejected_invalid_label,
        "rows_rejected_mapping": 0,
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
        "rows_rejected_mapping": 0,
        "populated_features": populated_cols,
        "unavailable_features": missing_cols,
        "feature_count": len(ALL_FLOW_FEATURE_COLUMNS),
        "retained_row_indices": retained_row_indices,
        "preprocessing_audit": preprocessing_audit,
    }
    return x_df, y_series, group_series, schema_report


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

    work = df.copy(deep=False)
    work.columns = [str(c).strip() for c in work.columns]
    if "aegis_normalized_label" in work.columns and label_column is None:
        label_column = "aegis_normalized_label"

    if dataset_key in {"cicids2017", "unsw_nb15"}:
        return _prepare_structured_dataframe_fast(
            work,
            dataset_key=dataset_key,
            label_column=label_column,
            require_labels=require_labels,
            label_mapping_mode=label_mapping_mode,
            binary_label_map=binary_label_map,
            strict_label_map=strict_label_map,
            cancel_event=cancel_event,
        )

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
        tcp_counts: dict[str, int] | None = None
        if getattr(flow, "tcp_flags", None):
            parsed_flags: dict[str, int] = {}
            for token in str(flow.tcp_flags).split(","):
                if ":" in token:
                    k, v = token.split(":", 1)
                    try:
                        parsed_flags[k.strip()] = int(v.strip())
                    except ValueError:
                        continue
            tcp_counts = parsed_flags or None

        duration = _safe_non_negative_float(flow.duration_sec)
        total_packets = _safe_non_negative_int(flow.total_packets)
        total_bytes = _safe_non_negative_int(flow.total_bytes)
        pps, bps = _derive_rates(duration, total_packets, total_bytes)

        feature_rows.append(
            {
                "protocol": _normalize_protocol(flow.protocol) or "UNKNOWN",
                "src_port": _safe_port(flow.src_port),
                "dst_port": _safe_port(flow.dst_port),
                "duration_sec": duration,
                "fwd_packets": _safe_non_negative_int(flow.fwd_packets),
                "bwd_packets": _safe_non_negative_int(flow.bwd_packets),
                "total_packets": total_packets,
                "fwd_bytes": _safe_non_negative_int(flow.fwd_bytes),
                "bwd_bytes": _safe_non_negative_int(flow.bwd_bytes),
                "total_bytes": total_bytes,
                "packets_per_sec": pps,
                "bytes_per_sec": bps,
                "pkt_size_min": _safe_non_negative_float(flow.pkt_size_min),
                "pkt_size_max": _safe_non_negative_float(flow.pkt_size_max),
                "pkt_size_mean": _safe_non_negative_float(flow.pkt_size_mean),
                "pkt_size_std": _safe_non_negative_float(flow.pkt_size_std),
                "iat_min": _safe_non_negative_float(flow.iat_min),
                "iat_max": _safe_non_negative_float(flow.iat_max),
                "iat_mean": _safe_non_negative_float(flow.iat_mean),
                "iat_std": _safe_non_negative_float(flow.iat_std),
                "syn_flag_count": _safe_non_negative_int(tcp_counts.get("SYN"))
                if tcp_counts
                else None,
                "ack_flag_count": _safe_non_negative_int(tcp_counts.get("ACK"))
                if tcp_counts
                else None,
                "fin_flag_count": _safe_non_negative_int(tcp_counts.get("FIN"))
                if tcp_counts
                else None,
                "rst_flag_count": _safe_non_negative_int(tcp_counts.get("RST"))
                if tcp_counts
                else None,
            }
        )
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
