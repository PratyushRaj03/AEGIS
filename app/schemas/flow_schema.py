"""Standardized internal network-flow feature schema and source mapping adapters."""

from __future__ import annotations

import math
from typing import Any

from pydantic import BaseModel, Field

FLOW_SCHEMA_VERSION = "aegis.flow.v1"

_PROTOCOL_MAP: dict[str, str] = {
    "0": "PROTO_0",
    "1": "ICMP",
    "6": "TCP",
    "17": "UDP",
    "58": "ICMPv6",
    "tcp": "TCP",
    "udp": "UDP",
    "icmp": "ICMP",
    "icmpv6": "ICMPv6",
}


def classify_numeric_value(value: Any) -> tuple[float | None, str]:
    """Parse numeric value and classify issues ('ok', 'missing', 'nan', 'inf', 'invalid')."""
    if value is None:
        return None, "missing"
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped or stripped.lower() in {"nan", "none", "null", "na"}:
            return None, "missing"
        value = stripped
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None, "invalid"
    if math.isnan(parsed):
        return None, "nan"
    if math.isinf(parsed):
        return None, "inf"
    return parsed, "ok"


def _safe_float(value: Any) -> float | None:
    parsed, status = classify_numeric_value(value)
    return parsed if status == "ok" else None


def _safe_non_negative_float(value: Any) -> float | None:
    parsed, status = classify_numeric_value(value)
    if status != "ok" or parsed is None or parsed < 0.0:
        return None
    return parsed


def _safe_non_negative_int(value: Any) -> int | None:
    parsed = _safe_non_negative_float(value)
    if parsed is None:
        return None
    return int(round(parsed))


def _safe_port(value: Any) -> int | None:
    parsed = _safe_non_negative_int(value)
    if parsed is None or parsed > 65535:
        return None
    return parsed


def _normalize_protocol(value: Any) -> str | None:
    if value is None:
        return None
    key = str(value).strip().lower()
    if not key or key in {"nan", "none", "<missing>"}:
        return None
    if key.endswith(".0") and key[:-2].isdigit():
        key = key[:-2]
    return _PROTOCOL_MAP.get(key, key.upper())


class StandardFlowFeatures(BaseModel):
    """Canonical model-ready flow features excluding ground-truth labels."""

    protocol: str | None = None
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    duration_sec: float | None = Field(default=None, ge=0.0)
    fwd_packets: int | None = Field(default=None, ge=0)
    bwd_packets: int | None = Field(default=None, ge=0)
    total_packets: int | None = Field(default=None, ge=0)
    fwd_bytes: int | None = Field(default=None, ge=0)
    bwd_bytes: int | None = Field(default=None, ge=0)
    total_bytes: int | None = Field(default=None, ge=0)
    packets_per_sec: float | None = Field(default=None, ge=0.0)
    bytes_per_sec: float | None = Field(default=None, ge=0.0)
    pkt_size_min: float | None = Field(default=None, ge=0.0)
    pkt_size_max: float | None = Field(default=None, ge=0.0)
    pkt_size_mean: float | None = Field(default=None, ge=0.0)
    pkt_size_std: float | None = Field(default=None, ge=0.0)
    iat_min: float | None = Field(default=None, ge=0.0)
    iat_max: float | None = Field(default=None, ge=0.0)
    iat_mean: float | None = Field(default=None, ge=0.0)
    iat_std: float | None = Field(default=None, ge=0.0)
    syn_flag_count: int | None = Field(default=None, ge=0)
    ack_flag_count: int | None = Field(default=None, ge=0)
    fin_flag_count: int | None = Field(default=None, ge=0)
    rst_flag_count: int | None = Field(default=None, ge=0)


class FlowFeatureMetadata(BaseModel):
    """Provenance and source metadata strictly separated from feature vectors."""

    schema_version: str = FLOW_SCHEMA_VERSION
    source_type: str
    source_provenance: str
    src_ip: str | None = None
    dst_ip: str | None = None
    first_seen: float | None = None
    last_seen: float | None = None
    mapped_fields: list[str] = Field(default_factory=list)
    missing_fields: list[str] = Field(default_factory=list)


class FlowFeatureEnvelope(BaseModel):
    """Four-part separation: raw source features, normalized features, metadata, and label."""

    raw_features: dict[str, Any]
    normalized_features: StandardFlowFeatures
    metadata: FlowFeatureMetadata
    ground_truth_label: str | None = None


def _compute_field_coverage(features: StandardFlowFeatures) -> tuple[list[str], list[str]]:
    mapped: list[str] = []
    missing: list[str] = []
    for name, value in features.model_dump().items():
        if value is not None:
            mapped.append(name)
        else:
            missing.append(name)
    return mapped, missing


def _derive_rates(
    duration_sec: float | None,
    total_packets: int | None,
    total_bytes: int | None,
) -> tuple[float | None, float | None]:
    if duration_sec is None or duration_sec <= 0.0:
        return None, None
    pps = round(total_packets / duration_sec, 6) if total_packets is not None else None
    bps = round(total_bytes / duration_sec, 6) if total_bytes is not None else None
    return pps, bps


def _microsec_to_sec(value: Any) -> float | None:
    parsed = _safe_non_negative_float(value)
    if parsed is None:
        return None
    return round(parsed / 1_000_000.0, 6)


def map_pcap_flow_to_standard(
    flow_data: dict[str, Any],
    *,
    source_provenance: str = "pcap_import",
) -> FlowFeatureEnvelope:
    """Map an extracted bidirectional PCAP flow dictionary into StandardFlowFeatures."""
    tcp_flags = flow_data.get("tcp_flags_counts") or {}
    duration = _safe_non_negative_float(flow_data.get("duration_sec"))
    total_packets = _safe_non_negative_int(flow_data.get("total_packets"))
    total_bytes = _safe_non_negative_int(flow_data.get("total_bytes"))
    pps, bps = _derive_rates(duration, total_packets, total_bytes)

    normalized = StandardFlowFeatures(
        protocol=_normalize_protocol(flow_data.get("protocol")),
        src_port=_safe_port(flow_data.get("src_port")),
        dst_port=_safe_port(flow_data.get("dst_port")),
        duration_sec=duration,
        fwd_packets=_safe_non_negative_int(flow_data.get("fwd_packets")),
        bwd_packets=_safe_non_negative_int(flow_data.get("bwd_packets")),
        total_packets=total_packets,
        fwd_bytes=_safe_non_negative_int(flow_data.get("fwd_bytes")),
        bwd_bytes=_safe_non_negative_int(flow_data.get("bwd_bytes")),
        total_bytes=total_bytes,
        packets_per_sec=pps,
        bytes_per_sec=bps,
        pkt_size_min=_safe_non_negative_float(flow_data.get("pkt_size_min")),
        pkt_size_max=_safe_non_negative_float(flow_data.get("pkt_size_max")),
        pkt_size_mean=_safe_non_negative_float(flow_data.get("pkt_size_mean")),
        pkt_size_std=_safe_non_negative_float(flow_data.get("pkt_size_std")),
        iat_min=_safe_non_negative_float(flow_data.get("iat_min")),
        iat_max=_safe_non_negative_float(flow_data.get("iat_max")),
        iat_mean=_safe_non_negative_float(flow_data.get("iat_mean")),
        iat_std=_safe_non_negative_float(flow_data.get("iat_std")),
        syn_flag_count=_safe_non_negative_int(tcp_flags.get("SYN")) if tcp_flags else None,
        ack_flag_count=_safe_non_negative_int(tcp_flags.get("ACK")) if tcp_flags else None,
        fin_flag_count=_safe_non_negative_int(tcp_flags.get("FIN")) if tcp_flags else None,
        rst_flag_count=_safe_non_negative_int(tcp_flags.get("RST")) if tcp_flags else None,
    )
    mapped, missing = _compute_field_coverage(normalized)
    metadata = FlowFeatureMetadata(
        source_type="pcap_flow",
        source_provenance=source_provenance,
        src_ip=flow_data.get("src_ip"),
        dst_ip=flow_data.get("dst_ip"),
        first_seen=_safe_float(flow_data.get("first_seen")),
        last_seen=_safe_float(flow_data.get("last_seen")),
        mapped_fields=mapped,
        missing_fields=missing,
    )
    return FlowFeatureEnvelope(
        raw_features=dict(flow_data),
        normalized_features=normalized,
        metadata=metadata,
        ground_truth_label=None,
    )


def map_cicids2017_row_to_standard(row: dict[str, Any]) -> FlowFeatureEnvelope:
    """Map a CICIDS2017 CSV row into StandardFlowFeatures, sanitizing negative sentinels."""
    cleaned = {str(k).strip(): v for k, v in row.items()}
    raw_label = cleaned.get("Label")
    label_txt = str(raw_label).strip() if raw_label is not None else ""
    label = (
        label_txt
        if label_txt and label_txt.lower() not in {"nan", "none", "null", "<missing>"}
        else None
    )

    raw_features = {k: v for k, v in cleaned.items() if k != "Label"}

    # CICIDS2017 stores Flow Duration and IAT in microseconds; negative durations are clock-skew
    # sentinels (-1, -12) that produce bogus negative rates (-2000000.0).
    duration_sec = _microsec_to_sec(cleaned.get("Flow Duration"))

    fwd_pkts = _safe_non_negative_int(cleaned.get("Total Fwd Packets"))
    bwd_pkts = _safe_non_negative_int(cleaned.get("Total Backward Packets"))
    total_pkts = (
        fwd_pkts + bwd_pkts if fwd_pkts is not None and bwd_pkts is not None else None
    )

    fwd_bytes = _safe_non_negative_int(cleaned.get("Total Length of Fwd Packets"))
    bwd_bytes = _safe_non_negative_int(cleaned.get("Total Length of Bwd Packets"))
    total_bytes = (
        fwd_bytes + bwd_bytes if fwd_bytes is not None and bwd_bytes is not None else None
    )

    # Zero-duration or invalid-duration flows have undefined Flow Packets/s and Flow Bytes/s
    if duration_sec is None or duration_sec <= 0.0:
        packets_per_sec = None
        bytes_per_sec = None
    else:
        packets_per_sec = _safe_non_negative_float(cleaned.get("Flow Packets/s"))
        bytes_per_sec = _safe_non_negative_float(cleaned.get("Flow Bytes/s"))

    normalized = StandardFlowFeatures(
        protocol=_normalize_protocol(cleaned.get("Protocol")),
        src_port=_safe_port(cleaned.get("Source Port")),
        dst_port=_safe_port(cleaned.get("Destination Port")),
        duration_sec=duration_sec,
        fwd_packets=fwd_pkts,
        bwd_packets=bwd_pkts,
        total_packets=total_pkts,
        fwd_bytes=fwd_bytes,
        bwd_bytes=bwd_bytes,
        total_bytes=total_bytes,
        packets_per_sec=packets_per_sec,
        bytes_per_sec=bytes_per_sec,
        pkt_size_min=_safe_non_negative_float(cleaned.get("Min Packet Length")),
        pkt_size_max=_safe_non_negative_float(cleaned.get("Max Packet Length")),
        pkt_size_mean=_safe_non_negative_float(cleaned.get("Packet Length Mean")),
        pkt_size_std=_safe_non_negative_float(cleaned.get("Packet Length Std")),
        iat_min=_microsec_to_sec(cleaned.get("Flow IAT Min")),
        iat_max=_microsec_to_sec(cleaned.get("Flow IAT Max")),
        iat_mean=_microsec_to_sec(cleaned.get("Flow IAT Mean")),
        iat_std=_microsec_to_sec(cleaned.get("Flow IAT Std")),
        syn_flag_count=_safe_non_negative_int(cleaned.get("SYN Flag Count")),
        ack_flag_count=_safe_non_negative_int(cleaned.get("ACK Flag Count")),
        fin_flag_count=_safe_non_negative_int(cleaned.get("FIN Flag Count")),
        rst_flag_count=_safe_non_negative_int(cleaned.get("RST Flag Count")),
    )
    mapped, missing = _compute_field_coverage(normalized)
    metadata = FlowFeatureMetadata(
        source_type="cicids2017",
        source_provenance="dataset_csv",
        src_ip=str(cleaned["Source IP"]).strip() if cleaned.get("Source IP") else None,
        dst_ip=str(cleaned["Destination IP"]).strip() if cleaned.get("Destination IP") else None,
        mapped_fields=mapped,
        missing_fields=missing,
    )
    return FlowFeatureEnvelope(
        raw_features=raw_features,
        normalized_features=normalized,
        metadata=metadata,
        ground_truth_label=label,
    )


def map_unsw_nb15_row_to_standard(row: dict[str, Any]) -> FlowFeatureEnvelope:
    """Map an UNSW-NB15 CSV row into StandardFlowFeatures without inventing missing fields."""
    cleaned = {str(k).strip(): v for k, v in row.items()}
    attack_cat = cleaned.get("attack_cat")
    binary_lbl = cleaned.get("label")
    if attack_cat is not None and str(attack_cat).strip() not in {"", "nan", "None"}:
        label: str | None = str(attack_cat).strip()
    elif binary_lbl is not None and str(binary_lbl).strip() not in {"", "nan", "None"}:
        label = "Normal" if str(binary_lbl).strip() in {"0", "0.0"} else "Attack"
    else:
        label = None

    raw_features = {k: v for k, v in cleaned.items() if k not in {"label", "attack_cat"}}

    duration = _safe_non_negative_float(cleaned.get("dur"))
    fwd_pkts = _safe_non_negative_int(cleaned.get("spkts"))
    bwd_pkts = _safe_non_negative_int(cleaned.get("dpkts"))
    total_pkts = (
        fwd_pkts + bwd_pkts if fwd_pkts is not None and bwd_pkts is not None else None
    )

    fwd_bytes = _safe_non_negative_int(cleaned.get("sbytes"))
    bwd_bytes = _safe_non_negative_int(cleaned.get("dbytes"))
    total_bytes = (
        fwd_bytes + bwd_bytes if fwd_bytes is not None and bwd_bytes is not None else None
    )

    pps, bps = _derive_rates(duration, total_packets=total_pkts, total_bytes=total_bytes)

    smean = _safe_non_negative_float(cleaned.get("smean"))
    dmean = _safe_non_negative_float(cleaned.get("dmean"))
    if smean is not None and dmean is not None:
        pkt_size_mean = round((smean + dmean) / 2.0, 4)
    else:
        pkt_size_mean = smean if smean is not None else dmean

    # UNSW-NB15 stores sinpkt / dinpkt in milliseconds
    sinpkt_ms = _safe_non_negative_float(cleaned.get("sinpkt"))
    dinpkt_ms = _safe_non_negative_float(cleaned.get("dinpkt"))
    iat_candidates = [v / 1000.0 for v in (sinpkt_ms, dinpkt_ms) if v is not None]
    iat_mean = round(sum(iat_candidates) / len(iat_candidates), 6) if iat_candidates else None

    rate_val = _safe_non_negative_float(cleaned.get("rate"))
    if duration is None or duration <= 0.0:
        packets_per_sec = None
        bytes_per_sec = None
    else:
        packets_per_sec = rate_val if rate_val is not None else pps
        bytes_per_sec = bps

    normalized = StandardFlowFeatures(
        protocol=_normalize_protocol(cleaned.get("proto")),
        src_port=_safe_port(cleaned.get("sport")),
        dst_port=_safe_port(cleaned.get("dsport")),
        duration_sec=duration,
        fwd_packets=fwd_pkts,
        bwd_packets=bwd_pkts,
        total_packets=total_pkts,
        fwd_bytes=fwd_bytes,
        bwd_bytes=bwd_bytes,
        total_bytes=total_bytes,
        packets_per_sec=packets_per_sec,
        bytes_per_sec=bytes_per_sec,
        pkt_size_mean=pkt_size_mean,
        iat_mean=iat_mean,
    )
    mapped, missing = _compute_field_coverage(normalized)
    metadata = FlowFeatureMetadata(
        source_type="unsw_nb15",
        source_provenance="dataset_csv",
        src_ip=str(cleaned["srcip"]).strip() if cleaned.get("srcip") else None,
        dst_ip=str(cleaned["dstip"]).strip() if cleaned.get("dstip") else None,
        mapped_fields=mapped,
        missing_fields=missing,
    )
    return FlowFeatureEnvelope(
        raw_features=raw_features,
        normalized_features=normalized,
        metadata=metadata,
        ground_truth_label=label,
    )


def map_generic_row_to_standard(
    row: dict[str, Any],
    *,
    label_column: str | None = None,
) -> FlowFeatureEnvelope:
    """Best-effort standardized mapping for custom flow CSV schemas."""
    cleaned = {str(k).strip(): v for k, v in row.items()}
    label: str | None = None
    if label_column and label_column in cleaned:
        raw_lbl = cleaned[label_column]
        lbl_txt = str(raw_lbl).strip() if raw_lbl is not None else ""
        if lbl_txt and lbl_txt.lower() not in {"nan", "none", "null", "<missing>"}:
            label = lbl_txt

    raw_features = {k: v for k, v in cleaned.items() if k != label_column}
    lower_map = {k.lower(): v for k, v in raw_features.items()}

    duration = _safe_non_negative_float(lower_map.get("duration_sec") or lower_map.get("duration"))
    total_packets = _safe_non_negative_int(
        lower_map.get("total_packets") or lower_map.get("packets")
    )
    total_bytes = _safe_non_negative_int(lower_map.get("total_bytes") or lower_map.get("bytes"))
    pps, bps = _derive_rates(duration, total_packets, total_bytes)

    normalized = StandardFlowFeatures(
        protocol=_normalize_protocol(lower_map.get("protocol") or lower_map.get("proto")),
        src_port=_safe_port(lower_map.get("src_port") or lower_map.get("sport")),
        dst_port=_safe_port(lower_map.get("dst_port") or lower_map.get("dport")),
        duration_sec=duration,
        fwd_packets=_safe_non_negative_int(lower_map.get("fwd_packets")),
        bwd_packets=_safe_non_negative_int(lower_map.get("bwd_packets")),
        total_packets=total_packets,
        fwd_bytes=_safe_non_negative_int(lower_map.get("fwd_bytes")),
        bwd_bytes=_safe_non_negative_int(lower_map.get("bwd_bytes")),
        total_bytes=total_bytes,
        packets_per_sec=pps,
        bytes_per_sec=bps,
        pkt_size_mean=_safe_non_negative_float(lower_map.get("pkt_size_mean")),
        iat_mean=_safe_non_negative_float(lower_map.get("iat_mean")),
    )
    mapped, missing = _compute_field_coverage(normalized)
    metadata = FlowFeatureMetadata(
        source_type="custom_csv",
        source_provenance="dataset_csv",
        src_ip=str(lower_map["src_ip"]).strip() if lower_map.get("src_ip") else None,
        dst_ip=str(lower_map["dst_ip"]).strip() if lower_map.get("dst_ip") else None,
        mapped_fields=mapped,
        missing_fields=missing,
    )
    return FlowFeatureEnvelope(
        raw_features=raw_features,
        normalized_features=normalized,
        metadata=metadata,
        ground_truth_label=label,
    )
