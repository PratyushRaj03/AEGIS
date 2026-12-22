"""Modular dataset normalization pipeline keeping raw and processed artifacts separate."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from uuid import uuid4

import numpy as np
import pandas as pd

from app.config.logging_config import get_logger
from app.core.paths import ensure_within_directory, sanitize_filename_stem
from app.datasets.inspector import DatasetInspectionReport
from app.schemas.flow_schema import (
    FlowFeatureEnvelope,
    map_cicids2017_row_to_standard,
    map_generic_row_to_standard,
    map_unsw_nb15_row_to_standard,
)

logger = get_logger("datasets.normalizer")

_NORMAL_SYNONYMS = {"benign", "normal", "0", "0.0", "legitimate"}


@dataclass(slots=True)
class DatasetNormalizationResult:
    """Artifacts and documented transformation history produced by DatasetNormalizer."""

    processed_file_path: str
    rows_input: int
    rows_output: int
    duplicates_removed: int
    infinite_values_replaced: int
    missing_values_imputed: int
    outlier_counts: dict[str, int]
    categorical_mappings: dict[str, dict[str, int]]
    normalization_log: list[dict[str, Any]] = field(default_factory=list)
    feature_envelopes: list[FlowFeatureEnvelope] = field(default_factory=list)


class DatasetNormalizer:
    """Applies reproducible, auditable preprocessing without silent data loss."""

    def normalize(
        self,
        df: pd.DataFrame,
        report: DatasetInspectionReport,
        *,
        processed_dir: Path,
        deduplicate: bool = True,
        max_feature_envelopes: int = 500,
    ) -> DatasetNormalizationResult:
        """Normalize an inspected DataFrame and write the processed CSV separately from raw data."""
        processed_dir.mkdir(parents=True, exist_ok=True)
        log: list[dict[str, Any]] = []

        work = df.copy()
        work.columns = [str(c).strip() for c in work.columns]
        rows_input = len(work)
        log.append(
            {
                "step": "column_whitespace_cleanup",
                "detail": f"Stripped whitespace across {len(work.columns)} column headers.",
            }
        )

        # 0. Drop 100%-blank all-NaN lines (e.g. trailing blank CSV rows in CICIDS WebAttacks)
        empty_rows_mask = work.isna().all(axis=1)
        empty_rows_removed = int(empty_rows_mask.sum())
        if empty_rows_removed > 0:
            work = work.loc[~empty_rows_mask].reset_index(drop=True)
        log.append(
            {
                "step": "blank_row_cleanup",
                "removed": empty_rows_removed,
                "detail": f"Removed {empty_rows_removed} completely empty (all-NaN) CSV rows.",
            }
        )

        # 1. Explicit duplicate handling
        dup_count = int(work.duplicated().sum())
        duplicates_removed = 0
        if deduplicate and dup_count > 0:
            work = work.drop_duplicates().reset_index(drop=True)
            duplicates_removed = dup_count
        log.append(
            {
                "step": "duplicate_handling",
                "detected": dup_count,
                "removed": duplicates_removed,
                "detail": (
                    f"Detected {dup_count} duplicate rows; "
                    f"removed {duplicates_removed} exact duplicates."
                ),
            }
        )

        # 2. Numeric type conversion for numeric-like object columns (excluding label)
        converted_cols: list[str] = []
        for col in work.columns:
            if col == report.label_column:
                continue
            if work[col].dtype == object:
                coerced = pd.to_numeric(work[col], errors="coerce")
                non_null_orig = int(work[col].notna().sum())
                non_null_coerced = int(coerced.notna().sum())
                if non_null_orig > 0 and (non_null_coerced / non_null_orig) >= 0.90:
                    work[col] = coerced
                    converted_cols.append(col)
        log.append(
            {
                "step": "numeric_type_conversion",
                "converted_columns": converted_cols,
                "detail": f"Coerced {len(converted_cols)} numeric-like string columns safely.",
            }
        )

        # 3. Infinite-value replacement
        numeric_cols = list(work.select_dtypes(include=[np.number]).columns)
        inf_replaced = 0
        for col in numeric_cols:
            arr = work[col].to_numpy(dtype="float64", copy=False)
            col_inf = int(np.isinf(arr).sum())
            if col_inf > 0:
                inf_replaced += col_inf
                work[col] = work[col].replace([np.inf, -np.inf], np.nan)
        log.append(
            {
                "step": "infinite_value_handling",
                "replaced_count": inf_replaced,
                "detail": f"Replaced {inf_replaced} +/-inf entries with NaN prior to imputation.",
            }
        )

        # 4. Outlier inspection (IQR 1.5x rule — inspect and log only, never drop silently)
        outlier_counts: dict[str, int] = {}
        for col in numeric_cols:
            arr = work[col].to_numpy(dtype="float64", copy=False)
            finite_arr = arr[np.isfinite(arr)]
            if finite_arr.size < 4:
                continue
            q1, q3 = np.quantile(finite_arr, (0.25, 0.75))
            iqr = float(q3 - q1)
            if iqr <= 0.0:
                continue
            lower = float(q1) - 1.5 * iqr
            upper = float(q3) + 1.5 * iqr
            outliers = int(np.count_nonzero((finite_arr < lower) | (finite_arr > upper)))
            if outliers > 0:
                outlier_counts[str(col)] = outliers
        log.append(
            {
                "step": "outlier_inspection",
                "columns_with_outliers": len(outlier_counts),
                "detail": (
                    "Inspected IQR 1.5x bounds across numeric features without dropping rows."
                ),
            }
        )

        # 5. Missing-value imputation (numeric -> median or 0.0; categorical -> UNKNOWN)
        missing_imputed = 0
        for col in work.columns:
            col_missing = int(work[col].isna().sum())
            if col_missing == 0:
                continue
            missing_imputed += col_missing
            if col in numeric_cols:
                median_val = work[col].median()
                fill_val = 0.0 if pd.isna(median_val) else float(median_val)
                work[col] = work[col].fillna(fill_val)
            else:
                work[col] = work[col].fillna("UNKNOWN")
        log.append(
            {
                "step": "missing_value_imputation",
                "imputed_cells": missing_imputed,
                "detail": (
                    f"Imputed {missing_imputed} missing cells "
                    "(median for numeric, 'UNKNOWN' for text)."
                ),
            }
        )

        # 6. Label normalization (preserves original label column; adds normalized_label audit col)
        if report.label_column and report.label_column in work.columns:
            unique_raw = work[report.label_column].unique()
            lbl_lut = {val: self._normalize_label_value(val) for val in unique_raw}
            work["aegis_normalized_label"] = work[report.label_column].map(lbl_lut)
            log.append(
                {
                    "step": "label_normalization",
                    "source_label_column": report.label_column,
                    "detail": (
                        f"Normalized '{report.label_column}' into 'aegis_normalized_label' "
                        "(BENIGN vs attack family) while preserving original label."
                    ),
                }
            )

        # 7. Categorical feature mapping documentation (without dropping raw columns)
        categorical_mappings: dict[str, dict[str, int]] = {}
        for col in work.columns:
            if col in numeric_cols or col in {report.label_column, "aegis_normalized_label"}:
                continue
            uniques = sorted(work[col].astype(str).unique().tolist())[:50]
            categorical_mappings[str(col)] = {val: idx for idx, val in enumerate(uniques)}
        log.append(
            {
                "step": "categorical_inspection",
                "categorical_columns": list(categorical_mappings.keys()),
                "detail": f"Indexed category vocabularies for {len(categorical_mappings)} columns.",
            }
        )

        # 8. Standardized flow feature mapping (labels strictly separated)
        envelopes: list[FlowFeatureEnvelope] = []
        sample_records = work.head(max_feature_envelopes).to_dict(orient="records")
        for row in sample_records:
            if report.dataset_key == "cicids2017":
                envelopes.append(map_cicids2017_row_to_standard(row))
            elif report.dataset_key == "unsw_nb15":
                envelopes.append(map_unsw_nb15_row_to_standard(row))
            else:
                envelopes.append(
                    map_generic_row_to_standard(row, label_column=report.label_column)
                )
        log.append(
            {
                "step": "standardized_schema_mapping",
                "mapped_rows": len(envelopes),
                "detail": (
                    f"Mapped {len(envelopes)} rows into StandardFlowFeatures "
                    "(ground-truth labels strictly isolated from model features)."
                ),
            }
        )

        # Save processed dataset separate from raw source CSV (formula-neutralized for text)
        stem = sanitize_filename_stem(Path(report.file_name).stem, fallback="dataset")
        out_path = ensure_within_directory(
            processed_dir / f"{stem}_normalized_{uuid4().hex[:8]}.csv",
            processed_dir,
            label="normalized dataset export",
        )
        export_df = self._neutralize_csv_formulas(work, numeric_cols=numeric_cols)
        export_df.to_csv(out_path, index=False, encoding="utf-8")
        logger.info(
            "Normalized dataset %s -> %s (%d -> %d rows)",
            report.file_name,
            out_path.name,
            rows_input,
            len(work),
        )

        return DatasetNormalizationResult(
            processed_file_path=str(out_path),
            rows_input=rows_input,
            rows_output=len(work),
            duplicates_removed=duplicates_removed,
            infinite_values_replaced=inf_replaced,
            missing_values_imputed=missing_imputed,
            outlier_counts=outlier_counts,
            categorical_mappings=categorical_mappings,
            normalization_log=log,
            feature_envelopes=envelopes,
        )

    @staticmethod
    def _neutralize_csv_value(val: Any) -> Any:
        """Neutralize leading formula or control chars in CSV cells and headers."""
        if val is None or not isinstance(val, str):
            return val
        if not val:
            return val
        formula_prefixes = ("=", "+", "@", "\t", "\r")
        if val.startswith(formula_prefixes):
            return f"'{val}"
        stripped = val.lstrip()
        if not stripped:
            return val
        if stripped.startswith(formula_prefixes):
            return f"'{val}"
        if stripped.startswith("-"):
            try:
                num = float(stripped)
                if math.isfinite(num):
                    return val
            except ValueError:
                pass
            return f"'{val}"
        return val

    @staticmethod
    def _neutralize_csv_formulas(
        df: pd.DataFrame, *, numeric_cols: set[str] | list[str]
    ) -> pd.DataFrame:
        """Neutralize leading spreadsheet formula characters in non-numeric CSV cells & headers."""
        out = df.copy()
        num_set = set(numeric_cols)

        out.columns = [
            DatasetNormalizer._neutralize_csv_value(str(col)) for col in out.columns
        ]

        for col in out.columns:
            is_num_col = col in num_set and pd.api.types.is_numeric_dtype(out[col].dtype)
            if not is_num_col and (
                out[col].dtype == object or pd.api.types.is_string_dtype(out[col].dtype)
            ):
                unique_vals = out[col].unique()
                if len(unique_vals) <= 10_000:
                    lut = {
                        v: DatasetNormalizer._neutralize_csv_value(v) for v in unique_vals
                    }
                    out[col] = out[col].map(lut)
                else:
                    out[col] = out[col].map(DatasetNormalizer._neutralize_csv_value)
        return out

    @staticmethod
    def _normalize_label_value(value: Any) -> str:
        text = str(value).strip()
        text = text.replace("\u0096", "-").replace("\u2013", "-").replace("\u2014", "-")
        text = text.replace("\ufffd", "-")
        text = re.sub(r"\s+", " ", text).strip()
        if not text or text.lower() in {"nan", "none", "unknown", "<missing>"}:
            return "UNKNOWN"
        if text.lower() in _NORMAL_SYNONYMS:
            return "BENIGN"
        return text.upper()
