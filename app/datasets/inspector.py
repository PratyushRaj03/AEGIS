"""CSV validation, schema inspection, class imbalance, and statistical profiling."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from threading import Event
from typing import Any

import numpy as np
import pandas as pd

from app.config.logging_config import get_logger
from app.core.exceptions import DatasetError, WorkerCancelledError
from app.datasets.catalog import detect_dataset_key

logger = get_logger("datasets.inspector")

_CANDIDATE_LABEL_COLUMNS = ("Label", "label", "attack_cat", "Attack", "class", "Class")
_NORMAL_LABEL_TOKENS = {"benign", "normal", "0", "legitimate"}


@dataclass(slots=True)
class DatasetInspectionReport:
    """Structured inspection profile for an imported CSV cybersecurity dataset."""

    file_name: str
    file_path: str
    file_sha256: str
    dataset_key: str
    total_rows: int
    total_columns: int
    original_columns: list[str]
    cleaned_columns: list[str]
    dtypes: dict[str, str]
    missing_values_per_column: dict[str, int]
    total_missing_values: int
    infinite_values_per_column: dict[str, int]
    duplicate_rows_count: int
    label_column: str | None
    class_distribution: dict[str, int]
    normal_count: int
    malicious_count: int
    imbalance_ratio: float | None
    highly_imbalanced_classes: list[str]
    numeric_stats: dict[str, dict[str, float | int | None]]
    categorical_distributions: dict[str, dict[str, int]]
    top_correlations: list[dict[str, Any]] = field(default_factory=list)

    def to_summary_dict(self) -> dict[str, Any]:
        """Serialize inspection report into a JSON-compatible dictionary."""
        return {
            "file_name": self.file_name,
            "dataset_key": self.dataset_key,
            "total_rows": self.total_rows,
            "total_columns": self.total_columns,
            "cleaned_columns": self.cleaned_columns,
            "dtypes": self.dtypes,
            "missing_values_per_column": self.missing_values_per_column,
            "total_missing_values": self.total_missing_values,
            "infinite_values_per_column": self.infinite_values_per_column,
            "duplicate_rows_count": self.duplicate_rows_count,
            "label_column": self.label_column,
            "class_distribution": self.class_distribution,
            "normal_count": self.normal_count,
            "malicious_count": self.malicious_count,
            "imbalance_ratio": self.imbalance_ratio,
            "highly_imbalanced_classes": self.highly_imbalanced_classes,
            "numeric_stats": self.numeric_stats,
            "categorical_distributions": self.categorical_distributions,
            "top_correlations": self.top_correlations,
        }


def compute_csv_sha256(file_path: Path) -> str:
    """Compute SHA-256 digest of a CSV file incrementally."""
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        while chunk := handle.read(65_536):
            digest.update(chunk)
    return digest.hexdigest()


_DEFAULT_MAX_CSV_BYTES = 1 * 1024 * 1024 * 1024


def load_csv_dataframe(
    file_path: Path,
    *,
    chunksize: int = 25_000,
    max_file_bytes: int = _DEFAULT_MAX_CSV_BYTES,
    progress_callback: Callable[[int, int], None] | None = None,
    cancel_event: Event | None = None,
) -> pd.DataFrame:
    """Load a CSV file incrementally using chunks so cancellation and progress stay responsive."""
    resolved = file_path.expanduser().resolve()
    if not resolved.exists() or not resolved.is_file():
        raise DatasetError(f"Dataset CSV file not found: {resolved}")
    if resolved.suffix.lower() != ".csv":
        raise DatasetError(f"Unsupported dataset format '{resolved.suffix}'. Expected .csv")
    size_bytes = resolved.stat().st_size
    if size_bytes == 0:
        raise DatasetError(f"Dataset CSV file '{resolved.name}' is empty.")
    if max_file_bytes > 0 and size_bytes > max_file_bytes:
        raise DatasetError(
            f"Dataset CSV '{resolved.name}' exceeds {max_file_bytes} byte safety limit."
        )

    with resolved.open("rb") as fh:
        head_sample = fh.read(65_536)
    if b"\x00" in head_sample:
        raise DatasetError(
            f"Dataset CSV '{resolved.name}' contains binary NUL bytes and is not valid CSV text."
        )

    last_error: Exception | None = None
    for encoding in ("utf-8", "utf-8-sig", "cp1252"):
        chunks: list[pd.DataFrame] = []
        rows_read = 0
        try:
            reader = pd.read_csv(
                resolved,
                encoding=encoding,
                chunksize=chunksize,
                low_memory=False,
            )
            for chunk in reader:
                if cancel_event is not None and cancel_event.is_set():
                    raise WorkerCancelledError("CSV dataset load cancelled by user.")
                chunks.append(chunk)
                rows_read += len(chunk)
                if progress_callback is not None:
                    progress_callback(rows_read, 45)
            if not chunks:
                raise DatasetError(f"Dataset CSV '{resolved.name}' contains no data rows.")
            return pd.concat(chunks, ignore_index=True)
        except WorkerCancelledError:
            raise
        except UnicodeDecodeError as exc:
            last_error = exc
            continue
        except pd.errors.EmptyDataError as exc:
            raise DatasetError(
                f"Dataset CSV '{resolved.name}' contains no columns or rows."
            ) from exc
        except Exception as exc:
            raise DatasetError(f"Failed to parse CSV '{resolved.name}': {exc}") from exc

    raise DatasetError(f"Unable to decode CSV '{resolved.name}': {last_error}")


class DatasetInspector:
    """Inspects schema, missing values, duplicates, class imbalance, and distributions."""

    def inspect_dataframe(
        self,
        df: pd.DataFrame,
        *,
        file_name: str,
        file_path: str,
        file_sha256: str,
        dataset_key_hint: str | None = None,
    ) -> DatasetInspectionReport:
        """Compute comprehensive inspection metrics on an already-loaded DataFrame."""
        if df.empty or len(df.columns) == 0:
            raise DatasetError("Cannot inspect an empty dataset.")

        original_columns = [str(c) for c in df.columns]
        cleaned_columns = [str(c).strip() for c in df.columns]
        work = df.copy(deep=False)
        work.columns = cleaned_columns

        detected_key = dataset_key_hint if dataset_key_hint and dataset_key_hint != "auto" else (
            detect_dataset_key(cleaned_columns)
        )

        dtypes = {str(col): str(dtype) for col, dtype in work.dtypes.items()}
        missing_per_col = {str(col): int(work[col].isna().sum()) for col in work.columns}
        total_missing = sum(missing_per_col.values())
        duplicate_rows = int(work.duplicated().sum())

        numeric_cols = list(work.select_dtypes(include=[np.number]).columns)
        inf_per_col: dict[str, int] = {}
        numeric_stats: dict[str, dict[str, float | int | None]] = {}

        for col in numeric_cols:
            series = work[col]
            inf_count = int(np.isinf(series.to_numpy(dtype="float64", copy=False)).sum())
            inf_per_col[str(col)] = inf_count
            finite = series.replace([np.inf, -np.inf], np.nan).dropna()
            if finite.empty:
                numeric_stats[str(col)] = {
                    "min": None,
                    "max": None,
                    "mean": None,
                    "std": None,
                    "median": None,
                    "inf_count": inf_count,
                }
            else:
                numeric_stats[str(col)] = {
                    "min": round(float(finite.min()), 6),
                    "max": round(float(finite.max()), 6),
                    "mean": round(float(finite.mean()), 6),
                    "std": round(float(finite.std(ddof=0)), 6),
                    "median": round(float(finite.median()), 6),
                    "inf_count": inf_count,
                }

        categorical_cols = [c for c in work.columns if c not in numeric_cols]
        categorical_distributions: dict[str, dict[str, int]] = {}
        for col in categorical_cols[:12]:
            vc = work[col].fillna("<MISSING>").astype(str).value_counts().head(10)
            categorical_distributions[str(col)] = {str(k): int(v) for k, v in vc.items()}

        label_col = self._detect_label_column(cleaned_columns, detected_key)
        (
            class_dist,
            normal_count,
            malicious_count,
            imbalance_ratio,
            imbalanced_classes,
        ) = self._inspect_labels(work, label_col)

        top_correlations = self._compute_top_correlations(work, numeric_cols[:25])

        return DatasetInspectionReport(
            file_name=file_name,
            file_path=file_path,
            file_sha256=file_sha256,
            dataset_key=detected_key,
            total_rows=int(len(work)),
            total_columns=int(len(cleaned_columns)),
            original_columns=original_columns,
            cleaned_columns=cleaned_columns,
            dtypes=dtypes,
            missing_values_per_column=missing_per_col,
            total_missing_values=int(total_missing),
            infinite_values_per_column=inf_per_col,
            duplicate_rows_count=duplicate_rows,
            label_column=label_col,
            class_distribution=class_dist,
            normal_count=normal_count,
            malicious_count=malicious_count,
            imbalance_ratio=imbalance_ratio,
            highly_imbalanced_classes=imbalanced_classes,
            numeric_stats=numeric_stats,
            categorical_distributions=categorical_distributions,
            top_correlations=top_correlations,
        )

    def inspect_csv(
        self,
        file_path: Path | str,
        *,
        dataset_key_hint: str | None = None,
        progress_callback: Callable[[int, int], None] | None = None,
        cancel_event: Event | None = None,
    ) -> tuple[pd.DataFrame, DatasetInspectionReport]:
        """Load and inspect a CSV file, returning both the DataFrame and inspection report."""
        resolved = Path(file_path).expanduser().resolve()
        df = load_csv_dataframe(
            resolved,
            progress_callback=progress_callback,
            cancel_event=cancel_event,
        )
        sha256 = compute_csv_sha256(resolved)
        report = self.inspect_dataframe(
            df,
            file_name=resolved.name,
            file_path=str(resolved),
            file_sha256=sha256,
            dataset_key_hint=dataset_key_hint,
        )
        if progress_callback is not None:
            progress_callback(report.total_rows, 70)
        return df, report

    @staticmethod
    def _detect_label_column(columns: list[str], dataset_key: str) -> str | None:
        if dataset_key == "cicids2017" and "Label" in columns:
            return "Label"
        if dataset_key == "unsw_nb15":
            if "attack_cat" in columns:
                return "attack_cat"
            if "label" in columns:
                return "label"
        for candidate in _CANDIDATE_LABEL_COLUMNS:
            if candidate in columns:
                return candidate
        return None

    @staticmethod
    def _inspect_labels(
        df: pd.DataFrame,
        label_col: str | None,
    ) -> tuple[dict[str, int], int, int, float | None, list[str]]:
        if label_col is None or label_col not in df.columns:
            return {}, 0, 0, None, []

        series = df[label_col].fillna("<MISSING>").astype(str).str.strip()
        counts = series.value_counts()
        class_dist = {str(label): int(cnt) for label, cnt in counts.items()}

        normal_count = sum(
            cnt for lbl, cnt in class_dist.items() if lbl.lower() in _NORMAL_LABEL_TOKENS
        )
        missing_tokens = {"<missing>", "nan", "none", "unknown", ""}
        malicious_count = sum(
            cnt
            for lbl, cnt in class_dist.items()
            if lbl.lower() not in _NORMAL_LABEL_TOKENS and lbl.lower() not in missing_tokens
        )

        total = len(df)
        non_zero = [cnt for cnt in class_dist.values() if cnt > 0]
        imbalance_ratio: float | None = None
        if len(non_zero) >= 2:
            imbalance_ratio = round(max(non_zero) / min(non_zero), 3)

        highly_imbalanced = [
            lbl for lbl, cnt in class_dist.items() if total > 0 and (cnt / total) < 0.05
        ]
        return class_dist, normal_count, malicious_count, imbalance_ratio, highly_imbalanced

    @staticmethod
    def _compute_top_correlations(
        df: pd.DataFrame,
        numeric_cols: list[str],
    ) -> list[dict[str, Any]]:
        if len(numeric_cols) < 2:
            return []
        clean_num = df[numeric_cols].replace([np.inf, -np.inf], np.nan)
        corr = clean_num.corr(numeric_only=True)
        pairs: list[dict[str, Any]] = []
        cols = list(corr.columns)
        for i in range(len(cols)):
            for j in range(i + 1, len(cols)):
                val = corr.iloc[i, j]
                if pd.notna(val):
                    pairs.append(
                        {
                            "feature_a": str(cols[i]),
                            "feature_b": str(cols[j]),
                            "correlation": round(float(val), 4),
                        }
                    )
        pairs.sort(key=lambda item: abs(item["correlation"]), reverse=True)
        return pairs[:10]
