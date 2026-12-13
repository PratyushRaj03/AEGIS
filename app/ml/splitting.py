"""Data-leakage-resistant dataset splitting and cross-split overlap auditing."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold, train_test_split

from app.core.exceptions import DataLeakageError, MLError
from app.ml.feature_pipeline import assert_no_forbidden_features


@dataclass(slots=True)
class LeakageAuditReport:
    """Documents duplicate removal, split separation, and cross-split leakage checks."""

    requested_strategy: str
    applied_strategy: str
    raw_rows: int
    deduplicated_rows: int
    duplicates_removed_before_split: int
    conflicting_label_duplicates: int
    train_rows: int
    val_rows: int
    test_rows: int
    cross_split_feature_overlap_train_val: int
    cross_split_feature_overlap_train_test: int
    cross_split_feature_overlap_val_test: int
    group_overlap_count: int
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize audit report for experiment storage and UI display."""
        return {
            "requested_strategy": self.requested_strategy,
            "applied_strategy": self.applied_strategy,
            "raw_rows": self.raw_rows,
            "deduplicated_rows": self.deduplicated_rows,
            "duplicates_removed_before_split": self.duplicates_removed_before_split,
            "conflicting_label_duplicates": self.conflicting_label_duplicates,
            "train_rows": self.train_rows,
            "val_rows": self.val_rows,
            "test_rows": self.test_rows,
            "cross_split_feature_overlap_train_val": self.cross_split_feature_overlap_train_val,
            "cross_split_feature_overlap_train_test": self.cross_split_feature_overlap_train_test,
            "cross_split_feature_overlap_val_test": self.cross_split_feature_overlap_val_test,
            "group_overlap_count": self.group_overlap_count,
            "notes": list(self.notes),
        }


@dataclass(slots=True)
class SplitBundle:
    """Immutable train/validation/test feature and target splits."""

    X_train: pd.DataFrame
    X_val: pd.DataFrame
    X_test: pd.DataFrame
    y_train: pd.Series | None
    y_val: pd.Series | None
    y_test: pd.Series | None
    audit: LeakageAuditReport


def _row_hashes(df: pd.DataFrame) -> list[str]:
    hashes: list[str] = []
    for row in df.itertuples(index=False, name=None):
        joined = "|".join("<NA>" if pd.isna(v) else str(v) for v in row)
        hashes.append(hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16])
    return hashes


class LeakageSafeSplitter:
    """Produces reproducible, leakage-audited train/validation/test splits."""

    def __init__(
        self,
        *,
        test_size: float = 0.20,
        val_size: float = 0.15,
        random_state: int = 42,
        strategy: str = "auto",
        deduplicate_before_split: bool = True,
    ) -> None:
        if not (0.05 <= test_size <= 0.40):
            raise MLError("test_size must be between 0.05 and 0.40.")
        if not (0.05 <= val_size <= 0.40):
            raise MLError("val_size must be between 0.05 and 0.40.")
        if test_size + val_size >= 0.70:
            raise MLError("Combined validation and test proportions must stay below 0.70.")
        self.test_size = test_size
        self.val_size = val_size
        self.random_state = random_state
        self.strategy = strategy
        self.deduplicate_before_split = deduplicate_before_split

    def split(
        self,
        X_df: pd.DataFrame,
        y_series: pd.Series | None = None,
        *,
        groups: pd.Series | None = None,
        timestamps: pd.Series | None = None,
    ) -> SplitBundle:
        """Split features and optional labels while auditing duplicates and group leakage."""
        assert_no_forbidden_features(list(X_df.columns))
        raw_rows = len(X_df)
        if raw_rows < 20:
            raise MLError(
                f"Dataset has only {raw_rows} valid rows; at least 20 rows are required for "
                "reproducible train/validation/test splitting."
            )

        notes: list[str] = []
        work_x = X_df.reset_index(drop=True).copy()
        work_y = y_series.reset_index(drop=True).copy() if y_series is not None else None
        work_groups = groups.reset_index(drop=True).copy() if groups is not None else None
        work_ts = (
            timestamps.reset_index(drop=True).copy()
            if timestamps is not None and len(timestamps) == len(work_x)
            else None
        )

        # Check conflicting labels on identical feature vectors and deduplicate before splitting
        hashes = _row_hashes(work_x)
        conflicting = 0
        if work_y is not None:
            pair_df = pd.DataFrame({"h": hashes, "y": work_y})
            label_counts = pair_df.groupby("h")["y"].nunique()
            conflicting = int((label_counts > 1).sum())
            if conflicting > 0:
                notes.append(
                    f"Detected {conflicting} feature vectors with conflicting ground-truth labels."
                )

        dups_removed = 0
        if self.deduplicate_before_split:
            keep_mask = ~pd.Series(hashes).duplicated(keep="first")
            dups_removed = int((~keep_mask).sum())
            if dups_removed > 0:
                work_x = work_x.loc[keep_mask].reset_index(drop=True)
                if work_y is not None:
                    work_y = work_y.loc[keep_mask].reset_index(drop=True)
                if work_groups is not None:
                    work_groups = work_groups.loc[keep_mask].reset_index(drop=True)
                if work_ts is not None:
                    work_ts = work_ts.loc[keep_mask].reset_index(drop=True)
                hashes = [h for h, keep in zip(hashes, keep_mask, strict=False) if keep]
                notes.append(
                    f"Removed {dups_removed} exact duplicate feature rows before splitting "
                    "to prevent train/test memorization leakage."
                )

        if self.strategy == "time_ordered" and work_ts is not None:
            parsed_ts = pd.to_datetime(work_ts, errors="coerce", dayfirst=True)
            valid_ratio = float(parsed_ts.notna().mean()) if len(parsed_ts) else 0.0
            if valid_ratio >= 0.90:
                sort_order = np.argsort(
                    parsed_ts.to_numpy(dtype="datetime64[ns]"), kind="mergesort"
                )
                work_x = work_x.iloc[sort_order].reset_index(drop=True)
                if work_y is not None:
                    work_y = work_y.iloc[sort_order].reset_index(drop=True)
                if work_groups is not None:
                    work_groups = work_groups.iloc[sort_order].reset_index(drop=True)
                hashes = [hashes[int(i)] for i in sort_order]
                notes.append("Sorted records chronologically by Timestamp before splitting.")
            else:
                notes.append(
                    f"Only {valid_ratio:.1%} timestamps valid; "
                    "time-ordered split used capture row order."
                )

        if len(work_x) < 15:
            raise MLError(
                f"Only {len(work_x)} unique rows remain after duplicate removal; "
                "insufficient data for reliable train/validation/test evaluation."
            )

        train_idx, val_idx, test_idx, applied_strategy = self._compute_indices(
            work_x=work_x,
            work_y=work_y,
            work_groups=work_groups,
            notes=notes,
        )

        # Verify disjoint index sets
        if set(train_idx) & set(val_idx) or set(train_idx) & set(test_idx) or (
            set(val_idx) & set(test_idx)
        ):
            raise DataLeakageError("Split indices overlap between train, validation, or test sets.")

        x_train = work_x.iloc[train_idx].reset_index(drop=True)
        x_val = work_x.iloc[val_idx].reset_index(drop=True)
        x_test = work_x.iloc[test_idx].reset_index(drop=True)

        y_train = work_y.iloc[train_idx].reset_index(drop=True) if work_y is not None else None
        y_val = work_y.iloc[val_idx].reset_index(drop=True) if work_y is not None else None
        y_test = work_y.iloc[test_idx].reset_index(drop=True) if work_y is not None else None

        # Audit feature-hash overlap across splits
        h_train = {hashes[i] for i in train_idx}
        h_val = {hashes[i] for i in val_idx}
        h_test = {hashes[i] for i in test_idx}

        group_overlap = 0
        if work_groups is not None:
            g_train = set(work_groups.iloc[train_idx].tolist())
            g_val = set(work_groups.iloc[val_idx].tolist())
            g_test = set(work_groups.iloc[test_idx].tolist())
            group_overlap = len((g_train & g_val) | (g_train & g_test) | (g_val & g_test))

        audit = LeakageAuditReport(
            requested_strategy=self.strategy,
            applied_strategy=applied_strategy,
            raw_rows=raw_rows,
            deduplicated_rows=len(work_x),
            duplicates_removed_before_split=dups_removed,
            conflicting_label_duplicates=conflicting,
            train_rows=len(x_train),
            val_rows=len(x_val),
            test_rows=len(x_test),
            cross_split_feature_overlap_train_val=len(h_train & h_val),
            cross_split_feature_overlap_train_test=len(h_train & h_test),
            cross_split_feature_overlap_val_test=len(h_val & h_test),
            group_overlap_count=group_overlap,
            notes=notes,
        )
        return SplitBundle(
            X_train=x_train,
            X_val=x_val,
            X_test=x_test,
            y_train=y_train,
            y_val=y_val,
            y_test=y_test,
            audit=audit,
        )

    def _compute_indices(
        self,
        *,
        work_x: pd.DataFrame,
        work_y: pd.Series | None,
        work_groups: pd.Series | None,
        notes: list[str],
    ) -> tuple[list[int], list[int], list[int], str]:
        n = len(work_x)
        all_idx = list(range(n))

        if self.strategy == "time_ordered":
            n_test = max(2, int(round(n * self.test_size)))
            n_val = max(2, int(round(n * self.val_size)))
            n_train = n - n_val - n_test
            if n_train < 5:
                raise MLError("Not enough rows for time-ordered train/val/test split.")
            notes.append("Chronological split preserved capture/row ordering without shuffling.")
            return (
                all_idx[:n_train],
                all_idx[n_train : n_train + n_val],
                all_idx[n_train + n_val :],
                "time_ordered",
            )

        can_group = (
            work_groups is not None
            and work_y is not None
            and work_groups.nunique() >= 6
            and self.strategy in {"auto", "group_stratified"}
        )
        if can_group and work_groups is not None and work_y is not None:
            try:
                sgkf_test = StratifiedGroupKFold(
                    n_splits=5, shuffle=True, random_state=self.random_state
                )
                trainval_idx_arr, test_idx_arr = next(sgkf_test.split(work_x, work_y, work_groups))
                trainval_idx = trainval_idx_arr.tolist()
                test_idx = test_idx_arr.tolist()

                sub_x = work_x.iloc[trainval_idx]
                sub_y = work_y.iloc[trainval_idx]
                sub_g = work_groups.iloc[trainval_idx]
                if sub_g.nunique() >= 4 and sub_y.nunique() >= 2:
                    sgkf_val = StratifiedGroupKFold(
                        n_splits=4, shuffle=True, random_state=self.random_state
                    )
                    tr_rel, val_rel = next(sgkf_val.split(sub_x, sub_y, sub_g))
                    train_idx = [trainval_idx[i] for i in tr_rel.tolist()]
                    val_idx = [trainval_idx[i] for i in val_rel.tolist()]
                    if train_idx and val_idx and test_idx:
                        all_classes = set(work_y.astype(str))
                        tr_classes = set(work_y.iloc[train_idx].astype(str))
                        va_classes = set(work_y.iloc[val_idx].astype(str))
                        te_classes = set(work_y.iloc[test_idx].astype(str))
                        if (
                            tr_classes == all_classes
                            and va_classes == all_classes
                            and te_classes == all_classes
                        ):
                            notes.append(
                                "Group-aware stratified split kept endpoint pairs disjoint "
                                "across splits."
                            )
                            return train_idx, val_idx, test_idx, "group_stratified"
                        notes.append(
                            "Group-aware split omitted minority class(es) from at least one "
                            "split due to few distinct endpoint pairs; falling back to stratified "
                            "split."
                        )
            except Exception as exc:
                notes.append(
                    f"Group-aware split unavailable ({exc}); falling back to stratified split."
                )

        # Stratified or random split
        stratify_all = (
            work_y
            if work_y is not None
            and work_y.nunique() >= 2
            and int(work_y.value_counts().min()) >= 3
            else None
        )
        if work_y is not None and stratify_all is None:
            notes.append(
                "Minimum class count < 3 after deduplication; used random split fallback."
            )

        trainval_idx, test_idx = train_test_split(
            all_idx,
            test_size=self.test_size,
            random_state=self.random_state,
            stratify=stratify_all,
        )
        rel_val = self.val_size / (1.0 - self.test_size)
        sub_y = work_y.iloc[trainval_idx] if work_y is not None else None
        stratify_sub = (
            sub_y
            if sub_y is not None
            and sub_y.nunique() >= 2
            and int(sub_y.value_counts().min()) >= 2
            else None
        )
        train_idx, val_idx = train_test_split(
            trainval_idx,
            test_size=rel_val,
            random_state=self.random_state,
            stratify=stratify_sub,
        )
        applied = "stratified" if stratify_all is not None else "random_split_fallback"
        return train_idx, val_idx, test_idx, applied
