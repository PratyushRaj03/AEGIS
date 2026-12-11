"""Catalog of supported public cybersecurity benchmark datasets and download guidance."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class DatasetCatalogSpec:
    """Official reference metadata for a supported cybersecurity dataset."""

    dataset_key: str
    dataset_name: str
    source_url: str
    license_terms: str
    version_or_release: str
    label_column: str
    official_instructions: str
    expected_columns_hint: tuple[str, ...]


SUPPORTED_DATASETS: tuple[DatasetCatalogSpec, ...] = (
    DatasetCatalogSpec(
        dataset_key="cicids2017",
        dataset_name="CICIDS2017 (Canadian Institute for Cybersecurity)",
        source_url="https://www.unb.ca/cic/datasets/ids-2017.html",
        license_terms=(
            "Academic and non-commercial research use; cite Sharafaldin et al. (2018) "
            "per UNB CIC terms."
        ),
        version_or_release="CICIDS2017 MachineLearningCSV",
        label_column="Label",
        official_instructions=(
            "1. Visit https://www.unb.ca/cic/datasets/ids-2017.html and request/download "
            "MachineLearningCVE.zip.\n"
            "2. Extract the CSV files (e.g., Monday-WorkingHours.pcap_ISCX.csv, "
            "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv) locally.\n"
            "3. Use 'Import CSV Dataset' in AEGIS Network Monitor to validate, inspect, "
            "and normalize a local CSV without automatic background downloads."
        ),
        expected_columns_hint=(
            "Destination Port",
            "Flow Duration",
            "Total Fwd Packets",
            "Total Backward Packets",
            "Total Length of Fwd Packets",
            "Total Length of Bwd Packets",
            "Flow Bytes/s",
            "Flow Packets/s",
            "Label",
        ),
    ),
    DatasetCatalogSpec(
        dataset_key="unsw_nb15",
        dataset_name="UNSW-NB15 (University of New South Wales)",
        source_url="https://research.unsw.edu.au/projects/unsw-nb15-dataset",
        license_terms=(
            "Free for academic and research purposes; cite Moustafa & Slay (2015) "
            "per UNSW Canberra terms."
        ),
        version_or_release="UNSW-NB15 CSV (Training/Testing/Full)",
        label_column="attack_cat",
        official_instructions=(
            "1. Download UNSW_NB15_training-set.csv or UNSW_NB15_testing-set.csv from "
            "https://research.unsw.edu.au/projects/unsw-nb15-dataset.\n"
            "2. Store the CSV file locally outside the Git repository.\n"
            "3. Use 'Import CSV Dataset' in AEGIS Network Monitor and select UNSW-NB15 "
            "(or Auto-Detect) to inspect class imbalance and normalize features."
        ),
        expected_columns_hint=(
            "dur",
            "proto",
            "service",
            "state",
            "spkts",
            "dpkts",
            "sbytes",
            "dbytes",
            "rate",
            "attack_cat",
            "label",
        ),
    ),
)


def get_catalog_spec(dataset_key: str) -> DatasetCatalogSpec | None:
    """Return catalog metadata for a known dataset key."""
    for item in SUPPORTED_DATASETS:
        if item.dataset_key == dataset_key:
            return item
    return None


def detect_dataset_key(columns: list[str]) -> str:
    """Infer dataset family from CSV column headers without modifying data."""
    stripped = {col.strip() for col in columns}
    if {"Flow Duration", "Total Fwd Packets", "Label"}.issubset(stripped):
        return "cicids2017"
    if {"dur", "spkts", "dpkts", "sbytes", "dbytes"}.issubset(stripped) and (
        "attack_cat" in stripped or "label" in stripped
    ):
        return "unsw_nb15"
    return "custom_csv"
