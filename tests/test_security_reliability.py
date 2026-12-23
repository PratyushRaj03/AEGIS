"""Security, artifact integrity, DB migration, crash-recovery, and UI audit tests."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pandas as pd
import pytest
from PySide6.QtWidgets import QLabel

from app.core.application import ApplicationContext, bootstrap_application, shutdown_application
from app.core.exceptions import DatasetError, MLError, ModelCompatibilityError
from app.core.paths import ensure_within_directory, sanitize_filename_stem
from app.database.database import DatabaseManager
from app.datasets.inspector import DatasetInspector
from app.datasets.normalizer import DatasetNormalizer
from app.ml.registry import ModelRegistry
from app.ml.trainer import TrainingConfig
from app.schemas.flow_schema import FLOW_SCHEMA_VERSION
from app.ui.main_window import MainWindow
from app.ui.pages.model_laboratory_page import ModelLaboratoryPage
from app.ui.pages.module_placeholder import ModulePlaceholderPage
from tests.test_ml_pipeline import make_synthetic_cicids_dataframe


def test_model_registry_enforces_sha256_and_directory_containment(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Missing SHA-256, out-of-dir artifacts, and corrupted joblib fail before loading."""
    df_csv = tmp_path / "sec_train.csv"
    make_synthetic_cicids_dataframe(24).to_csv(df_csv, index=False)
    imp = isolated_context.dataset_service.import_csv_dataset(df_csv, dataset_key_hint="cicids2017")
    cfg = TrainingConfig(
        model_name="sec_rf",
        algorithm="random_forest",
        n_estimators=15,
        max_depth=6,
        random_seed=42,
    )
    res = isolated_context.ml_service.train_from_dataset_import(imp["import_id"], cfg)
    model_row = isolated_context.ml_service.list_models()[0]
    art_path = Path(res["artifact_path"])

    # 1. Refusing unverified joblib load without expected_sha256
    with pytest.raises(ModelCompatibilityError, match="Missing expected SHA-256"):
        ModelRegistry.load_and_validate(art_path, expected_sha256=None)
    with pytest.raises(ModelCompatibilityError, match="Missing expected SHA-256"):
        ModelRegistry.load_and_validate(art_path, expected_sha256="")

    # 2. Refusing artifact outside allowed_dir
    with pytest.raises(ModelCompatibilityError, match="outside permitted"):
        ModelRegistry.load_and_validate(
            art_path,
            expected_sha256=model_row.artifact_sha256,
            allowed_dir=tmp_path / "other_dir",
        )

    # 3. Tampering with artifact bytes invalidates SHA-256 and marks registry row incompatible
    art_path.write_bytes(b"corrupted-pickle-bytes")
    with pytest.raises(ModelCompatibilityError, match="checksum mismatch"):
        isolated_context.ml_service.validate_registered_model(model_row.id)

    updated = isolated_context.database.get_trained_model(model_row.id)
    assert updated is not None
    assert updated.validation_status == "incompatible"
    assert updated.is_active is False

    # 4. Missing artifact file raises ModelCompatibilityError cleanly
    art_path.unlink()
    with pytest.raises(ModelCompatibilityError, match="not found"):
        ModelRegistry.load_and_validate(
            art_path,
            expected_sha256=model_row.artifact_sha256,
            allowed_dir=isolated_context.paths.models_dir,
        )


def test_path_containment_and_csv_formula_neutralization(tmp_path: Path) -> None:
    """Path sanitization prevents escapes; CSV formula cells in object columns are neutralized."""
    assert sanitize_filename_stem("../../etc/passwd") == "etc_passwd"
    assert sanitize_filename_stem("...", fallback="safe") == "safe"

    base = tmp_path / "sandbox"
    base.mkdir()
    inside = ensure_within_directory(base / "ok.csv", base, label="test path")
    assert inside == (base / "ok.csv").resolve()
    with pytest.raises(ValueError, match="Security policy blocked"):
        ensure_within_directory(tmp_path / "outside.csv", base, label="test path")

    raw_csv = tmp_path / "formula_test.csv"
    df = pd.DataFrame(
        {
            "Flow Duration": [1000, -1],
            "Note": ["=CMD|' /C calc'!A0", "@SUM(1+1)"],
            "NegText": ["-250", "-malicious_formula"],
            "Label": ["BENIGN", "+BENIGN"],
        }
    )
    df.to_csv(raw_csv, index=False)

    inspector = DatasetInspector()
    loaded, report = inspector.inspect_csv(raw_csv, dataset_key_hint="custom_csv")
    norm_res = DatasetNormalizer().normalize(
        loaded,
        report,
        processed_dir=tmp_path / "processed",
        deduplicate=False,
    )
    exported = pd.read_csv(norm_res.processed_file_path, keep_default_na=False)
    assert exported.loc[0, "Note"].startswith("'=")
    assert exported.loc[1, "Note"].startswith("'@")
    assert exported.loc[0, "NegText"] == "-250"  # Valid negative numeric string untouched
    assert exported.loc[1, "NegText"].startswith("'-")


def test_missing_or_corrupted_dataset_raises_explicit_error(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Missing/corrupted CSV files fail explicitly during import and training."""
    bad_csv = tmp_path / "empty_headers.csv"
    bad_csv.write_text("", encoding="utf-8")
    with pytest.raises(DatasetError):
        isolated_context.dataset_service.import_csv_dataset(bad_csv)

    good_csv = tmp_path / "to_delete.csv"
    make_synthetic_cicids_dataframe(22).to_csv(good_csv, index=False)
    imp = isolated_context.dataset_service.import_csv_dataset(
        good_csv, dataset_key_hint="cicids2017", copy_to_raw_store=True
    )
    record = isolated_context.database.get_dataset_import(imp["import_id"])
    assert record is not None
    Path(record.raw_file_path).unlink()
    with pytest.raises(MLError, match="missing on disk"):
        isolated_context.ml_service.train_from_dataset_import(
            imp["import_id"], TrainingConfig(model_name="missing_src", algorithm="random_forest")
        )


def test_phase1_sqlite_migration_and_interrupted_run_recovery(tmp_path: Path) -> None:
    """Legacy Phase 1 SQLite upgrades cleanly and orphaned running jobs recover on restart."""
    db_path = tmp_path / "data" / "legacy.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    # Construct a minimal legacy Phase 1 SQLite DB without is_demo on system_events
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE system_events ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, level VARCHAR(16), source VARCHAR(64), "
        "title VARCHAR(128), detail TEXT, created_at DATETIME)"
    )
    conn.execute(
        "INSERT INTO system_events (level, source, title, detail) "
        "VALUES ('INFO', 'legacy', 'Old Event', 'Preserved row')"
    )
    conn.commit()
    conn.close()

    db = DatabaseManager(db_path)
    db.initialize(workspace_name="Migration Test", app_version="0.3.5")
    assert db.health_check() is True
    events = db.fetch_recent_events(limit=10)
    assert any(e.title == "Old Event" for e in events)

    # Simulate abrupt crash leaving running job, experiment, and cross-eval in SQLite
    job = db.create_processing_job(job_type="ml_training", target_name="crash_rf", source_path="x")
    exp = db.create_ml_experiment(
        dataset_import_id=None,
        job_id=job.id,
        model_name="crash_rf",
        model_type="supervised",
        algorithm="random_forest",
        dataset_name="cicids2017",
        dataset_version="x.csv",
        schema_version=FLOW_SCHEMA_VERSION,
        random_seed=42,
        split_strategy="auto",
        preprocessing_config={},
        training_config={},
    )
    ev = db.create_cross_dataset_evaluation(
        experiment_name="crash_cross",
        source_experiment_id=exp.id,
        source_model_id=None,
        source_dataset_import_id=None,
        external_dataset_import_id=None,
        model_name="crash_rf",
        model_version="v1",
        source_dataset_name="A",
        external_dataset_name="B",
        schema_version=FLOW_SCHEMA_VERSION,
    )
    db.dispose()

    # Restarting bootstrap_application must recover all three running rows cleanly
    ctx = bootstrap_application(root_dir=tmp_path, enable_console_logging=False)
    try:
        # Point settings DB cleanly to legacy.db when testing explicit DatabaseManager recovery
        recovered_db = DatabaseManager(db_path)
        ar = recovered_db.create_agent_run(
            agent_id="network_monitoring",
            agent_name="Network Monitoring Agent",
            job_id=None,
            input_payload={"agent_id": "network_monitoring"},
        )
        counts = recovered_db.recover_interrupted_runs()
        assert counts == {
            "processing_jobs": 1,
            "ml_experiments": 1,
            "cross_dataset_evaluations": 1,
            "agent_runs": 1,
            "investigations": 0,
            "incident_reports": 0,
        }
        assert recovered_db.get_ml_experiment(exp.id).status == "failed"  # type: ignore[union-attr]
        assert (
            recovered_db.get_cross_dataset_evaluation(ev.id).status == "failed"  # type: ignore[union-attr]
        )
        assert recovered_db.get_agent_run(ar.id).status == "failed"  # type: ignore[union-attr]
        recovered_db.dispose()
    finally:
        shutdown_application(ctx)


def test_ui_all_ten_pages_minimum_size_and_updated_copy(
    qapp,
    isolated_context: ApplicationContext,
) -> None:
    """Verify all 10 pages, failed experiment view, and responsive min size have no Phase 1 copy."""
    # Record a failed experiment to confirm Model Laboratory Evaluation view handles it safely
    exp = isolated_context.database.create_ml_experiment(
        dataset_import_id=None,
        job_id=None,
        model_name="failed_sample",
        model_type="supervised",
        algorithm="random_forest",
        dataset_name="cicids2017",
        dataset_version="missing.csv",
        schema_version=FLOW_SCHEMA_VERSION,
        random_seed=42,
        split_strategy="auto",
        preprocessing_config={},
        training_config={},
    )
    isolated_context.database.complete_ml_experiment(
        exp.id, status="failed", error_message="Simulated missing dataset error"
    )

    window = MainWindow(isolated_context)
    try:
        window.resize(1080, 680)
        qapp.processEvents()
        for module in isolated_context.status_service.list_modules():
            assert window.navigate_to(module.key) is True
            qapp.processEvents()
            page = window.stack.currentWidget()
            if isinstance(page, ModulePlaceholderPage):
                texts = " ".join(lbl.text() for lbl in page.findChildren(QLabel))
                assert module.planned_phase in texts
                assert "in Phase 1" not in texts
        assert window.navigate_to("model_laboratory") is True
        lab = window.stack.currentWidget()
        assert isinstance(lab, ModelLaboratoryPage)
        assert "Simulated missing dataset error" in lab._eval_audit_viewer.toPlainText()
        assert lab._tabs.count() == 7
    finally:
        window.close()
