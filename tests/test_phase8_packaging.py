"""Phase 8.3 tests for frozen bundle paths, built-in model seeding, recovery, and CLI flags."""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import OneHotEncoder

from app.core.application import bootstrap_application, shutdown_application
from app.core.paths import (
    AppPaths,
    is_frozen_bundle,
    resolve_bundle_root,
    resolve_project_root,
    resolve_user_data_root,
)
from app.main import parse_cli_args, run_self_check
from app.ml.feature_pipeline import CATEGORICAL_FLOW_FEATURES, NUMERIC_FLOW_FEATURES
from app.ml.registry import ModelRegistry
from app.schemas.flow_schema import FLOW_SCHEMA_VERSION


def _close_aegis_handlers() -> None:
    logger = logging.getLogger("aegis")
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()


def test_frozen_bundle_separates_program_and_user_data_dirs(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Frozen executables keep assets read-only in bundle and write runtime data to user profile."""
    install_dir = tmp_path / "ProgramBundle"
    local_app_data = tmp_path / "UserLocalAppData"
    (install_dir / "assets").mkdir(parents=True)
    (install_dir / "defaults" / "models").mkdir(parents=True)

    monkeypatch.delenv("AEGIS_BASE_DIR", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(local_app_data))
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(install_dir), raising=False)

    assert is_frozen_bundle() is True
    assert resolve_bundle_root() == install_dir.resolve()
    expected_user_root = (local_app_data / "AEGIS").resolve()
    assert resolve_user_data_root() == expected_user_root
    assert resolve_project_root() == expected_user_root

    paths = AppPaths.from_root()
    assert paths.root_dir == expected_user_root
    assert paths.bundle_root_dir == install_dir.resolve()
    assert paths.assets_dir == (install_dir / "assets").resolve()
    assert paths.builtin_models_dir == (install_dir / "defaults" / "models").resolve()
    assert paths.database_file.parent == (expected_user_root / "data").resolve()
    assert paths.cache_dir == (expected_user_root / "data" / "cache").resolve()
    assert paths.config_dir == (expected_user_root / "config").resolve()


def test_builtin_model_bootstrap_upgrade_and_missing_recovery(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Built-in models seed once, preserve user data on re-run, and audit corrupt files safely."""
    monkeypatch.setenv("AEGIS_ENVIRONMENT", "test")
    monkeypatch.setenv("AEGIS_DATABASE_PATH", "data/test_pkg.db")

    feature_cols = [*CATEGORICAL_FLOW_FEATURES, *NUMERIC_FLOW_FEATURES]
    staging = tmp_path / "staging"
    reg = ModelRegistry(staging)
    rng = np.random.default_rng(7)
    rows: dict[str, object] = {"protocol": ["TCP" if i % 2 == 0 else "UDP" for i in range(24)]}
    for col in NUMERIC_FLOW_FEATURES:
        rows[col] = rng.normal(size=24)
    df = pd.DataFrame(rows)
    y = np.array([0, 1] * 12)
    preprocessor = ColumnTransformer(
        transformers=[
            ("cat", OneHotEncoder(handle_unknown="ignore"), list(CATEGORICAL_FLOW_FEATURES)),
            ("num", SimpleImputer(strategy="median"), list(NUMERIC_FLOW_FEATURES)),
        ]
    )
    x_tx = preprocessor.fit_transform(df[feature_cols])
    clf = RandomForestClassifier(n_estimators=5, random_state=7).fit(x_tx, y)
    artifact_path, sha, meta_path = reg.save_bundle(
        model_name="builtin_probe_rf",
        model_version="v1",
        model_type="supervised",
        algorithm="random_forest",
        schema_version=FLOW_SCHEMA_VERSION,
        feature_columns=feature_cols,
        target_classes=["BENIGN", "ATTACK"],
        decision_threshold=0.5,
        preprocessor=preprocessor,
        estimator=clf,
        label_encoder=None,
        metadata={"source": "test_builtin"},
    )

    runtime_root = tmp_path / "runtime"
    defaults_dir = runtime_root / "defaults" / "models"
    defaults_dir.mkdir(parents=True)
    target_art = defaults_dir / artifact_path.name
    target_meta = defaults_dir / meta_path.name
    target_art.write_bytes(artifact_path.read_bytes())
    target_meta.write_bytes(meta_path.read_bytes())
    manifest = {
        "schema_version": "aegis.builtin_models.v1",
        "models": [
            {
                "model_name": "builtin_probe_rf",
                "model_version": "v1",
                "model_type": "supervised",
                "algorithm": "random_forest",
                "schema_version": FLOW_SCHEMA_VERSION,
                "dataset_name": "builtin:probe",
                "dataset_version": "1.0",
                "random_seed": 7,
                "split_strategy": "auto",
                "dataset_rows": 24,
                "feature_count": len(feature_cols),
                "train_duration_sec": 0.1,
                "eval_duration_sec": 0.05,
                "decision_threshold": 0.5,
                "artifact_filename": target_art.name,
                "metadata_filename": target_meta.name,
                "artifact_sha256": sha,
                "target_classes": ["BENIGN", "ATTACK"],
                "feature_columns": feature_cols,
                "summary_metrics": {"test_accuracy": 1.0},
                "is_active": True,
            }
        ],
    }
    (defaults_dir / "builtin_models_manifest.json").write_text(
        json.dumps(manifest), encoding="utf-8"
    )

    ctx = bootstrap_application(root_dir=runtime_root, enable_console_logging=False)
    try:
        models = ctx.ml_service.list_models(limit=20)
        assert len(models) == 1
        assert models[0].model_name == "builtin_probe_rf"
        assert models[0].validation_status == "validated"
        assert models[0].is_active is True

        # Second pass mimics upgrade restart: skips already registered built-in safely
        second = ctx.ml_service.bootstrap_builtin_models()
        assert second["seeded"] == 0
        assert second["skipped"] == 1
        assert len(ctx.ml_service.list_models(limit=20)) == 1

        # Simulate user deleting/corrupting the seeded artifact; audit must degrade cleanly
        Path(models[0].artifact_path).unlink()
        audit = ctx.ml_service.audit_persisted_models()
        assert audit["validated"] == 0
        assert audit["incompatible"] == 1
        refreshed = ctx.ml_service.list_models(limit=20)[0]
        assert refreshed.validation_status == "incompatible"
        assert refreshed.is_active is False
    finally:
        shutdown_application(ctx)
        _close_aegis_handlers()


def test_cli_flags_and_headless_self_check(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Startup CLI parser handles --diagnostic / --self-check and writes JSON self-check log."""
    parsed = parse_cli_args(["--diagnostic", "--self-check"])
    assert parsed.diagnostic is True
    assert parsed.self_check is True
    assert parsed.version is False

    monkeypatch.setenv("AEGIS_BASE_DIR", str(tmp_path))
    monkeypatch.setenv("AEGIS_ENVIRONMENT", "test")
    monkeypatch.setenv("AEGIS_DATABASE_PATH", "data/self_check.db")
    try:
        rc = run_self_check()
        assert rc == 0
        report = json.loads((tmp_path / "logs" / "self_check.json").read_text(encoding="utf-8"))
        assert report["status"] == "ok"
        assert report["schema_version"] == "10.0.0-phase10"
        assert report["agents_count"] == 6
        assert report["modules_count"] == 10
    finally:
        _close_aegis_handlers()
