"""Sprint 2 T-12 hostile inputs at the backend's public boundaries."""

from __future__ import annotations

import json
import math
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import Mock
from uuid import UUID

import numpy as np
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sklearn.ensemble import RandomForestRegressor  # type: ignore[import-untyped]

from backend.app.assurance import (
    DataGradeBlockedError,
    ForbiddenPredictorRequestError,
    InsufficientWellsError,
    LeakageDetectedError,
    certification_gate,
    run_red_team_gate,
)
from backend.app.assurance.ledger import (
    Ed25519CheckpointSigner,
    Ed25519CheckpointVerifier,
)
from backend.app.codegen import (
    ParityGateError,
    ParityOutput,
    execute_bundle,
    export_run_bundle,
    run_parity_gate,
    runtime_closure,
)
from backend.app.ml import (
    AllNanFeatureError,
    DualProtocolConfig,
    build_holdout_set,
    explain_champion,
    fitted_pipelines,
    run_dual_protocol,
)
from backend.app.petrophysics import (
    DepthValidationError,
    LoadedWell,
    PasseyDeltaLogRTransformer,
    PasseyFitError,
    RejectedWellError,
    load_las,
)
from backend.tests.test_petrophysics import make_las

EXPERIMENT_ID = UUID("869eba76-83e6-4c63-83bb-6cdea741538a")
EVALUATED_AT = datetime(2026, 11, 27, tzinfo=UTC)
NULL = -999.25
N_ROWS = 16
CURVES = [
    ("DEPT", "M"), ("GR", "GAPI"), ("DT", "US/F"), ("ILD", "OHMM"),
    ("CALI", "IN"), ("MEASURED_TOC", "WT%"),
]


def _rows() -> list[list[float]]:
    return [
        [1000.0 + i * 0.5, 60.0 + i, 70.0 + i, 10.0 + i, 8.5, 1.0 + i * 0.1]
        for i in range(N_ROWS)
    ]


def _load(well_id: str, rows: list[list[float]]) -> LoadedWell:
    return load_las(make_las(CURVES, rows, well={"UWI": well_id}))


def _config(*predictors: str) -> DualProtocolConfig:
    return DualProtocolConfig(
        experiment_id=EXPERIMENT_ID,
        evaluated_at=EVALUATED_AT,
        random_seed=42,
        predictor_columns=list(predictors),
        model_types=["RandomForest"],
        hyperparameters={"RandomForest": {"n_estimators": 5}},
    )


@pytest.fixture
def no_model_fit(monkeypatch: pytest.MonkeyPatch) -> Mock:
    fit = Mock(side_effect=AssertionError("Rejected inputs reached estimator.fit"))
    monkeypatch.setattr(RandomForestRegressor, "fit", fit)
    return fit


def test_all_null_uploaded_sonic_fails_closed_in_passey_and_preflight(no_model_fit: Mock) -> None:
    rows = _rows()
    for row in rows:
        row[2] = NULL
    wells = [_load(f"dev-{i}", rows) for i in range(3)]
    for well in wells:
        assert well.validation.is_valid
        assert well.validation.null_counts["DT"] == N_ROWS
        assert well.frame["DT"].isna().all()

    with pytest.raises(PasseyFitError) as passey_error:
        PasseyDeltaLogRTransformer().fit(wells[0].predictor_frame())
    assert passey_error.value.code == "ALL_NAN_FEATURE"
    assert passey_error.value.message == "Columns ['DT'] have no finite values in the training fold"
    assert passey_error.value.details == [
        {"field": "DT", "issue": "all values are NaN in the training fold"},
    ]

    with pytest.raises(DataGradeBlockedError) as blocked:
        run_dual_protocol(wells, config=_config("DT", "LOG10_RES"))
    error = blocked.value
    assert (error.http_status, error.code, error.message) == (
        422, "DATA_GRADE_BLOCKED", "Data grade D: training and certification blocked",
    )
    assert error.details == [{"field": "physical_bounds", "issue": "check failed"}]
    assert error.result is not None and error.result.data_grade == "D"
    stats = error.result.checks.physical_bounds.column_stats["DT"]
    assert not stats.passed and stats.null_count == stats.total_count == 3 * N_ROWS
    assert stats.actual_min is None and stats.actual_max is None
    json.dumps(error.result.model_dump(mode="json"), allow_nan=False)
    no_model_fit.assert_not_called()


def test_predictor_populated_in_only_one_well_fails_in_logo_training_fold() -> None:
    null_gr = _rows()
    for row in null_gr:
        row[1] = NULL
    wells = [_load("dev-0", _rows()), _load("dev-1", null_gr), _load("dev-2", null_gr)]
    assert [w.validation.null_counts["GR"] for w in wells] == [0, N_ROWS, N_ROWS]

    with pytest.raises(AllNanFeatureError) as caught:
        run_dual_protocol(wells, config=_config("GR"))
    error = caught.value
    assert (error.http_status, error.code, error.message) == (
        422, "ALL_NAN_FEATURE", "Predictor has no finite values in the training fold",
    )
    assert error.details == [{"field": "GR", "issue": "all values are NaN in the training fold"}]
    json.dumps({"code": error.code, "message": error.message, "details": error.details},
               allow_nan=False)


def test_single_well_upload_is_stopped_by_logo_preflight(no_model_fit: Mock) -> None:
    well = _load("only-well", _rows())
    assert well.validation.is_valid and well.validation.row_count == N_ROWS
    with pytest.raises(InsufficientWellsError) as caught:
        run_dual_protocol([well], config=_config("GR", "DT", "LOG10_RES"))
    error = caught.value
    assert (error.http_status, error.code, error.message) == (
        422, "INSUFFICIENT_WELLS", "Protocol B requires at least 3 distinct development wells",
    )
    assert error.details == [
        {"field": "well_ids", "issue": "1 distinct development wells; at least 3 required"},
    ]
    assert error.result is not None and not error.result.passed
    integrity = error.result.checks.blind_well_integrity
    assert integrity.cv_strategy == "LeaveOneGroupOut"
    assert integrity.n_development_wells == 1
    assert integrity.failure_codes == ["INSUFFICIENT_WELLS"]
    no_model_fit.assert_not_called()


@pytest.mark.parametrize(("row_index", "depth"), [(0, -1.0), (-1, 1e9)], ids=["negative", "1e9"])
def test_outlier_depth_is_rejected_before_washout(
    row_index: int, depth: float, monkeypatch: pytest.MonkeyPatch,
) -> None:
    rows = _rows()
    rows[row_index][0] = depth  # Preserve ordering so only the bounds check can catch it.
    rows[row_index][4] = 20.0
    washout = Mock(side_effect=AssertionError("Out-of-range depth reached washout analysis"))
    monkeypatch.setattr("backend.app.petrophysics.loader.analyze_washouts", washout)

    with pytest.raises(DepthValidationError) as caught:
        _load("outlier-depth", rows)
    error = caught.value
    assert (error.code, error.message) == ("VALIDATION_ERROR", "Depth out of range")
    assert error.details == [
        {"field": "DEPTH_M", "issue": "values must satisfy 0.0 < DEPTH_M < 15000.0"},
    ]
    washout.assert_not_called()


@pytest.mark.parametrize(
    ("order", "bad_indices"),
    [((3, 2, 1, 0), [0, 1, 2]), ((0, 2, 1, 3), [1]), ((0, 1, 1, 3), [1])],
    ids=["descending", "interior-inversion", "duplicate"],
)
def test_las_rejects_non_increasing_depth_with_original_indices(
    order: tuple[int, ...], bad_indices: list[int],
) -> None:
    rows = _rows()
    with pytest.raises(DepthValidationError) as caught:
        _load("inverted-depth", [rows[i] for i in order])
    assert (caught.value.code, caught.value.message) == ("VALIDATION_ERROR", "Non-monotonic depth")
    assert caught.value.details == [
        {"field": "DEPTH_M", "issue": f"Non-monotonic depth at indices {bad_indices}"},
    ]


def test_uploaded_toc_proxy_and_benign_rename_cannot_reach_estimator(no_model_fit: Mock) -> None:
    rows = [row + [row[-1]] for row in _rows()]  # Exact copies of the target.
    leaky_name = "GR_TocProxy"
    leaky_well = load_las(make_las([*CURVES, (leaky_name, "GAPI")], rows))
    assert not leaky_well.validation.is_valid
    assert leaky_well.validation.blocked_columns == [leaky_name.upper()]
    assert leaky_name.upper() not in leaky_well.frame.columns
    with pytest.raises(RejectedWellError) as rejected:
        leaky_well.predictor_frame()
    assert rejected.value.code == "LEAKAGE_DETECTED"

    peers = [_load(f"peer-{i}", _rows()) for i in range(2)]
    with pytest.raises(LeakageDetectedError) as caught:
        run_dual_protocol([leaky_well, *peers], config=_config("GR"))
    assert (caught.value.http_status, caught.value.code) == (400, "LEAKAGE_DETECTED")
    assert caught.value.message == "Predictor columns contain blocked patterns"
    assert caught.value.details == [{
        "field": "curves",
        "issue": f"Column '{leaky_name.upper()}' matches leakage pattern "
                 "(?i)(toc|passey|lom|rx_eval|stdev|pyrolysis|s1|s2)",
    }]

    renamed = "FormationQuality"
    benign_well = load_las(make_las([*CURVES, (renamed, "GAPI")], rows))
    assert benign_well.validation.is_valid
    assert benign_well.validation.dropped_columns == [renamed.upper()]
    assert list(benign_well.predictor_frame().columns) == ["GR", "DT", "LOG10_RES", "CALI"]
    with pytest.raises(ForbiddenPredictorRequestError) as forbidden:
        run_dual_protocol([benign_well, *peers], config=_config("GR", renamed))
    assert (forbidden.value.http_status, forbidden.value.code) == (400, "FORBIDDEN_PREDICTOR")
    assert forbidden.value.details == [
        {"field": "predictor_columns", "issue": f"Column '{renamed}' not in the predictor allowlist"},
    ]
    no_model_fit.assert_not_called()


def test_cavern_and_zero_variance_holdout_drift_block_grade_d(no_model_fit: Mock) -> None:
    rows = _rows()
    for row in rows:
        row[1] = 60.0
    wells = [_load(f"dev-{i}", rows) for i in range(2)]
    for row in rows[4:7]:
        row[4] = 30.0  # Outside the predictor bound, but still evidence of a cavern.
    cavern = _load("cavern", rows)
    assert cavern.validation.out_of_bounds_counts["CALI"] == 3
    assert cavern.frame["CALI"].iloc[4:7].isna().all()
    interval, = cavern.washout.intervals
    assert (interval.start_depth_m, interval.end_depth_m) == (1002.0, 1003.0)
    assert (interval.severity, interval.max_caliper_in) == ("severe", 30.0)
    assert cavern.washout.affected_depth_fraction == 3 / N_ROWS

    holdout_rows = _rows()
    for row in holdout_rows:
        row[1] = 200.0
    development = [*wells, cavern]
    holdout = _load("holdout", holdout_rows)
    with pytest.raises(DataGradeBlockedError) as caught:
        run_dual_protocol(development, holdout, config=_config("GR"))
    error = caught.value
    assert (error.http_status, error.code) == (422, "DATA_GRADE_BLOCKED")
    assert error.details == [
        {"field": "washout_analysis", "issue": "1 severe washout interval(s)"},
        {"field": "covariate_drift", "issue": "high drift in GR"},
    ]
    gate = error.result
    assert gate is not None and gate.data_grade == "D" and not gate.passed
    assert gate.checks.physical_bounds.passed
    flag, = gate.checks.covariate_drift.drift_flags
    assert flag.drifted and flag.drift_severity == "high"
    assert flag.test_statistic == 1.0 and 0.0 < flag.p_value < 0.05
    assert flag.effect_size is None  # Cohen's d is undefined for two distinct constants.
    assert (flag.n_reference, flag.n_test) == (3 * N_ROWS, N_ROWS)
    json.dumps(gate.model_dump(mode="json"), allow_nan=False)
    evaluation = run_red_team_gate(
        experiment_id=EXPERIMENT_ID, protocol="A", development_wells=development,
        holdout_well=holdout, predictor_columns=["GR"], stage="evaluation",
        evaluated_at=EVALUATED_AT,
    )
    with pytest.raises(DataGradeBlockedError) as certification:
        certification_gate(evaluation)
    assert certification.value.details == error.details
    no_model_fit.assert_not_called()


def test_missing_holdout_predictors_keep_cv_shap_and_signed_export_consistent(tmp_path: Path) -> None:
    predictors = ["GR", "DT", "LOG10_RES"]
    wells = []
    for i in range(3):
        rows = _rows()
        for row in rows:
            row[2] += i * 2
        wells.append(_load(f"dev-{i}", rows))
    holdout_rows = _rows()
    holdout_rows[0][1:4] = [NULL, NULL, NULL]  # A labeled row with no predictor readings.
    holdout_well = _load("holdout", holdout_rows)
    run = run_dual_protocol(wells, holdout_well, config=_config(*predictors))
    dev = run.development
    assert dev is not None and list(dev.X.columns) == predictors
    assert holdout_well.physical_well_key not in dev.group_order

    for protocol in ("A", "B"):
        protocol_run = run.runs[("RandomForest", protocol)]
        assert len(protocol_run.folds) == (5 if protocol == "A" else 3)
        tested = [int(i) for fold in protocol_run.folds for i in fold.test_idx]
        assert sorted(tested) == list(range(3 * N_ROWS))
        for fold, predictor in zip(protocol_run.folds, protocol_run.fold_predictors, strict=True):
            train = dev.X.iloc[fold.train_idx]
            full, inner = fitted_pipelines(predictor)
            assert full.named_steps["passey"].dt_baseline_ == pytest.approx(
                np.percentile(train["DT"], 10),
            )
            if protocol == "B":
                assert len(fold.test_groups) == 1 and not set(fold.test_groups) & set(fold.train_groups)
                assert sorted(p.named_steps["passey"].n_paired_ for p in inner) == [N_ROWS, N_ROWS]
        result = protocol_run.result
        assert len(result.holdout_predictions) == N_ROWS
        for prediction in [*result.oof_predictions, *result.holdout_predictions]:
            lo, point, hi = prediction.lower_90, prediction.prediction, prediction.upper_90
            assert all(math.isfinite(v) for v in (lo, point, hi))
            assert lo <= point <= hi
    json.dumps(run.report.model_dump(mode="json"), allow_nan=False)

    shap = explain_champion(run)
    assert shap.summary.features == [*predictors, "DELTA_LOG_R"]
    assert shap.values.shape == (3 * N_ROWS, 4) and np.isfinite(shap.values).all()
    assert set(shap.well_ids) == {w.well_id for w in wells}
    np.testing.assert_allclose(shap.values.sum(axis=1) + shap.summary.base_value, shap.predictions)

    holdout = build_holdout_set(holdout_well, predictors)
    assert holdout.X.iloc[0].isna().all()
    # The export preserves fixture row order even when it differs from measured depth order.
    order = np.arange(N_ROWS - 1, -1, -1)
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    # The local parity runner uses installed dependencies. Stand-ins provide lock hashes.
    for name, version in runtime_closure().items():
        (wheelhouse / f"{name.replace('-', '_')}-{version}-py3-none-any.whl").write_text(name)
    signer = Ed25519CheckpointSigner(Ed25519PrivateKey.generate(), "edge-cases")
    verifier = Ed25519CheckpointVerifier({"edge-cases": signer.public_key()})
    bundle = export_run_bundle(
        run, out_dir=tmp_path / "bundle", signer=signer, wheelhouse=wheelhouse,
        created_at=EVALUATED_AT, real_rows=(holdout.X.iloc[order], holdout.y[order]),
    )
    gate = run_parity_gate(bundle.directory, verifier=verifier)
    assert bundle.authorize(gate).row_count == N_ROWS
    actual = ParityOutput.model_validate_json(execute_bundle(bundle.directory, verifier=verifier))
    live = run.runs[("RandomForest", "B")].result
    assert live.metrics.holdout is not None
    assert actual.coverage_hit_count == live.metrics.holdout.coverage_hit_count
    assert [r.row_id for r in actual.rows] == list(range(N_ROWS))
    for test_index, exported in zip(order, actual.rows, strict=True):
        expected = live.holdout_predictions[test_index]
        np.testing.assert_allclose(
            [exported.lower_90, exported.prediction, exported.upper_90],
            [expected.lower_90, expected.prediction, expected.upper_90], rtol=1e-10, atol=1e-10,
        )

    expected_file = bundle.directory / "parity_expected.json"
    expected_file.write_bytes(expected_file.read_bytes() + b"\n")
    tampered = run_parity_gate(bundle.directory, verifier=verifier)
    assert not tampered.parity_gate_passed and tampered.checks.signature_valid
    assert not tampered.checks.file_hashes_valid and not tampered.checks.template_exit_ok
    with pytest.raises(ParityGateError) as caught:
        bundle.authorize(tampered)
    assert (caught.value.http_status, caught.value.code) == (500, "INTERNAL_ERROR")
