"""Prediction-parity export bundle and subprocess gate (Sprint 2, T-11; docs/SPEC.md 5.7).

A real Dual-Protocol run on the committed synthetic 4-well pack is exported for every
model family; the bundle's fixed ``predictor_template.py`` is executed in an isolated
subprocess (``python -I``, empty environment, so ``backend`` is not importable) against
the signed fixture, and its output must match the platform's predictions within the SPEC
5.7.3 rules - in practice bit-identically, since every estimator runs single-threaded.
With a real-rows fixture built from the reserved holdout, the template's output
reproduces the live run's holdout predictions and its RMSE, MAE, R2, coverage, hit count
and MPIW exactly. Signature, hashes, template bytes and tamper resistance are verified
against the files on disk. No refitting happens anywhere in the export or the gate.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import inspect
import io
import json
import os
import pickle
import shutil
import subprocess
import sys
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib import metadata
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd  # type: ignore[import-untyped]
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from backend.app.assurance import LeakageDetectedError
from backend.app.assurance.canonical_json import canonicalize
from backend.app.assurance.ledger import (
    AuditLedger,
    Ed25519CheckpointSigner,
    Ed25519CheckpointVerifier,
    InMemoryAnchorStore,
    InMemoryLedgerStore,
)
from backend.app.codegen import (
    BUNDLE_FILES,
    HASHED_FILES,
    LOCK_ROOTS,
    TEMPLATE_BYTES,
    TEMPLATE_SHA256,
    BundleIntegrityError,
    BundleManifest,
    ExportConfigError,
    ExportedBundle,
    ParityGateError,
    ParityGateResult,
    ParityOutput,
    PredictorConfig,
    RequirementsLockError,
    build_requirements_lock,
    compare_outputs,
    execute_bundle,
    export_parity_bundle,
    export_run_bundle,
    isolated_env,
    require_parity,
    run_parity_gate,
    runtime_closure,
    synthetic_rows,
    values_match,
    verify_bundle,
)
from backend.app.codegen import codegen as codegen_module
from backend.app.codegen import predictor_template as template
from backend.app.ml import (
    MODEL_TYPES,
    DualProtocolConfig,
    DualProtocolRun,
    HoldoutSet,
    build_holdout_set,
    compute_conformal_metrics,
    compute_r2,
    regression_errors,
    run_dual_protocol,
)
from backend.app.ml.contracts import ModelType
from backend.app.petrophysics import load_las

PACK = Path(__file__).resolve().parents[2] / "field_packs" / "synthetic_frontier"
PREDICTORS = ["GR", "RHOB", "NPHI", "DT", "LOG10_RES", "CALI"]
EXPERIMENT_ID = uuid.UUID("7c3e2a1b-4d5f-4a6b-8c9d-0e1f2a3b4c5d")
CREATED_AT = datetime(2026, 11, 27, 12, 0, tzinfo=UTC)
KEY_ID = "pv-export-ed25519-test"
N_ROWS = 256
SHA_LINE = "--hash=sha256:"


# ============================================================ fixtures


@dataclass(frozen=True)
class Keys:
    signer: Ed25519CheckpointSigner
    verifier: Ed25519CheckpointVerifier


@pytest.fixture(scope="module")
def keys() -> Keys:
    signer = Ed25519CheckpointSigner(Ed25519PrivateKey.generate(), KEY_ID)
    return Keys(signer, Ed25519CheckpointVerifier({KEY_ID: signer.public_key()}))


@pytest.fixture(scope="module")
def run() -> DualProtocolRun:
    wells = [load_las(PACK / f"SYN_WELL_0{i}.las") for i in (1, 2, 3, 4)]
    config = DualProtocolConfig(
        experiment_id=EXPERIMENT_ID, random_seed=42, predictor_columns=PREDICTORS,
        hyperparameters={m: {"n_estimators": 20} for m in MODEL_TYPES},
        evaluated_at=CREATED_AT,
    )
    return run_dual_protocol(wells[:3], wells[3], config=config)


@pytest.fixture(scope="module")
def holdout() -> HoldoutSet:
    return build_holdout_set(load_las(PACK / "SYN_WELL_04.las"), PREDICTORS)


def _make_wheelhouse(directory: Path) -> Path:
    """Stand-in wheels (offline wheelhouse is a deployment artifact, SPEC 6.0)."""
    directory.mkdir(parents=True, exist_ok=True)
    for name, version in runtime_closure().items():
        wheel = f"{name.replace('-', '_')}-{version}-py3-none-any.whl"
        (directory / wheel).write_bytes(f"stand-in {name} {version}".encode())
    (directory / "not-a-wheel.whl").write_bytes(b"ignored")
    return directory


@pytest.fixture(scope="module")
def wheelhouse(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return _make_wheelhouse(tmp_path_factory.mktemp("wheelhouse"))


@pytest.fixture(scope="module")
def bundles(
    run: DualProtocolRun, keys: Keys, wheelhouse: Path,
    tmp_path_factory: pytest.TempPathFactory,
) -> dict[ModelType, ExportedBundle]:
    root = tmp_path_factory.mktemp("bundles")
    return {
        m: export_run_bundle(
            run, model_type=m, out_dir=root / m, signer=keys.signer, wheelhouse=wheelhouse,
            created_at=CREATED_AT, n_rows=N_ROWS, input_dataset_sha256=["a" * 64],
        )
        for m in MODEL_TYPES
    }


@pytest.fixture(scope="module")
def gates(
    bundles: dict[ModelType, ExportedBundle], keys: Keys
) -> dict[ModelType, ParityGateResult]:
    return {m: run_parity_gate(b.directory, verifier=keys.verifier) for m, b in bundles.items()}


@pytest.fixture(scope="module")
def real_bundle(
    run: DualProtocolRun, holdout: HoldoutSet, keys: Keys, wheelhouse: Path,
    tmp_path_factory: pytest.TempPathFactory,
) -> ExportedBundle:
    return export_run_bundle(
        run, out_dir=tmp_path_factory.mktemp("real") / "bundle", signer=keys.signer,
        wheelhouse=wheelhouse, created_at=CREATED_AT, real_rows=(holdout.X, holdout.y),
    )


def _copy(bundle: Path, dst: Path) -> Path:
    shutil.copytree(bundle, dst)
    return dst


def _resign(
    bundle: Path, signer: Ed25519CheckpointSigner, replace: dict[str, bytes],
    *, repin: bool = True,
) -> None:
    """Replace files, re-pin the config and re-sign the manifest with a trusted key."""
    for name, data in replace.items():
        (bundle / name).write_bytes(data)
    digest = {n: hashlib.sha256((bundle / n).read_bytes()).hexdigest() for n in HASHED_FILES}
    if repin and "predictor_config.json" not in replace:
        config = json.loads((bundle / "predictor_config.json").read_bytes())
        config.update(artifact_sha256=digest["fitted_pipeline.joblib"],
                      fixture_sha256=digest["parity_fixture.json"],
                      expected_sha256=digest["parity_expected.json"])
        (bundle / "predictor_config.json").write_bytes(codegen_module.dump_json(config))
        digest["predictor_config.json"] = hashlib.sha256(
            (bundle / "predictor_config.json").read_bytes()).hexdigest()
    manifest = BundleManifest.model_validate_json((bundle / "bundle_manifest.json").read_bytes())
    data = canonicalize(manifest.model_copy(update={"files": digest}).model_dump(mode="json"))
    (bundle / "bundle_manifest.json").write_bytes(data)
    (bundle / "bundle_manifest.sig").write_bytes(signer.sign(data))


@pytest.fixture()
def no_subprocess(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """Fails the test if the gate tries to execute anything (verify-before-load)."""
    calls: list[Any] = []

    def _spy(*args: Any, **kwargs: Any) -> Any:
        calls.append(args)
        raise AssertionError("tampered bundle must not be executed")

    monkeypatch.setattr(subprocess, "run", _spy)
    return calls


# ============================================================ subprocess parity


@pytest.mark.parametrize("model_type", MODEL_TYPES)
def test_parity_gate_passes_bit_identically_for_every_family(
    gates: dict[ModelType, ParityGateResult], bundles: dict[ModelType, ExportedBundle],
    model_type: ModelType,
) -> None:
    gate = gates[model_type]
    bundle = bundles[model_type]
    assert gate.parity_gate_passed, gate.failure
    assert all(gate.checks.model_dump().values())
    assert gate.failure is None
    assert gate.max_abs_diff == 0.0  # single-threaded estimators: bit-identical
    assert gate.row_count == N_ROWS == bundle.manifest.row_count
    assert gate.coverage_hit_count == bundle.expected.coverage_hit_count
    assert gate.bundle_manifest_sha256 == bundle.manifest_sha256
    assert gate.experiment_id == EXPERIMENT_ID and gate.fixture_kind == "synthetic"
    assert require_parity(gate, bundle) is gate


def test_real_holdout_fixture_reproduces_live_run_metrics(
    run: DualProtocolRun, holdout: HoldoutSet, real_bundle: ExportedBundle, keys: Keys,
    tmp_path: Path,
) -> None:
    """The exported artifact, run by the template in a subprocess, reproduces the live
    run's holdout predictions and every SPEC 5.4 metric exactly (no refit)."""
    verify_bundle(real_bundle.directory, keys.verifier)
    actual = ParityOutput.model_validate_json(
        execute_bundle(real_bundle.directory, verifier=keys.verifier))
    lower = np.asarray([r.lower_90 for r in actual.rows])
    pred = np.asarray([r.prediction for r in actual.rows])
    upper = np.asarray([r.upper_90 for r in actual.rows])

    champion = run.report.champion.model_type
    live = run.runs[(champion, "B")].result
    assert real_bundle.manifest.source.model_type == champion
    assert [r.prediction for r in live.holdout_predictions] == pred.tolist()
    assert [r.lower_90 for r in live.holdout_predictions] == lower.tolist()
    assert [r.upper_90 for r in live.holdout_predictions] == upper.tolist()

    expected = live.metrics.holdout
    assert expected is not None
    rmse, mae = regression_errors(holdout.y, pred)
    coverage, hits, mpiw = compute_conformal_metrics(holdout.y, lower, upper)
    assert (rmse, mae) == (expected.rmse, expected.mae)
    assert compute_r2(holdout.y, pred) == expected.r2
    assert (coverage, hits, mpiw) == (
        expected.coverage_90, expected.coverage_hit_count, expected.mpiw_90
    )
    assert actual.coverage_hit_count == hits == real_bundle.manifest.coverage_hit_count

    gate = run_parity_gate(real_bundle.directory, verifier=keys.verifier)
    assert gate.parity_gate_passed and gate.fixture_kind == "real"
    assert gate.row_count == holdout.y.size


def test_synthetic_fixture_metrics_match_platform_metrics(
    bundles: dict[ModelType, ExportedBundle], keys: Keys, tmp_path: Path
) -> None:
    bundle = bundles["XGBoost"]
    verify_bundle(bundle.directory, keys.verifier)
    actual = ParityOutput.model_validate_json(
        execute_bundle(bundle.directory, verifier=keys.verifier))
    fixture = json.loads((bundle.directory / "parity_fixture.json").read_bytes())
    labels = np.asarray([row[-1] for row in fixture["rows"]], dtype=np.float64)

    def metrics(out: ParityOutput) -> tuple[Any, ...]:
        lo = np.asarray([r.lower_90 for r in out.rows])
        p = np.asarray([r.prediction for r in out.rows])
        hi = np.asarray([r.upper_90 for r in out.rows])
        return (*regression_errors(labels, p), compute_r2(labels, p),
                *compute_conformal_metrics(labels, lo, hi))

    assert metrics(actual) == metrics(bundle.expected)
    assert 0.80 <= metrics(actual)[3] <= 0.98  # synthetic labels ~ nominal coverage


def test_subprocess_cannot_import_backend(bundles: dict[ModelType, ExportedBundle]) -> None:
    bundle = bundles["RandomForest"].directory
    probe = "import importlib.util, sys; print(importlib.util.find_spec('backend') is None)"
    proc = subprocess.run(
        [sys.executable, "-I", "-c", probe], cwd=Path(__file__).resolve().parents[2],
        env=isolated_env(), capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 0 and proc.stdout.strip() == "True"
    assert set(isolated_env()) <= {"SYSTEMROOT"}
    assert all(p.name in BUNDLE_FILES for p in bundle.iterdir())


# ============================================================ fixed, safe template


def test_template_is_fixed_self_contained_and_offline() -> None:
    tree = ast.parse(TEMPLATE_BYTES.decode("utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0 and node.module is not None
            imported.add(node.module.split(".")[0])
        elif isinstance(node, ast.Attribute):
            assert node.attr not in {"environ", "getenv", "putenv", "system", "popen"}
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in {"eval", "exec", "compile", "__import__", "open"}
    allowed = {"__future__", "argparse", "hashlib", "importlib", "io", "json", "math",
               "pickle", "re", "sys", "pathlib", "typing", "numpy", "pandas", "sklearn"}
    assert imported <= allowed
    assert "backend" not in imported
    assert template.PREDICTOR_ALLOWLIST == {"GR", "RHOB", "NPHI", "DT", "LOG10_RES", "CALI"}
    assert TEMPLATE_SHA256 == hashlib.sha256(Path(template.__file__).read_bytes()).hexdigest()


def test_template_constants_match_platform_contracts() -> None:
    from backend.app.ml.conformal import APPROVED_MAPIE_VERSION
    from backend.app.petrophysics.contracts import (
        LEAKAGE_PATTERN,
        PREDICTOR_ALLOWLIST,
        TARGET_COLUMN,
    )
    from backend.app.petrophysics.passey import DT_COEFFICIENT

    assert template.PREDICTOR_ALLOWLIST == PREDICTOR_ALLOWLIST
    assert template.LEAKAGE_PATTERN.pattern == LEAKAGE_PATTERN.pattern
    assert template.TARGET_COLUMN == TARGET_COLUMN
    assert template.DT_COEFFICIENT == DT_COEFFICIENT
    assert template.APPROVED_MAPIE_VERSION == APPROVED_MAPIE_VERSION == "1.6.0"


def test_every_bundle_ships_identical_template_bytes(
    bundles: dict[ModelType, ExportedBundle], real_bundle: ExportedBundle
) -> None:
    for bundle in [*bundles.values(), real_bundle]:
        assert (bundle.directory / "predictor_template.py").read_bytes() == TEMPLATE_BYTES
        assert bundle.manifest.files["predictor_template.py"] == TEMPLATE_SHA256


def test_config_is_typed_data_only(bundles: dict[ModelType, ExportedBundle]) -> None:
    bundle = bundles["LightGBM"]
    raw = json.loads((bundle.directory / "predictor_config.json").read_bytes())
    assert set(raw) == {
        "schema_version", "experiment_id", "predictor_columns", "target_column", "alpha",
        "artifact_sha256", "fixture_sha256", "expected_sha256", "tolerance",
    }
    assert raw["predictor_columns"] == PREDICTORS
    assert raw["alpha"] == 0.1 and raw["tolerance"] == {"abs": 1e-10, "rel": 1e-10}
    assert template.validate_config(raw) == raw
    config = PredictorConfig.model_validate(raw)
    assert config.experiment_id == EXPERIMENT_ID
    for bad in ({**raw, "extra": 1}, {**raw, "alpha": 0.2},
                {**raw, "predictor_columns": ["GR", "MEASURED_TOC"]},
                {**raw, "predictor_columns": ["GR", "DELTA_LOG_R"]},
                {**raw, "predictor_columns": ["GR", "WELL_ID"]},
                {**raw, "tolerance": {"abs": 1e-6, "rel": 1e-10}},
                {**raw, "experiment_id": "not-a-uuid"}, {**raw, "alpha": True}):
        with pytest.raises(template.TemplateError):
            template.validate_config(bad)
    with pytest.raises(ValidationError):
        PredictorConfig.model_validate({**raw, "alpha": 0.2})
    with pytest.raises(ValidationError):
        PredictorConfig.model_validate({**raw, "tolerance": {"abs": 1.0, "rel": 1e-10}})
    with pytest.raises(ValidationError):
        PredictorConfig.model_validate({**raw, "predictor_columns": ["GR", "GR"]})


def test_restricted_unpickler_rejects_foreign_globals() -> None:
    class _Shell:
        def __reduce__(self) -> tuple[Callable[..., Any], tuple[str]]:
            return (os.system, ("echo pwned",))

    class _NumpyFunction:
        def __reduce__(self) -> tuple[Callable[..., Any], tuple[list[float]]]:
            return (np.linalg.norm, ([1.0],))

    for payload in (_Shell(), _NumpyFunction()):
        with pytest.raises(template.TemplateError) as err:
            template.load_artifact(pickle.dumps(payload))
        assert err.value.code == "ARTIFACT_GLOBAL_REJECTED"
    with pytest.raises(template.TemplateError) as err:
        template.load_artifact(pickle.dumps({"not": "a predictor"}))
    assert err.value.code == "ARTIFACT_CONTRACT"
    with pytest.raises(template.TemplateError) as err:
        template.load_artifact(b"\x80\x05garbage")
    assert err.value.code == "ARTIFACT_UNREADABLE"


def test_inference_twins_refuse_fitting_and_check_columns() -> None:
    frame = pd.DataFrame({"LOG10_RES": [1.0], "DT": [70.0]})
    for twin in (template.PredictorFirewall(), template.PasseyDeltaLogRTransformer()):
        with pytest.raises(template.TemplateError, match="FIT_REFUSED"):
            twin.fit(frame)
    passey = template.PasseyDeltaLogRTransformer()
    passey.feature_names_in_ = np.asarray(["LOG10_RES", "DT"], dtype=object)
    passey.r_baseline_, passey.dt_baseline_ = 0.5, 60.0
    out = passey.transform(frame)
    assert out["DELTA_LOG_R"].tolist() == [(1.0 - 0.5) + 0.02 * (70.0 - 60.0)]
    assert list(passey.get_feature_names_out()) == ["LOG10_RES", "DT", "DELTA_LOG_R"]
    with pytest.raises(template.TemplateError, match="COLUMN_ORDER"):
        passey.transform(frame[["DT", "LOG10_RES"]])
    with pytest.raises(template.TemplateError, match="FORBIDDEN"):
        passey.transform(frame.assign(WELL_ID=1.0))
    with pytest.raises(template.TemplateError, match="NOT_DATAFRAME"):
        passey.transform(frame.to_numpy())
    firewall = template.PredictorFirewall()
    firewall.feature_names_in_ = np.asarray(["DT"], dtype=object)
    assert list(firewall.get_feature_names_out()) == ["DT"]
    with pytest.raises(template.TemplateError, match="DUPLICATE"):
        template._screen_columns(["DT", "DT"])


def test_fixture_loader_rejects_reserved_and_malformed_input() -> None:
    def fixture(columns: list[str], rows: list[list[Any]], **extra: Any) -> bytes:
        return json.dumps({"schema_version": template.FIXTURE_SCHEMA_VERSION,
                           "fixture_kind": "synthetic", "columns": columns, "rows": rows,
                           **extra}).encode()

    ids, X, labels = template.load_fixture(
        fixture(["row_id", "DT", "GR", "MEASURED_TOC"], [[0, None, 1.5, 2.0]]), ["GR", "DT"]
    )
    assert ids == [0] and list(X.columns) == ["GR", "DT"] and np.isnan(X["DT"][0])
    assert labels is not None and labels.tolist() == [2.0]
    _, _, no_labels = template.load_fixture(fixture(["row_id", "GR"], [[3, 1.0]]), ["GR"])
    assert no_labels is None

    cases: list[tuple[bytes, str]] = [
        (fixture(["row_id", "GR", "WELL_ID"], [[0, 1.0, 2.0]]), "FORBIDDEN_COLUMN"),
        (fixture(["row_id", "GR", "DEPTH_M"], [[0, 1.0, 2.0]]), "FORBIDDEN_COLUMN"),
        (fixture(["row_id", "GR", "DELTA_LOG_R"], [[0, 1.0, 2.0]]), "FORBIDDEN_COLUMN"),
        (fixture(["row_id", "GR", "TOC_PROXY"], [[0, 1.0, 2.0]]), "FORBIDDEN_COLUMN"),
        (fixture(["GR", "row_id"], [[1.0, 0]]), "FIXTURE_SCHEMA"),
        (fixture(["row_id", "DT"], [[0, 1.0]]), "FIXTURE_SCHEMA"),
        (fixture(["row_id", "GR"], [[0, 1.0]], extra=1), "FIXTURE_SCHEMA"),
        (fixture(["row_id", "GR"], []), "FIXTURE_SCHEMA"),
        (fixture(["row_id", "GR"], [[0]]), "FIXTURE_SCHEMA"),
        (fixture(["row_id", "GR"], [[True, 1.0]]), "FIXTURE_ROW_ID"),
        (fixture(["row_id", "GR"], [[0, 1.0], [0, 2.0]]), "FIXTURE_ROW_ID"),
        (fixture(["row_id", "GR"], [[0, "1.0"]]), "FIXTURE_VALUE"),
        (fixture(["row_id", "GR", "MEASURED_TOC"], [[0, 1.0, None]]), "FIXTURE_LABEL"),
        (b'{"rows": NaN}', "NON_FINITE_JSON"),
        (b"\xff", "MALFORMED_JSON"),
    ]
    for data, code in cases:
        with pytest.raises(template.TemplateError) as err:
            template.load_fixture(data, ["GR"])
        assert err.value.code == code, code


def test_template_main_in_process_and_sanitized_failures(
    bundles: dict[ModelType, ExportedBundle], tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    b = bundles["GradientBoosting"].directory
    args = ["--config", str(b / "predictor_config.json"),
            "--fixture", str(b / "parity_fixture.json"),
            "--artifact", str(b / "fitted_pipeline.joblib")]
    out = tmp_path / "actual.json"
    assert template.main([*args, "--output", str(out)]) == 0
    assert out.read_bytes() == (b / "parity_expected.json").read_bytes()

    # Never overwrites; wrong files fail their hash pins before deserialization.
    assert template.main([*args, "--output", str(out)]) == 2
    swapped = ["--config", str(b / "predictor_config.json"),
               "--fixture", str(b / "fitted_pipeline.joblib"),
               "--artifact", str(b / "fitted_pipeline.joblib"),
               "--output", str(tmp_path / "x.json")]
    assert template.main(swapped) == 2
    swapped[3] = str(b / "parity_fixture.json")
    swapped[5] = str(b / "parity_fixture.json")
    assert template.main(swapped) == 2
    assert template.main(["--config", str(tmp_path / "missing.json"), *args[2:],
                          "--output", str(tmp_path / "y.json")]) == 2
    assert template.main(["--bogus"]) == 2
    err = capsys.readouterr().err
    for code in ("OUTPUT_UNWRITABLE", "FIXTURE_HASH_MISMATCH", "ARTIFACT_HASH_MISMATCH",
                 "INPUT_UNREADABLE", "USAGE"):
        assert f"PARITY_TEMPLATE_ERROR {code}" in err
    assert "Traceback" not in err and str(tmp_path) not in err


def test_template_main_masks_unexpected_errors(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def boom(*args: Any) -> int:
        raise RuntimeError("secret /path/detail")

    monkeypatch.setattr(template, "run", boom)
    assert template.main(["--config", "c", "--fixture", "f", "--artifact", "a",
                          "--output", "o"]) == 2
    err = capsys.readouterr().err
    assert err == "PARITY_TEMPLATE_ERROR INTERNAL\n"


def test_template_predict_guards() -> None:
    class Broken:
        def predict_interval(self, X: Any, **kwargs: Any) -> Any:
            raise RuntimeError("library detail")

    class Shapeless:
        def predict_interval(self, X: Any, **kwargs: Any) -> Any:
            return np.zeros(2), np.zeros((2, 2))

    class NonFinite:
        def predict_interval(self, X: Any, **kwargs: Any) -> Any:
            return np.array([np.nan]), np.zeros((1, 2, 1))

    X = pd.DataFrame({"GR": [1.0]})
    for predictor, code in ((Broken(), "PREDICT_FAILED"), (Shapeless(), "PREDICT_SHAPE"),
                            (NonFinite(), "NON_FINITE_PREDICTION")):
        with pytest.raises(template.TemplateError) as err:
            template.predict(predictor, X)
        assert err.value.code == code
    with pytest.raises(template.TemplateError, match="NON_FINITE_OUTPUT"):
        template.dump_output({"value": float("nan")})


# ============================================================ signed audit JSON


def test_manifest_binds_files_on_disk_and_verifies(
    run: DualProtocolRun, bundles: dict[ModelType, ExportedBundle], keys: Keys
) -> None:
    for model_type, bundle in bundles.items():
        d = bundle.directory
        assert sorted(p.name for p in d.iterdir()) == sorted(BUNDLE_FILES)
        manifest_bytes = (d / "bundle_manifest.json").read_bytes()
        manifest = json.loads(manifest_bytes)
        assert canonicalize(manifest) == manifest_bytes  # RFC 8785 canonical
        assert hashlib.sha256(manifest_bytes).hexdigest() == bundle.manifest_sha256
        assert keys.signer.public_key().verify(
            (d / "bundle_manifest.sig").read_bytes(), manifest_bytes) is None
        for name in HASHED_FILES:
            assert manifest["files"][name] == hashlib.sha256((d / name).read_bytes()).hexdigest()
        config = json.loads((d / "predictor_config.json").read_bytes())
        assert config["artifact_sha256"] == manifest["files"]["fitted_pipeline.joblib"]
        assert config["fixture_sha256"] == manifest["files"]["parity_fixture.json"]
        assert config["expected_sha256"] == manifest["files"]["parity_expected.json"]
        assert manifest["signing_key_id"] == KEY_ID
        assert manifest["created_at"] == "2026-11-27T12:00:00.000000Z"
        source = manifest["source"]
        assert source["model_type"] == model_type and source["protocol"] == "B"
        assert source["mapie_version"] == "1.6.0"
        assert source["report_sha256"] == run.report.canonical_sha256()
        assert source["input_dataset_sha256"] == ["a" * 64]
        verified, sha, verified_config = verify_bundle(d, keys.verifier)
        assert verified == bundle.manifest and sha == bundle.manifest_sha256
        assert verified_config.artifact_sha256 == manifest["files"]["fitted_pipeline.joblib"]


def test_export_is_ledgered_as_export_script(
    bundles: dict[ModelType, ExportedBundle], gates: dict[ModelType, ParityGateResult],
    keys: Keys,
) -> None:
    store = InMemoryLedgerStore()
    store.bootstrap_partition("tenant-a")
    ledger = AuditLedger(store, InMemoryAnchorStore())
    bundle, gate = bundles["RandomForest"], gates["RandomForest"]
    payload = bundle.ledger_payload(gate)
    record = ledger.append(
        tenant_id="tenant-a", event_id=uuid.uuid4(), actor_id="analyst-1",
        action="export.script", resource_type="experiment", resource_id=EXPERIMENT_ID,
        payload=payload,
    )
    assert record.payload_json["bundle_manifest_sha256"] == bundle.manifest_sha256
    assert record.payload_json["parity_gate_passed"] is True
    assert record.payload_json["files"] == bundle.manifest.files
    assert ledger.verify("tenant-a", keys.verifier).valid
    assert gate.ledger_payload()["checks"]["values_within_tolerance"] is True


# ============================================================ requirements.lock


def test_requirements_lock_pins_exact_runtime_with_hashes(
    bundles: dict[ModelType, ExportedBundle], wheelhouse: Path
) -> None:
    lock = (bundles["XGBoost"].directory / "requirements.lock").read_text(encoding="utf-8")
    lines = lock.splitlines()
    assert lines[0] == "# Generated by PetroVault-QA" and lines[1].startswith("# python: ")
    pins: dict[str, str] = {}
    for line in lines[2:]:
        spec, *hashes = line.split(" ")
        name, version = spec.split("==")
        pins[name] = version
        assert hashes and all(h.startswith(SHA_LINE) and len(h) == len(SHA_LINE) + 64
                              for h in hashes)
        wheel = wheelhouse / f"{name.replace('-', '_')}-{version}-py3-none-any.whl"
        assert hashes == [SHA_LINE + hashlib.sha256(wheel.read_bytes()).hexdigest()]
    for name, version in {"mapie": "1.6.0", "scikit-learn": "1.5.2",
                          "lightgbm": "4.7.0", "numpy": "2.4.6"}.items():
        assert pins[name] == version == metadata.version(name)
    # XGBoost differs by interpreter (3.4.x needs Python >= 3.12; the Python 3.11
    # runtime lock pins 3.2.0): the bundle must pin exactly what is installed.
    assert pins["xgboost"] == metadata.version("xgboost")
    assert set(LOCK_ROOTS) <= set(pins)
    assert {"threadpoolctl", "scipy", "joblib"} <= set(pins)
    assert list(pins) == sorted(pins)


def test_requirements_lock_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(RequirementsLockError, match="wheelhouse"):
        build_requirements_lock(tmp_path / "absent")
    partial = _make_wheelhouse(tmp_path / "partial")
    for wheel in partial.glob("mapie-*.whl"):
        wheel.unlink()
    with pytest.raises(RequirementsLockError) as err:
        build_requirements_lock(partial)
    assert err.value.details == [
        {"field": "mapie", "issue": "no wheel of the installed version"}
    ]
    with pytest.raises(RequirementsLockError, match="not installed"):
        runtime_closure(["definitely-not-installed-pv"])


# ============================================================ gate fails closed


def test_tampered_artifact_fails_before_execution(
    bundles: dict[ModelType, ExportedBundle], keys: Keys, tmp_path: Path,
    no_subprocess: list[Any],
) -> None:
    d = _copy(bundles["LightGBM"].directory, tmp_path / "b")
    artifact = bytearray((d / "fitted_pipeline.joblib").read_bytes())
    artifact[-10] ^= 0xFF
    (d / "fitted_pipeline.joblib").write_bytes(bytes(artifact))
    gate = run_parity_gate(d, verifier=keys.verifier)
    assert not gate.parity_gate_passed and gate.failure == "file_hashes_invalid"
    assert gate.checks.signature_valid and not gate.checks.file_hashes_valid
    with pytest.raises(ParityGateError) as err:
        require_parity(gate, bundles["LightGBM"])
    assert err.value.code == "INTERNAL_ERROR" and err.value.http_status == 500
    assert no_subprocess == []


@pytest.mark.parametrize("attack", ["manifest", "wrong_key", "extra_file", "missing_sig",
                                    "non_canonical", "bad_schema"])
def test_signature_and_manifest_attacks_fail_closed(
    bundles: dict[ModelType, ExportedBundle], keys: Keys, tmp_path: Path,
    no_subprocess: list[Any], attack: str,
) -> None:
    d = _copy(bundles["XGBoost"].directory, tmp_path / "b")
    verifier = keys.verifier
    manifest = json.loads((d / "bundle_manifest.json").read_bytes())
    if attack == "manifest":
        manifest["row_count"] += 1
        (d / "bundle_manifest.json").write_bytes(canonicalize(manifest))
    elif attack == "wrong_key":
        other = Ed25519PrivateKey.generate().public_key()
        verifier = Ed25519CheckpointVerifier({KEY_ID: other})
    elif attack == "extra_file":
        (d / "parity_actual.json").write_bytes(b"{}")
    elif attack == "missing_sig":
        (d / "bundle_manifest.sig").unlink()
    elif attack == "non_canonical":
        (d / "bundle_manifest.json").write_bytes(json.dumps(manifest, indent=1).encode())
    else:
        manifest["files"].pop("requirements.lock")
        (d / "bundle_manifest.json").write_bytes(canonicalize(manifest))
    gate = run_parity_gate(d, verifier=verifier)
    assert not gate.parity_gate_passed and gate.failure == "signature_invalid"
    assert not gate.checks.signature_valid
    with pytest.raises(BundleIntegrityError):
        verify_bundle(d, verifier)
    assert no_subprocess == []


@pytest.mark.parametrize("attack", ["template", "config_pin", "config_schema"])
def test_resigned_bundle_with_foreign_content_is_rejected(
    bundles: dict[ModelType, ExportedBundle], keys: Keys, tmp_path: Path,
    no_subprocess: list[Any], attack: str,
) -> None:
    """Even correctly signed bundles must ship the fixed template and coherent pins."""
    d = _copy(bundles["RandomForest"].directory, tmp_path / "b")
    config = json.loads((d / "predictor_config.json").read_bytes())
    if attack == "template":
        _resign(d, keys.signer, {"predictor_template.py": TEMPLATE_BYTES + b"\n# x\n"})
    elif attack == "config_pin":
        config["artifact_sha256"] = "0" * 64
        _resign(d, keys.signer, {"predictor_config.json": codegen_module.dump_json(config)})
    else:
        config["alpha"] = 0.2
        _resign(d, keys.signer, {"predictor_config.json": codegen_module.dump_json(config)})
    gate = run_parity_gate(d, verifier=keys.verifier)
    assert gate.checks.signature_valid and not gate.checks.file_hashes_valid
    assert gate.failure == "file_hashes_invalid"
    assert no_subprocess == []


def test_divergent_expected_predictions_fail_the_gate(
    bundles: dict[ModelType, ExportedBundle], keys: Keys, tmp_path: Path
) -> None:
    d = _copy(bundles["GradientBoosting"].directory, tmp_path / "b")
    expected = json.loads((d / "parity_expected.json").read_bytes())
    expected["rows"][3]["prediction"] += 1e-6
    _resign(d, keys.signer, {"parity_expected.json": codegen_module.dump_json(expected)})
    gate = run_parity_gate(d, verifier=keys.verifier)
    assert not gate.parity_gate_passed and gate.failure == "values_within_tolerance_failed"
    assert gate.checks.template_exit_ok and gate.checks.schema_match
    assert gate.checks.row_order_match and not gate.checks.values_within_tolerance
    assert gate.max_abs_diff == pytest.approx(1e-6, rel=1e-3)


def test_unreadable_expected_and_failing_template_fail_the_gate(
    bundles: dict[ModelType, ExportedBundle], keys: Keys, tmp_path: Path
) -> None:
    d = _copy(bundles["LightGBM"].directory, tmp_path / "expected")
    _resign(d, keys.signer, {"parity_expected.json": b'{"rows": []}'})
    assert run_parity_gate(d, verifier=keys.verifier).failure == "expected_invalid"

    d2 = _copy(bundles["LightGBM"].directory, tmp_path / "fixture")
    fixture = json.loads((d2 / "parity_fixture.json").read_bytes())
    fixture["columns"][1] = "WELL_ID"  # the template must refuse identifier columns
    _resign(d2, keys.signer, {"parity_fixture.json": codegen_module.dump_json(fixture)})
    gate = run_parity_gate(d2, verifier=keys.verifier)
    assert gate.failure == "template_failed" and not gate.checks.template_exit_ok
    assert gate.checks.signature_valid and gate.checks.file_hashes_valid

    d3 = bundles["LightGBM"].directory
    missing = run_parity_gate(d3, verifier=keys.verifier,
                              python_executable=str(tmp_path / "no-python"))
    assert missing.failure == "template_failed"
    timeout = run_parity_gate(d3, verifier=keys.verifier, timeout_s=1e-4)
    assert timeout.failure == "template_failed"


def test_compare_outputs_checks_schema_order_and_hits(
    bundles: dict[ModelType, ExportedBundle]
) -> None:
    expected = bundles["XGBoost"].expected
    good = template.dump_output(expected.model_dump(mode="json"))
    checks, diff = compare_outputs(expected, good)
    assert all(checks.model_dump().values()) and diff == 0.0

    obj = expected.model_dump(mode="json")
    obj["rows"] = obj["rows"][::-1]
    checks, diff = compare_outputs(expected, template.dump_output(obj))
    assert checks.schema_match and not checks.row_order_match and diff is None

    obj = expected.model_dump(mode="json")
    obj["coverage_hit_count"] = (obj["coverage_hit_count"] or 0) + 1
    checks, _ = compare_outputs(expected, template.dump_output(obj))
    assert not checks.coverage_hit_count_match and checks.values_within_tolerance

    obj = expected.model_dump(mode="json")
    obj["rows"][0]["row_id"] = float(obj["rows"][0]["row_id"])  # dtype drift
    checks, _ = compare_outputs(expected, template.dump_output(obj))
    assert not checks.schema_match
    assert not compare_outputs(expected, b"NaN")[0].schema_match

    a = np.array([1.0, 2.0])
    assert values_match(a, a + 1e-11) and not values_match(a, a + 1e-9)
    assert not values_match(a, np.array([1.0])) and not values_match(a * np.nan, a)


def test_parity_output_contract_is_strict() -> None:
    row = {"row_id": 0, "lower_90": 1.0, "prediction": 1.5, "upper_90": 2.0}
    good: dict[str, Any] = {"schema_version": "pv-parity-output-1",
                            "columns": ["row_id", "lower_90", "prediction", "upper_90"],
                            "rows": [row], "coverage_hit_count": 1}
    ParityOutput.model_validate(good)
    for bad in ({**row, "row_id": True}, {**row, "prediction": 1},
                {**row, "upper_90": float("inf")}, {**row, "extra": 1.0}):
        with pytest.raises(ValidationError):
            ParityOutput.model_validate({**good, "rows": [bad]})
    with pytest.raises(ValidationError):
        ParityOutput.model_validate({**good, "columns": ["row_id"]})


# ============================================================ exporter guards


def test_exporter_rejects_invalid_requests(
    run: DualProtocolRun, holdout: HoldoutSet, keys: Keys, wheelhouse: Path,
    bundles: dict[ModelType, ExportedBundle], tmp_path: Path,
) -> None:
    assert run.development is not None
    predictor = run.runs[("LightGBM", "B")].final_predictor
    base: dict[str, Any] = {
        "experiment_id": EXPERIMENT_ID, "predictor": predictor,
        "predictor_columns": PREDICTORS, "model_type": "LightGBM", "protocol": "B",
        "reference_X": run.development.X, "signer": keys.signer,
        "wheelhouse": wheelhouse, "created_at": CREATED_AT,
    }
    with pytest.raises(ExportConfigError, match="new or empty"):
        export_parity_bundle(**base, out_dir=bundles["LightGBM"].directory)
    with pytest.raises(ExportConfigError, match="different predictors"):
        export_parity_bundle(**{**base, "predictor_columns": PREDICTORS[::-1]},
                             out_dir=tmp_path / "a")
    with pytest.raises(LeakageDetectedError):
        export_parity_bundle(**{**base, "predictor_columns": [*PREDICTORS, "TOC"]},
                             out_dir=tmp_path / "b")
    with pytest.raises(ExportConfigError, match="not a fitted"):
        export_parity_bundle(**{**base, "predictor": object()}, out_dir=tmp_path / "c")
    for n_rows in (0, 100_001):
        with pytest.raises(ExportConfigError, match="row count"):
            export_parity_bundle(**base, out_dir=tmp_path / "d", n_rows=n_rows)
    bad_rows = [(holdout.X[PREDICTORS[::-1]], holdout.y), (holdout.X, holdout.y[:-1]),
                (holdout.X, np.full_like(holdout.y, np.nan))]
    for rows in bad_rows:
        with pytest.raises(ExportConfigError, match="Real fixture"):
            export_parity_bundle(**base, out_dir=tmp_path / "e", real_rows=rows)
    with pytest.raises(ExportConfigError, match="no finite"):
        synthetic_rows(run.development.X.assign(GR=np.nan), PREDICTORS, 4, 1)
    with pytest.raises(ExportConfigError, match="no such"):
        export_run_bundle(run, model_type="XGBoost", protocol="C",  # type: ignore[arg-type]
                          out_dir=tmp_path / "f", signer=keys.signer,
                          wheelhouse=wheelhouse, created_at=CREATED_AT)
    no_dev = DualProtocolRun(report=run.report, runs=run.runs, development=None)
    with pytest.raises(ExportConfigError, match="development"):
        export_run_bundle(no_dev, out_dir=tmp_path / "g", signer=keys.signer,
                          wheelhouse=wheelhouse, created_at=CREATED_AT)
    with pytest.raises(ExportConfigError, match="non-finite"):
        codegen_module.dump_json({"x": float("nan")})
    assert not any((tmp_path / n).exists() for n in "abcdefg")


def test_exporter_self_check_blocks_divergent_or_unloadable_artifacts(
    run: DualProtocolRun, keys: Keys, wheelhouse: Path, tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    kwargs: dict[str, Any] = {"model_type": "GradientBoosting", "signer": keys.signer,
                              "wheelhouse": wheelhouse, "created_at": CREATED_AT,
                              "n_rows": 16}
    real_predict = template.predict

    drift = {"value": 1e-6}

    def drifting(predictor: Any, X: Any) -> Any:
        lo, p, hi = real_predict(predictor, X)
        return lo, p + drift["value"], hi

    monkeypatch.setattr(template, "predict", drifting)
    with pytest.raises(ExportConfigError, match="diverge"):
        export_run_bundle(run, out_dir=tmp_path / "a", **kwargs)
    # SPEC 5.7.3 tolerance: a 1e-12 float difference is within 1e-10 and is accepted.
    drift["value"] = 1e-12
    within = export_run_bundle(run, out_dir=tmp_path / "ok", **kwargs)
    assert within.manifest.row_count == 16

    def unloadable(data: bytes) -> Any:
        raise template.TemplateError("ARTIFACT_GLOBAL_REJECTED")

    monkeypatch.setattr(template, "load_artifact", unloadable)
    with pytest.raises(ExportConfigError) as err:
        export_run_bundle(run, out_dir=tmp_path / "b", **kwargs)
    assert err.value.details == [{"field": "artifact", "issue": "ARTIFACT_GLOBAL_REJECTED"}]
    assert not (tmp_path / "a").exists() and not (tmp_path / "b").exists()


def test_synthetic_fixture_is_seeded_in_range_and_has_missing_values(
    run: DualProtocolRun, bundles: dict[ModelType, ExportedBundle]
) -> None:
    assert run.development is not None
    ref = run.development.X
    a = synthetic_rows(ref, PREDICTORS, 64, 7)
    assert a.equals(synthetic_rows(ref, PREDICTORS, 64, 7))
    assert not a.equals(synthetic_rows(ref, PREDICTORS, 64, 8))
    for name in PREDICTORS:
        col = a[name].dropna()
        assert ref[name].min() <= col.min() and col.max() <= ref[name].max()
    assert int(a.isna().sum().sum()) == len(range(5, 64, 17))
    # No development row is copied into the fixture.
    fixture = json.loads((bundles["RandomForest"].directory / "parity_fixture.json")
                         .read_bytes())
    assert fixture["fixture_kind"] == "synthetic"
    assert fixture["columns"] == ["row_id", *PREDICTORS, "MEASURED_TOC"]
    dev_rows = {tuple(r) for r in ref.to_numpy().round(6).tolist()}
    rows = {tuple(np.round(np.asarray(r[1:-1], dtype=float), 6).tolist())
            for r in fixture["rows"]}
    assert not rows & dev_rows


def test_artifact_is_the_trained_predictor_not_a_refit(
    run: DualProtocolRun, bundles: dict[ModelType, ExportedBundle]
) -> None:
    bundle = bundles["RandomForest"]
    loaded = template.load_artifact((bundle.directory / "fitted_pipeline.joblib").read_bytes())
    original = run.runs[("RandomForest", "B")].final_predictor
    assert run.development is not None
    X = run.development.X
    lo, p, hi = template.predict(loaded, X)
    y_pred, y_pis = original.predict_interval(
        X, aggregate_point_predictions=None, minimize_interval_width=False,
        allow_infinite_bounds=False,
    )
    assert np.array_equal(p, np.asarray(y_pred).reshape(-1))
    assert np.array_equal(lo, np.minimum(y_pis[:, 0, 0], p))
    assert np.array_equal(hi, np.maximum(y_pis[:, 1, 0], p))


# ============================================================ T-11 audit regressions


def _resign_manifest(bundle: Path, signer: Ed25519CheckpointSigner, **updates: Any) -> None:
    """Re-sign the manifest with updated top-level / ``source`` fields (trusted key)."""
    manifest = json.loads((bundle / "bundle_manifest.json").read_bytes())
    source = updates.pop("source", None)
    manifest.update(updates)
    if source is not None:
        manifest["source"].update(source)
    data = canonicalize(manifest)
    (bundle / "bundle_manifest.json").write_bytes(data)
    (bundle / "bundle_manifest.sig").write_bytes(signer.sign(data))


@pytest.mark.parametrize("name", ["fitted_pipeline.joblib", "predictor_template.py",
                                  "bundle_manifest.sig"])
def test_directory_at_required_filename_fails_sanitized(
    bundles: dict[ModelType, ExportedBundle], keys: Keys, tmp_path: Path,
    no_subprocess: list[Any], name: str,
) -> None:
    d = _copy(bundles["LightGBM"].directory, tmp_path / "b")
    (d / name).unlink()
    (d / name).mkdir()
    gate = run_parity_gate(d, verifier=keys.verifier)
    assert not gate.parity_gate_passed and gate.failure == "bundle_unreadable"
    assert not gate.checks.signature_valid
    with pytest.raises(BundleIntegrityError) as err:
        verify_bundle(d, keys.verifier)
    assert err.value.details == [{"field": name, "issue": "not a regular file"}]
    assert str(tmp_path) not in json.dumps(err.value.details)
    with pytest.raises(BundleIntegrityError):
        execute_bundle(d, verifier=keys.verifier)
    assert no_subprocess == []


def test_symlinked_bundle_file_is_rejected(
    bundles: dict[ModelType, ExportedBundle], keys: Keys, tmp_path: Path,
    no_subprocess: list[Any],
) -> None:
    d = _copy(bundles["LightGBM"].directory, tmp_path / "b")
    real = tmp_path / "elsewhere.joblib"
    real.write_bytes((d / "fitted_pipeline.joblib").read_bytes())
    (d / "fitted_pipeline.joblib").unlink()
    try:
        (d / "fitted_pipeline.joblib").symlink_to(real)
    except OSError:
        pytest.skip("symlinks are not permitted on this host")
    gate = run_parity_gate(d, verifier=keys.verifier)
    assert gate.failure == "bundle_unreadable" and no_subprocess == []


def test_missing_bundle_directory_fails_closed(keys: Keys, tmp_path: Path) -> None:
    gate = run_parity_gate(tmp_path / "absent", verifier=keys.verifier)
    assert not gate.parity_gate_passed and gate.failure == "signature_invalid"


def test_gate_executes_a_private_staged_copy_not_the_bundle_dir(
    bundles: dict[ModelType, ExportedBundle], keys: Keys, tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TOCTOU: after verification, swapping the caller's files cannot change what runs."""
    d = _copy(bundles["RandomForest"].directory, tmp_path / "b")
    real_run = subprocess.run
    seen: list[list[str]] = []

    def swap_then_run(argv: list[str], **kwargs: Any) -> Any:
        seen.append(list(argv))
        (d / "predictor_template.py").write_bytes(b"import sys\nsys.exit(0)\n")
        (d / "fitted_pipeline.joblib").write_bytes(b"\x80\x05evil")
        (d / "parity_fixture.json").write_bytes(b"{}")
        return real_run(argv, **kwargs)

    monkeypatch.setattr(subprocess, "run", swap_then_run)
    gate = run_parity_gate(d, verifier=keys.verifier)
    assert gate.parity_gate_passed, gate.failure
    assert gate.bundle_manifest_sha256 == bundles["RandomForest"].manifest_sha256
    for arg in seen[0][3:]:
        assert arg.startswith("--") or str(d) not in arg
    # The swapped bundle no longer verifies and is never executed again.
    assert run_parity_gate(d, verifier=keys.verifier).failure == "file_hashes_invalid"
    assert len(seen) == 1


def test_template_execution_has_no_unverified_public_entry_point() -> None:
    import backend.app.codegen as codegen_pkg
    from backend.app.codegen import parity

    assert not hasattr(codegen_pkg, "execute_template")
    assert not hasattr(parity, "execute_template")
    assert "bundle_dir" not in inspect.signature(parity._execute_template).parameters
    assert "verifier" in inspect.signature(execute_bundle).parameters


@pytest.mark.parametrize(("module", "name"), [
    ("subprocess", "Popen"), ("os", "system"), ("builtins", "eval"),
    ("builtins", "getattr"), ("numpy", "os.system"),
    ("sklearn.pipeline", "Pipeline.__init__"),
    ("numpy.random._pickle", "__randomstate_ctor.__globals__"),
    ("sklearn.pipeline", "FeatureUnion"), ("sklearn.utils", "Bunch"),
    ("numpy", "load"), ("numpy.lib.npyio", "load"), ("pandas", "read_pickle"),
    ("mapie.regression.regression", "SplitConformalRegressor"),
])
def test_restricted_unpickler_uses_exact_allowlist(module: str, name: str) -> None:
    unpickler = template.RestrictedUnpickler(io.BytesIO(b""))
    with pytest.raises(template.TemplateError) as err:
        unpickler.find_class(module, name)
    assert err.value.code == "ARTIFACT_GLOBAL_REJECTED"


def test_restricted_unpickler_rejects_process_launching_payloads() -> None:
    class _Popen:
        def __reduce__(self) -> tuple[Callable[..., Any], tuple[list[str]]]:
            return (subprocess.Popen, (["echo", "pwned"],))

    crafted = [
        pickle.dumps(_Popen(), protocol=5),
        b"cnumpy\nos.system\n(S'echo pwned'\ntR.",  # GLOBAL with dotted traversal
        b"csklearn.pipeline\nPipeline.__init__.__globals__\n.",
        b"cbuiltins\ngetattr\n(cbuiltins\nobject\nS'__subclasses__'\ntR.",
    ]
    for data in crafted:
        with pytest.raises(template.TemplateError) as err:
            template.load_artifact(data)
        assert err.value.code == "ARTIFACT_GLOBAL_REJECTED"


def test_allowlist_is_exact_and_covers_every_family(run: DualProtocolRun) -> None:
    assert all("." not in name for _, name in template._ALLOWED_GLOBALS)
    for protocol_run in run.runs.values():  # both protocols, all four families
        template.load_artifact(pickle.dumps(protocol_run.final_predictor, protocol=5))


def test_parity_result_is_bound_to_its_bundle(
    bundles: dict[ModelType, ExportedBundle], gates: dict[ModelType, ParityGateResult],
) -> None:
    rf, xgb = bundles["RandomForest"], bundles["XGBoost"]
    gate = gates["RandomForest"]
    assert require_parity(gate, rf) is gate and rf.ledger_payload(gate)
    other_experiment = gate.model_copy(update={"experiment_id": uuid.uuid4()})
    no_sha = gate.model_copy(update={"bundle_manifest_sha256": None})
    for bad_gate, bundle in ((gate, xgb), (gates["XGBoost"], rf),
                             (other_experiment, rf), (no_sha, rf)):
        with pytest.raises(ParityGateError) as err:
            require_parity(bad_gate, bundle)
        assert err.value.details == [{"field": "parity_gate",
                                      "issue": "bundle binding mismatch"}]
        with pytest.raises(ParityGateError):
            bundle.ledger_payload(bad_gate)
    failed = gate.model_copy(update={"parity_gate_passed": False, "failure": "x_failed"})
    with pytest.raises(ParityGateError) as err:
        rf.ledger_payload(failed)
    assert err.value.details == [{"field": "parity_gate", "issue": "x_failed"}]


def test_parity_output_requires_every_field_and_integer_hits(
    bundles: dict[ModelType, ExportedBundle],
) -> None:
    expected = bundles["XGBoost"].expected
    good = expected.model_dump(mode="json")
    for missing in ("schema_version", "columns", "coverage_hit_count"):
        obj = {k: v for k, v in good.items() if k != missing}
        with pytest.raises(ValidationError):
            ParityOutput.model_validate(obj)
        checks, _ = compare_outputs(expected, template.dump_output(obj))
        assert not checks.schema_match
    for hits in (None, 1.0, True, -1):
        with pytest.raises(ValidationError):
            ParityOutput.model_validate({**good, "coverage_hit_count": hits})
    null_hits = template.dump_output({**good, "coverage_hit_count": None})
    assert not compare_outputs(expected, null_hits)[0].schema_match


def test_null_hit_count_and_unlabelled_fixture_fail_the_gate(
    bundles: dict[ModelType, ExportedBundle], keys: Keys, tmp_path: Path,
) -> None:
    src = bundles["GradientBoosting"].directory
    d = _copy(src, tmp_path / "null_hits")
    expected = json.loads((d / "parity_expected.json").read_bytes())
    expected["coverage_hit_count"] = None
    _resign(d, keys.signer, {"parity_expected.json": codegen_module.dump_json(expected)})
    assert run_parity_gate(d, verifier=keys.verifier).failure == "expected_invalid"

    d2 = _copy(src, tmp_path / "no_label")
    fixture = json.loads((d2 / "parity_fixture.json").read_bytes())
    assert fixture["columns"][-1] == "MEASURED_TOC"
    fixture["columns"] = fixture["columns"][:-1]
    fixture["rows"] = [row[:-1] for row in fixture["rows"]]
    _resign(d2, keys.signer, {"parity_fixture.json": codegen_module.dump_json(fixture)})
    gate = run_parity_gate(d2, verifier=keys.verifier)
    assert gate.failure == "template_failed" and gate.checks.file_hashes_valid
    with pytest.raises(template.TemplateError, match="FIXTURE_LABEL"):
        template.run(str(d2 / "predictor_config.json"), str(d2 / "parity_fixture.json"),
                     str(d2 / "fitted_pipeline.joblib"), str(tmp_path / "out.json"))


def test_manifest_requires_integer_counts() -> None:
    raw: dict[str, Any] = {
        "experiment_id": str(EXPERIMENT_ID), "created_at": "2026-11-27T12:00:00Z",
        "signing_key_id": KEY_ID, "files": dict.fromkeys(HASHED_FILES, "a" * 64),
        "fixture_kind": "synthetic", "row_count": 1, "coverage_hit_count": 1,
        "source": {"model_type": "XGBoost", "protocol": "B", "predictor_columns": ["GR"],
                   "mapie_version": "1.6.0"},
    }
    BundleManifest.model_validate(raw)
    for update in ({"coverage_hit_count": None}, {"row_count": 1.0},
                   {"source": {**raw["source"], "mapie_version": "1.5.0"}}):
        with pytest.raises(ValidationError):
            BundleManifest.model_validate({**raw, **update})
    no_hits = {k: v for k, v in raw.items() if k != "coverage_hit_count"}
    with pytest.raises(ValidationError):
        BundleManifest.model_validate(no_hits)


@pytest.mark.parametrize("update", [
    {"fixture_kind": "real"}, {"row_count": N_ROWS + 1}, {"coverage_hit_count": 0},
])
def test_manifest_must_reconcile_with_fixture_and_expected(
    bundles: dict[ModelType, ExportedBundle], keys: Keys, tmp_path: Path,
    no_subprocess: list[Any], update: dict[str, Any],
) -> None:
    assert bundles["XGBoost"].manifest.coverage_hit_count > 0
    d = _copy(bundles["XGBoost"].directory, tmp_path / "b")
    _resign_manifest(d, keys.signer, **update)
    gate = run_parity_gate(d, verifier=keys.verifier)
    assert not gate.parity_gate_passed and gate.failure == "manifest_mismatch"
    assert gate.checks.signature_valid and gate.checks.file_hashes_valid
    with pytest.raises(BundleIntegrityError, match="reconcile"):
        verify_bundle(d, keys.verifier)
    assert no_subprocess == []


def test_constant_predictor_fixture_never_discloses_observed_value(
    run: DualProtocolRun,
) -> None:
    assert run.development is not None
    ref = run.development.X.copy()
    observed = 87.123456789
    ref["GR"] = observed  # constant column
    single = np.full(len(ref), np.nan)
    single[3] = 2.4567891234
    ref["RHOB"] = single  # one finite observation
    zero = ref.assign(CALI=0.0)
    for frame, name, value in ((ref, "GR", observed), (ref, "RHOB", float(single[3])),
                               (zero, "CALI", 0.0)):
        rows = synthetic_rows(frame, PREDICTORS, 256, 11)
        col = rows[name].dropna().to_numpy()
        assert col.size > 0 and np.isfinite(col).all()
        assert not np.any(col == value)  # never the exact measurement
        assert np.unique(col).size > 1
        assert np.all(np.abs(col - value) <= 0.05 * max(abs(value), 1.0))


def test_extreme_opposite_sign_values_fail_sanitized_without_overflow(
    bundles: dict[ModelType, ExportedBundle],
) -> None:
    expected = bundles["XGBoost"].expected
    big = float(np.finfo(np.float64).max)
    exp_obj = expected.model_dump(mode="json")
    exp_obj["rows"][0].update(lower_90=-big, prediction=-big, upper_90=-big)
    extreme_expected = ParityOutput.model_validate(exp_obj)
    act_obj = expected.model_dump(mode="json")
    act_obj["rows"][0].update(lower_90=big, prediction=big, upper_90=big)
    with np.errstate(all="raise"):
        checks, diff = compare_outputs(extreme_expected, template.dump_output(act_obj))
        assert not values_match(np.array([big]), np.array([-big]))
    assert checks.schema_match and checks.row_order_match
    assert not checks.values_within_tolerance and diff is None
    result = ParityGateResult(parity_gate_passed=False, checks=checks, max_abs_diff=diff,
                              failure="values_within_tolerance_failed")
    assert result.ledger_payload()["max_abs_diff"] is None


def test_mapie_version_is_pinned_in_manifest_and_template(
    bundles: dict[ModelType, ExportedBundle], keys: Keys, tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch, no_subprocess: list[Any],
) -> None:
    d = _copy(bundles["LightGBM"].directory, tmp_path / "b")
    _resign_manifest(d, keys.signer, source={"mapie_version": "0.8.6"})
    gate = run_parity_gate(d, verifier=keys.verifier)
    assert gate.failure == "signature_invalid"  # manifest schema rejects the version
    with pytest.raises(BundleIntegrityError, match="manifest is invalid"):
        verify_bundle(d, keys.verifier)
    assert no_subprocess == []

    artifact = (bundles["LightGBM"].directory / "fitted_pipeline.joblib").read_bytes()
    monkeypatch.setattr(metadata, "version", lambda name: "0.8.6")
    with pytest.raises(template.TemplateError, match="MAPIE_VERSION"):
        template.load_artifact(artifact)

    def absent(name: str) -> str:
        raise metadata.PackageNotFoundError(name)

    monkeypatch.setattr(metadata, "version", absent)
    with pytest.raises(template.TemplateError, match="MAPIE_VERSION"):
        template.load_artifact(artifact)


@pytest.mark.parametrize("where", ["mapie", "ensemble", "final_model", "fold_model"])
def test_artifact_with_n_jobs_not_one_is_rejected(
    run: DualProtocolRun, where: str
) -> None:
    predictor = copy.deepcopy(run.runs[("RandomForest", "B")].final_predictor)
    ensemble = predictor._mapie_regressor.estimator_
    if where == "mapie":
        predictor._mapie_regressor.n_jobs = 2
    elif where == "ensemble":
        ensemble.n_jobs = -1
    elif where == "final_model":
        ensemble.single_estimator_.steps[-1][1].n_jobs = 4
    else:
        ensemble.estimators_[0].steps[-1][1].n_jobs = None
    with pytest.raises(template.TemplateError) as err:
        template.load_artifact(pickle.dumps(predictor, protocol=5))
    assert err.value.code == "ARTIFACT_N_JOBS"


def test_artifact_with_non_pipeline_fold_is_rejected(run: DualProtocolRun) -> None:
    broken = copy.deepcopy(run.runs[("RandomForest", "B")].final_predictor)
    broken._mapie_regressor.estimator_.estimators_[0] = "not a pipeline"
    with pytest.raises(template.TemplateError, match="ARTIFACT_CONTRACT"):
        template.load_artifact(pickle.dumps(broken, protocol=5))
