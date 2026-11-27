"""PetroVault-QA prediction-parity template (docs/SPEC.md Section 5.7.4).

This is the **fixed**, version-controlled ``predictor_template.py`` shipped byte-for-byte
in every export bundle. It is never generated per experiment and embeds no model, data
or experiment-specific value: everything experiment-specific arrives through the
schema-validated ``predictor_config.json`` and the hash-pinned files named on the
command line.

Contract (SPEC 5.7.4):

* reads only its JSON config, the fixture and the artifact paths given on the command
  line, and writes only ``--output`` (refusing to overwrite);
* verifies ``artifact_sha256`` and ``fixture_sha256`` from the config **before**
  deserializing either file;
* projects the fixture to ``predictor_columns`` in config order, rejecting ``WELL_ID``,
  ``DEPTH_M``, ``DELTA_LOG_R``, leakage-pattern and non-allowlisted columns;
* predicts with MAPIE 1.6.0 ``CrossConformalRegressor.predict_interval`` (the approved
  amendment of 0.8.6 ``predict(X, alpha=0.10, ensemble=False, optimize_beta=False,
  allow_infinite_bounds=False)``), widens each interval outwards to bracket the point
  prediction exactly as the platform does, and writes ``row_id, lower_90, prediction,
  upper_90`` plus ``coverage_hit_count`` as finite JSON (``allow_nan=False``);
* performs no fitting, no network access and no environment-variable reads.

Self-contained by design: it must run under ``python -I`` with no access to the
``backend`` package. The fitted artifact is loaded with a restricted unpickler that
resolves **only** the exact ``(module, name)`` globals in :data:`_ALLOWED_GLOBALS` (the
classes and reconstructors a fitted MAPIE 1.6.0 CV+ predictor over scikit-learn 1.5.2,
LightGBM 4.7.0 and XGBoost 3.4.1 pipelines references; never a dotted attribute path)
and maps the two platform transformers onto the inference-only twins defined below
(they hold no logic beyond ``transform``; ``fit`` is refused). The installed MAPIE must
be exactly :data:`APPROVED_MAPIE_VERSION` and every loaded estimator single-threaded
(``n_jobs == 1``).

Exit status: 0 on success; 2 with a one-line sanitized ``PARITY_TEMPLATE_ERROR <code>``
on stderr otherwise (never a stack trace).
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import math
import pickle
import re
import sys
from importlib import metadata
from pathlib import Path
from typing import Any, Final

import numpy as np
import numpy.typing as npt
import pandas as pd  # type: ignore[import-untyped]
from sklearn.base import BaseEstimator, TransformerMixin  # type: ignore[import-untyped]

TEMPLATE_VERSION: Final = "pv-parity-template-1"
CONFIG_SCHEMA_VERSION: Final = "pv-predictor-config-1"
FIXTURE_SCHEMA_VERSION: Final = "pv-parity-fixture-1"
OUTPUT_SCHEMA_VERSION: Final = "pv-parity-output-1"

ALPHA: Final = 0.10
TOLERANCE: Final[dict[str, float]] = {"abs": 1e-10, "rel": 1e-10}
TARGET_COLUMN: Final = "MEASURED_TOC"
ROW_ID: Final = "row_id"
OUTPUT_COLUMNS: Final[tuple[str, ...]] = (ROW_ID, "lower_90", "prediction", "upper_90")
FIXTURE_KINDS: Final[frozenset[str]] = frozenset({"synthetic", "real"})
APPROVED_MAPIE_VERSION: Final = "1.6.0"

PREDICTOR_ALLOWLIST: Final[frozenset[str]] = frozenset(
    {"GR", "RHOB", "NPHI", "DT", "LOG10_RES", "CALI"}
)
LEAKAGE_PATTERN: Final = re.compile(r"(?i)(toc|passey|lom|rx_eval|stdev|pyrolysis|s1|s2)")
RESERVED_COLUMNS: Final[frozenset[str]] = frozenset({"WELL_ID", "DEPTH_M", "DELTA_LOG_R"})
DELTA_LOG_R: Final = "DELTA_LOG_R"
DT_COEFFICIENT: Final = 0.02

CONFIG_SCHEMA: Final[dict[str, Any]] = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "PredictorConfig",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema_version", "experiment_id", "predictor_columns", "target_column", "alpha",
        "artifact_sha256", "fixture_sha256", "expected_sha256", "tolerance",
    ],
    "properties": {
        "schema_version": {"const": CONFIG_SCHEMA_VERSION},
        "experiment_id": {"type": "string", "format": "uuid"},
        "predictor_columns": {
            "type": "array", "minItems": 1, "uniqueItems": True,
            "items": {"enum": sorted(PREDICTOR_ALLOWLIST)},
        },
        "target_column": {"const": TARGET_COLUMN},
        "alpha": {"const": ALPHA},
        "artifact_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        "fixture_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        "expected_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        "tolerance": {
            "type": "object", "additionalProperties": False, "required": ["abs", "rel"],
            "properties": {"abs": {"const": 1e-10}, "rel": {"const": 1e-10}},
        },
    },
}

_SHA256: Final = re.compile(r"^[0-9a-f]{64}$")
_UUID: Final = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
# Cython extension modules record their bare module name in ``__pyx_unpickle_*``
# reducers; resolve them explicitly instead of relying on ``sys.modules`` aliases.
_MODULE_ALIASES: Final[dict[str, str]] = {"_loss": "sklearn._loss._loss"}
# Exact ``(module, name)`` globals a fitted CV+ artifact may reference. Anything else -
# including other classes of the same modules and dotted names such as
# ``"Pipeline.__init__"`` - is rejected before import resolution.
_ALLOWED_GLOBALS: Final[frozenset[tuple[str, str]]] = frozenset({
    # builtins / stdlib containers and the default ``__reduce_ex__`` reconstructor
    ("builtins", "object"), ("builtins", "slice"), ("builtins", "set"),
    ("builtins", "frozenset"), ("collections", "OrderedDict"),
    ("collections", "defaultdict"), ("copyreg", "_reconstructor"),
    # numpy arrays, dtypes, scalars and RNG state
    ("numpy", "ndarray"), ("numpy", "dtype"),
    ("numpy._core.multiarray", "_reconstruct"), ("numpy._core.multiarray", "scalar"),
    ("numpy._core.numeric", "_frombuffer"),
    ("numpy.random._pickle", "__randomstate_ctor"),
    ("numpy.random._pickle", "__bit_generator_ctor"),
    ("numpy.random._pickle", "__generator_ctor"),
    ("numpy.random._mt19937", "MT19937"), ("numpy.random._pcg64", "PCG64"),
    # MAPIE 1.6.0 CV+ regressor
    ("mapie.regression.regression", "CrossConformalRegressor"),
    ("mapie.regression.regression", "_MapieRegressor"),
    ("mapie.estimator.regressor", "EnsembleRegressor"),
    ("mapie.conformity_scores.bounds.absolute", "AbsoluteConformityScore"),
    # scikit-learn 1.5.2 pipeline steps, CV splitters and estimators
    ("sklearn.pipeline", "Pipeline"),
    ("sklearn.impute._base", "SimpleImputer"),
    ("sklearn.preprocessing._data", "StandardScaler"),
    ("sklearn.model_selection._split", "KFold"),
    ("sklearn.model_selection._split", "LeaveOneGroupOut"),
    ("sklearn.ensemble._forest", "RandomForestRegressor"),
    ("sklearn.ensemble._gb", "GradientBoostingRegressor"),
    ("sklearn.tree._classes", "DecisionTreeRegressor"),
    ("sklearn.tree._tree", "Tree"),
    ("sklearn.dummy", "DummyRegressor"),
    ("sklearn._loss.loss", "HalfSquaredError"),
    ("sklearn._loss.link", "IdentityLink"), ("sklearn._loss.link", "Interval"),
    ("sklearn._loss._loss", "CyHalfSquaredError"),
    ("sklearn._loss._loss", "__pyx_unpickle_CyHalfSquaredError"),
    # LightGBM 4.7.0 / XGBoost 3.4.1
    ("lightgbm.sklearn", "LGBMRegressor"), ("lightgbm.basic", "Booster"),
    ("xgboost.sklearn", "XGBRegressor"), ("xgboost.core", "Booster"),
})

FloatArray = npt.NDArray[np.float64]


class TemplateError(Exception):
    """Sanitized failure: ``code`` is a fixed catalog token, never data or a path."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


# --------------------------------------------------------------------- inference twins


def _screen_columns(columns: Any) -> list[str]:
    names = [str(c) for c in columns]
    for name in names:
        if (name in RESERVED_COLUMNS or LEAKAGE_PATTERN.search(name) is not None
                or name not in PREDICTOR_ALLOWLIST):
            raise TemplateError("FORBIDDEN_COLUMN")
    if len(set(names)) != len(names):
        raise TemplateError("DUPLICATE_COLUMN")
    return names


def _require_frame(X: Any, fitted: Any) -> pd.DataFrame:
    if not isinstance(X, pd.DataFrame):
        raise TemplateError("MATRIX_NOT_DATAFRAME")
    if _screen_columns(X.columns) != [str(c) for c in fitted]:
        raise TemplateError("COLUMN_ORDER_MISMATCH")
    return X


class PredictorFirewall(TransformerMixin, BaseEstimator):  # type: ignore[misc]
    """Inference-only twin of ``backend.app.ml.models.PredictorFirewall``.

    Passes the frame through unchanged after re-screening its columns and requiring the
    fit-time order; ``fit`` is refused (the template never fits)."""

    def fit(self, X: Any, y: Any = None) -> PredictorFirewall:
        raise TemplateError("FIT_REFUSED")

    def transform(self, X: Any) -> pd.DataFrame:
        return _require_frame(X, self.feature_names_in_)

    def get_feature_names_out(self, input_features: Any = None) -> Any:
        return np.asarray(self.feature_names_in_, dtype=object)


class PasseyDeltaLogRTransformer(TransformerMixin, BaseEstimator):  # type: ignore[misc]
    """Inference-only twin of ``backend.app.petrophysics.passey.PasseyDeltaLogRTransformer``.

    ``DELTA_LOG_R = (LOG10_RES - r_baseline_) + 0.02 * (DT - dt_baseline_)`` with the
    fold-fitted baselines restored from the artifact; NaN where either log is missing.
    """

    def __init__(self, baseline_percentile: int = 10) -> None:
        self.baseline_percentile = baseline_percentile

    def fit(self, X: Any, y: Any = None) -> PasseyDeltaLogRTransformer:
        raise TemplateError("FIT_REFUSED")

    def transform(self, X: Any) -> pd.DataFrame:
        frame = _require_frame(X, self.feature_names_in_)
        res = frame["LOG10_RES"].to_numpy(dtype=np.float64)
        dt = frame["DT"].to_numpy(dtype=np.float64)
        delta = (res - self.r_baseline_) + DT_COEFFICIENT * (dt - self.dt_baseline_)
        delta = np.where(np.isfinite(res) & np.isfinite(dt), delta, np.nan)
        out = frame.copy()
        out[DELTA_LOG_R] = delta
        return out

    def get_feature_names_out(self, input_features: Any = None) -> Any:
        return np.asarray([*self.feature_names_in_, DELTA_LOG_R], dtype=object)


_REMAP: Final[dict[tuple[str, str], type[Any]]] = {
    ("backend.app.ml.models", "PredictorFirewall"): PredictorFirewall,
    ("backend.app.petrophysics.passey", "PasseyDeltaLogRTransformer"):
        PasseyDeltaLogRTransformer,
}


class RestrictedUnpickler(pickle.Unpickler):
    """Resolves only allowlisted globals; platform transformers map to the twins."""

    def find_class(self, module: str, name: str) -> Any:
        if not isinstance(module, str) or not isinstance(name, str) or "." in name:
            raise TemplateError("ARTIFACT_GLOBAL_REJECTED")  # no attribute traversal
        module = _MODULE_ALIASES.get(module, module)
        key = (module, name)
        if key in _REMAP:
            return _REMAP[key]
        if key not in _ALLOWED_GLOBALS:
            raise TemplateError("ARTIFACT_GLOBAL_REJECTED")
        return super().find_class(module, name)


# --------------------------------------------------------------------- inputs


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _reject_constant(token: str) -> Any:
    raise TemplateError("NON_FINITE_JSON")


def parse_json(data: bytes) -> Any:
    """Strict JSON: UTF-8, no NaN/Infinity tokens."""
    try:
        return json.loads(data.decode("utf-8"), parse_constant=_reject_constant)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TemplateError("MALFORMED_JSON") from exc


def _is_number(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def validate_config(obj: Any) -> dict[str, Any]:
    """Validate ``predictor_config.json`` against :data:`CONFIG_SCHEMA`."""
    if not isinstance(obj, dict) or set(obj) != set(CONFIG_SCHEMA["required"]):
        raise TemplateError("CONFIG_SCHEMA")
    columns = obj["predictor_columns"]
    tolerance = obj["tolerance"]
    ok = (
        obj["schema_version"] == CONFIG_SCHEMA_VERSION
        and isinstance(obj["experiment_id"], str) and bool(_UUID.match(obj["experiment_id"]))
        and isinstance(columns, list) and len(columns) >= 1
        and all(isinstance(c, str) for c in columns)
        and obj["target_column"] == TARGET_COLUMN
        and _is_number(obj["alpha"]) and obj["alpha"] == ALPHA
        and all(isinstance(obj[k], str) and bool(_SHA256.match(obj[k]))
                for k in ("artifact_sha256", "fixture_sha256", "expected_sha256"))
        and isinstance(tolerance, dict) and set(tolerance) == set(TOLERANCE)
        and all(_is_number(tolerance[k]) and tolerance[k] == v for k, v in TOLERANCE.items())
    )
    if not ok:
        raise TemplateError("CONFIG_SCHEMA")
    _screen_columns(columns)
    return obj


def load_fixture(data: bytes, predictor_columns: list[str]) -> tuple[
    list[int], pd.DataFrame, FloatArray | None
]:
    """``(row_ids, X in config column order, labels or None)`` from the JSON fixture."""
    obj = parse_json(data)
    if (not isinstance(obj, dict)
            or set(obj) != {"schema_version", "fixture_kind", "columns", "rows"}
            or obj["schema_version"] != FIXTURE_SCHEMA_VERSION
            or obj["fixture_kind"] not in FIXTURE_KINDS
            or not isinstance(obj["columns"], list) or not isinstance(obj["rows"], list)):
        raise TemplateError("FIXTURE_SCHEMA")
    columns = [str(c) for c in obj["columns"]]
    if (len(set(columns)) != len(columns) or not columns or columns[0] != ROW_ID
            or not set(predictor_columns) <= set(columns)):
        raise TemplateError("FIXTURE_SCHEMA")
    _screen_columns([c for c in columns[1:] if c != TARGET_COLUMN])
    rows = obj["rows"]
    if not rows or any(not isinstance(r, list) or len(r) != len(columns) for r in rows):
        raise TemplateError("FIXTURE_SCHEMA")
    row_ids = [r[0] for r in rows]
    if any(not isinstance(i, int) or isinstance(i, bool) for i in row_ids) or len(
        set(row_ids)
    ) != len(row_ids):
        raise TemplateError("FIXTURE_ROW_ID")
    for row in rows:
        for value in row[1:]:
            if value is not None and not (_is_number(value) and math.isfinite(value)):
                raise TemplateError("FIXTURE_VALUE")
    index = {c: i for i, c in enumerate(columns)}

    def column(name: str) -> FloatArray:
        return np.asarray(
            [np.nan if r[index[name]] is None else float(r[index[name]]) for r in rows],
            dtype=np.float64,
        )

    X = pd.DataFrame({c: column(c) for c in predictor_columns})
    labels: FloatArray | None = None
    if TARGET_COLUMN in index:
        labels = column(TARGET_COLUMN)
        if not np.isfinite(labels).all():
            raise TemplateError("FIXTURE_LABEL")
    return row_ids, X, labels


def require_approved_mapie() -> None:
    """The installed MAPIE must be exactly :data:`APPROVED_MAPIE_VERSION`."""
    try:
        installed = metadata.version("mapie")
    except metadata.PackageNotFoundError as exc:
        raise TemplateError("MAPIE_VERSION") from exc
    if installed != APPROVED_MAPIE_VERSION:
        raise TemplateError("MAPIE_VERSION")


def _require_single_threaded(predictor: Any) -> None:
    """MAPIE and every fitted estimator must run with ``n_jobs == 1`` (bit-stable)."""
    inner = getattr(predictor, "_mapie_regressor", None)
    ensemble = getattr(inner, "estimator_", None)
    folds = getattr(ensemble, "estimators_", None)
    if (getattr(inner, "n_jobs", None) != 1 or getattr(ensemble, "n_jobs", None) != 1
            or not isinstance(folds, list)):
        raise TemplateError("ARTIFACT_N_JOBS")
    for pipeline in [getattr(ensemble, "single_estimator_", None), *folds]:
        steps = getattr(pipeline, "steps", None)
        if not isinstance(steps, list) or not steps:
            raise TemplateError("ARTIFACT_CONTRACT")
        model = steps[-1][1]
        if hasattr(model, "n_jobs") and model.n_jobs != 1:
            raise TemplateError("ARTIFACT_N_JOBS")


def load_artifact(data: bytes) -> Any:
    """Deserialize the (already hash-verified) fitted CV+ predictor."""
    require_approved_mapie()
    try:
        predictor = RestrictedUnpickler(io.BytesIO(data)).load()  # nosec B301
    except TemplateError:
        raise
    except Exception as exc:  # sanitized: no library message escapes
        raise TemplateError("ARTIFACT_UNREADABLE") from exc
    cls = type(predictor)
    alphas = getattr(predictor, "_alphas", None)
    inner = getattr(predictor, "_mapie_regressor", None)
    if (cls.__name__ != "CrossConformalRegressor" or not cls.__module__.startswith("mapie.")
            or not getattr(predictor, "is_fitted_and_conformalized", False)
            or not isinstance(alphas, list) or len(alphas) != 1
            or abs(float(alphas[0]) - ALPHA) > 1e-12
            or getattr(inner, "method", None) != "plus"):
        raise TemplateError("ARTIFACT_CONTRACT")
    _require_single_threaded(predictor)
    return predictor


# --------------------------------------------------------------------- prediction


def predict(predictor: Any, X: pd.DataFrame) -> tuple[FloatArray, FloatArray, FloatArray]:
    """``(lower_90, prediction, upper_90)`` with the interval widened to the point."""
    try:
        y_pred, y_pis = predictor.predict_interval(
            X,
            aggregate_point_predictions=None,  # ensemble=False
            minimize_interval_width=False,  # optimize_beta=False
            allow_infinite_bounds=False,
        )
    except TemplateError:
        raise
    except Exception as exc:
        raise TemplateError("PREDICT_FAILED") from exc
    prediction = np.asarray(y_pred, dtype=np.float64).reshape(-1)
    pis = np.asarray(y_pis, dtype=np.float64)
    if pis.ndim != 3 or pis.shape[0] != prediction.size or pis.shape[1:] != (2, 1):
        raise TemplateError("PREDICT_SHAPE")
    lower, upper = pis[:, 0, 0], pis[:, 1, 0]
    if not (np.isfinite(lower).all() and np.isfinite(prediction).all()
            and np.isfinite(upper).all()):
        raise TemplateError("NON_FINITE_PREDICTION")
    return np.minimum(lower, prediction), prediction, np.maximum(upper, prediction)


def build_output(
    row_ids: list[int], lower: FloatArray, prediction: FloatArray, upper: FloatArray,
    labels: FloatArray | None,
) -> dict[str, Any]:
    hits: int | None = None
    if labels is not None:
        hits = int(np.sum((labels >= lower) & (labels <= upper)))
    rows = [
        {ROW_ID: int(i), "lower_90": float(lo), "prediction": float(p), "upper_90": float(hi)}
        for i, lo, p, hi in zip(row_ids, lower, prediction, upper, strict=True)
    ]
    return {"schema_version": OUTPUT_SCHEMA_VERSION, "columns": list(OUTPUT_COLUMNS),
            "rows": rows, "coverage_hit_count": hits}


def dump_output(output: dict[str, Any]) -> bytes:
    try:
        text = json.dumps(output, allow_nan=False, sort_keys=True, separators=(",", ":"))
    except ValueError as exc:
        raise TemplateError("NON_FINITE_OUTPUT") from exc
    return text.encode("utf-8")


def _read(path: str) -> bytes:
    try:
        return Path(path).read_bytes()
    except OSError as exc:
        raise TemplateError("INPUT_UNREADABLE") from exc


def run(config_path: str, fixture_path: str, artifact_path: str, output_path: str) -> int:
    """Execute the parity template; returns the number of rows written."""
    config = validate_config(parse_json(_read(config_path)))
    fixture_bytes = _read(fixture_path)
    artifact_bytes = _read(artifact_path)
    # Verify before load: nothing is deserialized unless its pinned hash matches.
    if sha256_hex(fixture_bytes) != config["fixture_sha256"]:
        raise TemplateError("FIXTURE_HASH_MISMATCH")
    if sha256_hex(artifact_bytes) != config["artifact_sha256"]:
        raise TemplateError("ARTIFACT_HASH_MISMATCH")
    columns = list(config["predictor_columns"])
    row_ids, X, labels = load_fixture(fixture_bytes, columns)
    if labels is None:  # coverage_hit_count is a required integer of the output
        raise TemplateError("FIXTURE_LABEL")
    predictor = load_artifact(artifact_bytes)
    lower, prediction, upper = predict(predictor, X)
    payload = dump_output(build_output(row_ids, lower, prediction, upper, labels))
    out = Path(output_path)
    try:
        with out.open("xb") as handle:  # never overwrite
            handle.write(payload)
    except OSError as exc:
        raise TemplateError("OUTPUT_UNWRITABLE") from exc
    return len(row_ids)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="predictor_template.py", add_help=False)
    for flag in ("--config", "--fixture", "--artifact", "--output"):
        parser.add_argument(flag, required=True)
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        sys.stderr.write("PARITY_TEMPLATE_ERROR USAGE\n")
        return 2
    try:
        run(args.config, args.fixture, args.artifact, args.output)
    except TemplateError as exc:
        sys.stderr.write(f"PARITY_TEMPLATE_ERROR {exc.code}\n")
        return 2
    except Exception:  # noqa: BLE001 - sanitized: no stack trace, no library message
        sys.stderr.write("PARITY_TEMPLATE_ERROR INTERNAL\n")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
