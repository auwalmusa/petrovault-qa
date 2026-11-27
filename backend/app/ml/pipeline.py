"""Dual-Protocol cross-validation, MAPIE conformal inference and champion selection.

Implements docs/SPEC.md Section 5.1 (Protocol A row CV / Protocol B blind-well LOGO),
5.2 (seeded model families), 5.3 (CV+ conformal, alpha = 0.10) and 5.4 (scoped metrics),
wired through the Sprint 1 assurance boundaries:

1. **Preflight** - :func:`preflight_gate` runs for both protocols *before any data-
   dependent step*: leakage firewall, allowlist, ``INSUFFICIENT_WELLS``, holdout aliasing
   and Grade D all block here. ``predictor_columns`` must be declared explicitly
   (non-empty, SPEC 3.4.4). :func:`run_protocol` refuses to fit without a passed
   preflight result bound to its protocol, predictors, development groups and holdout.
2. **Holdout reservation** - wells are canonicalized with :func:`resolve_identities`
   (alias-aware physical-well groups); the reserved holdout is split off first, is
   re-verified absent (with every alias) from the development set before any fit, and
   is used only for the final holdout evaluation. Aliased uploads of one physical well
   are de-duplicated per ``(physical well, depth)`` before any split (SPEC 3.4.4).
3. **Fold-isolated fitting** - every outer fold clones a fresh pipeline (firewall ->
   Passey -> median imputer -> scaler -> model) and fits it, via a MAPIE CV+ predictor,
   on that fold's training rows only. :func:`enforce_predictor_matrix` is called on the
   exact matrix immediately before every fit, and the pipeline's own
   ``PredictorFirewall`` repeats it inside every MAPIE-internal fit.
4. **OOF intervals (nested CV+)** - an outer fold's held-out rows are predicted by a CV+
   predictor whose calibration folds are drawn from that outer fold's training wells
   only (inner LOGO for Protocol B, inner seeded KFold(5) for A), so OOF coverage is
   honest. The point prediction is the per-fold full-training estimator
   (``ensemble=False``), as SPEC 5.3 requires.
5. **Holdout** - a CV+ predictor fit on all development wells predicts the holdout.
6. **Certification** - every fold is verified against its *row indices*
   (:func:`verify_folds`: group lists re-derived from the rows, train/test disjoint and
   complementary, test rows an exact partition, LOGO for Protocol B) before it is fit,
   and the verified folds are passed to an evaluation-stage :func:`run_red_team_gate` +
   :func:`certification_gate`; Grade D, non-LOGO or overlapping folds block the run.
7. **Champion** - lowest Protocol B pooled-OOF RMSE (ties: MAE, then fixed model order);
   the holdout never influences selection.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, cast
from uuid import UUID

import numpy as np
import numpy.typing as npt
import pandas as pd  # type: ignore[import-untyped]

from backend.app.assurance.contracts import PredictorName, Protocol, RedTeamGateResult
from backend.app.assurance.errors import AssuranceGateError, FoldIsolationError
from backend.app.assurance.grading import (
    certification_gate,
    preflight_gate,
    run_red_team_gate,
)
from backend.app.assurance.identity import IdentityResolution, resolve_identities
from backend.app.assurance.leakage import enforce_predictor_matrix
from backend.app.ml.conformal import (
    MAPIE_VERSION,
    MIN_CALIBRATION_ROWS,
    FloatArray,
    compute_conformal_metrics,
    compute_r2,
    fit_conformal_predictor,
    make_cv,
    predict_intervals_audited,
    regression_errors,
)
from backend.app.ml.contracts import (
    MODEL_TYPES,
    ChampionRank,
    ChampionSelection,
    ConformalSummary,
    DualProtocolConfig,
    DualProtocolReport,
    FoldMetrics,
    HyperparameterValue,
    MetricsBlock,
    ModelCandidate,
    ModelType,
    OptimismGap,
    PredictionRow,
    ProtocolResult,
    ScopeMetrics,
    cv_strategy,
    evaluation_label,
)
from backend.app.ml.errors import InsufficientDataError, MLConfigError
from backend.app.ml.models import (
    build_pipeline,
    derives_delta_log_r,
    get_model_seed,
    resolve_hyperparameters,
)
from backend.app.petrophysics.contracts import DELTA_LOG_R, DEPTH_COLUMN, TARGET_COLUMN
from backend.app.petrophysics.loader import LoadedWell

ObjectArray = npt.NDArray[np.object_]
IndexArray = npt.NDArray[np.intp]
PROTOCOLS: tuple[Protocol, Protocol] = ("A", "B")
# Depths are compared at 0.1 mm when de-duplicating aliased uploads of one well, so a
# metre/feet round-trip of the same sample cannot survive as two rows.
DEPTH_DEDUP_DECIMALS = 4


# --------------------------------------------------------------------- data assembly


@dataclass(frozen=True)
class DevelopmentSet:
    """Finite-target development rows; ``X`` holds allowlisted predictors only.

    ``groups`` (canonical physical-well group keys), ``well_ids`` and ``depths`` are
    side-car arrays aligned with ``X`` rows - never columns of ``X``. ``well_ids`` holds
    one v1 business well id per physical well (the first upload in canonical order), so
    metrics and prediction rows join on it; every aliased upload is listed in
    ``group_members``. ``identity_keys`` are every normalized identifier of every
    development upload (for holdout-alias checks); ``duplicate_rows_dropped`` counts
    the aliased ``(physical well, depth)`` samples removed.
    """

    X: pd.DataFrame
    y: FloatArray
    groups: ObjectArray
    well_ids: ObjectArray
    depths: FloatArray
    group_order: list[str]
    group_members: dict[str, list[str]]
    identity_keys: frozenset[str] = frozenset()
    duplicate_rows_dropped: int = 0


@dataclass(frozen=True)
class HoldoutSet:
    """Reserved holdout rows; ``identity_keys`` are all its normalized identifiers."""

    X: pd.DataFrame
    y: FloatArray
    well_id: str
    group_key: str
    depths: FloatArray
    identity_keys: frozenset[str] = frozenset()


def _well_rows(
    well: LoadedWell, predictors: list[str]
) -> tuple[pd.DataFrame, FloatArray, FloatArray]:
    """Projected predictors, target and depth for finite-target rows of one well."""
    X = well.predictor_frame().reindex(columns=predictors)
    target = well.target()
    y = (target.to_numpy(dtype=np.float64) if target is not None
         else np.full(len(X), np.nan))
    depth = well.frame[DEPTH_COLUMN].to_numpy(dtype=np.float64)
    finite = np.isfinite(y)
    return X.loc[finite].reset_index(drop=True), y[finite], depth[finite]


def build_development_set(
    development_wells: Sequence[LoadedWell],
    resolution: IdentityResolution,
    predictors: list[str],
) -> DevelopmentSet:
    """Stack non-aliased development wells in canonical group order.

    SPEC 3.4.4 de-duplication: aliased uploads of one physical well share a group, and
    each ``(group, depth)`` sample is kept once - from the first upload in the
    deterministic :meth:`IdentityResolution.reference_wells` order - so a duplicated
    physical sample can neither straddle a Protocol A train/test split nor double its
    weight in Protocol B pooled metrics. Every kept row carries the group's
    representative business ``well_id``.
    """
    frames: list[pd.DataFrame] = []
    ys: list[FloatArray] = []
    groups: list[str] = []
    ids: list[str] = []
    depths: list[FloatArray] = []
    members: dict[str, list[str]] = {}
    representative: dict[str, str] = {}
    seen: set[tuple[str, float]] = set()
    identity: set[str] = set()
    dropped = 0
    index_of = {id(w): i for i, w in enumerate(development_wells)}
    for well in resolution.reference_wells(development_wells):
        group = resolution.group_of[index_of[id(well)]]
        well_id = representative.setdefault(group, well.well_id)
        identity |= well.identity_tokens | {well.well_id}
        X, y, depth = _well_rows(well, predictors)
        keep = np.ones(y.size, dtype=bool)
        for i, d in enumerate(np.round(depth, DEPTH_DEDUP_DECIMALS).tolist()):
            if (group, d) in seen:
                keep[i] = False
            else:
                seen.add((group, d))
        dropped += int((~keep).sum())
        frames.append(X.loc[keep].reset_index(drop=True))
        ys.append(y[keep])
        depths.append(depth[keep])
        groups += [group] * int(keep.sum())
        ids += [well_id] * int(keep.sum())
        members.setdefault(group, [])
        if well.well_id not in members[group]:
            members[group].append(well.well_id)
    y_all = np.concatenate(ys) if ys else np.empty(0, dtype=np.float64)
    if y_all.size < MIN_CALIBRATION_ROWS:
        raise InsufficientDataError(
            "At least 10 finite calibration rows are required",
            [{"field": TARGET_COLUMN, "issue": f"{y_all.size} finite development rows"}],
        )
    return DevelopmentSet(
        X=pd.concat(frames, ignore_index=True),
        y=y_all,
        groups=np.asarray(groups, dtype=object),
        well_ids=np.asarray(ids, dtype=object),
        depths=np.concatenate(depths),
        group_order=list(resolution.development_groups),
        group_members={g: sorted(members[g]) for g in sorted(members)},
        identity_keys=frozenset(identity),
        duplicate_rows_dropped=dropped,
    )


def build_holdout_set(holdout_well: LoadedWell, predictors: list[str]) -> HoldoutSet:
    X, y, depth = _well_rows(holdout_well, predictors)
    if y.size == 0:
        raise InsufficientDataError(
            "Holdout well has no finite target rows",
            [{"field": TARGET_COLUMN, "issue": "0 finite holdout rows"}],
        )
    return HoldoutSet(
        X=X, y=y, well_id=holdout_well.well_id, group_key=holdout_well.physical_well_key,
        depths=depth,
        identity_keys=frozenset(holdout_well.identity_tokens | {holdout_well.well_id}),
    )


# --------------------------------------------------------------------- folds


@dataclass(frozen=True)
class ExecutedFold:
    """One outer CV split as executed (1-based ``fold``)."""

    fold: int
    train_idx: IndexArray
    test_idx: IndexArray
    train_groups: tuple[str, ...]
    test_groups: tuple[str, ...]

    def as_gate_fold(self) -> tuple[list[str], list[str]]:
        return list(self.train_groups), list(self.test_groups)


def _fold_error(issue: str, fold: int | None = None) -> FoldIsolationError:
    field = f"folds[{fold}]" if fold is not None else "folds"
    return FoldIsolationError(
        "Executed cross-validation folds are not a valid isolated partition",
        [{"field": field, "issue": issue}],
    )


def _index_array(raw: Any, n: int, fold: int, side: str) -> IndexArray:
    arr = np.asarray(raw)
    if arr.ndim != 1 or arr.size == 0 or not np.issubdtype(arr.dtype, np.integer):
        raise _fold_error(f"{side} indices must be a non-empty 1-D integer array", fold)
    if arr.min() < 0 or arr.max() >= n:
        raise _fold_error(f"{side} indices out of range", fold)
    if np.unique(arr).size != arr.size:
        raise _fold_error(f"{side} indices repeat a row", fold)
    return arr.astype(np.intp)


def verify_folds(
    protocol: Protocol, dev: DevelopmentSet, folds: Sequence[ExecutedFold]
) -> list[ExecutedFold]:
    """Certify folds against the rows they will actually fit; return re-derived folds.

    Group lists are **derived from** ``train_idx`` / ``test_idx`` and must equal the
    supplied ones (caller-supplied group lists are never trusted on their own). Every
    fold must be numbered 1..k, have disjoint train/test rows with ``train_idx`` exactly
    the complement of ``test_idx``, and the ``test_idx`` of all folds must form an exact
    non-overlapping partition of the development rows (no repeated or overwritten OOF
    row). Protocol B folds must additionally be LeaveOneGroupOut: one held-out physical
    well per fold, no group on both sides (hence every group held out exactly once).

    Raises:
        FoldIsolationError: any violation, before anything is fit.
    """
    n = int(dev.y.size)
    if not folds:
        raise _fold_error("no folds supplied")
    all_rows = np.arange(n, dtype=np.intp)
    tested = np.zeros(n, dtype=bool)
    verified: list[ExecutedFold] = []
    for position, f in enumerate(folds, start=1):
        if f.fold != position:
            raise _fold_error("fold numbers must be consecutive from 1", position)
        train = _index_array(f.train_idx, n, position, "train")
        test = _index_array(f.test_idx, n, position, "test")
        if np.intersect1d(train, test).size:
            raise _fold_error("train and test rows intersect", position)
        if tested[test].any():
            raise _fold_error("test rows repeat an earlier fold's OOF rows", position)
        tested[test] = True
        if not np.array_equal(np.sort(train), np.setdiff1d(all_rows, test)):
            raise _fold_error("train rows are not the complement of test rows", position)
        train_groups = tuple(sorted({str(g) for g in dev.groups[train]}))
        test_groups = tuple(sorted({str(g) for g in dev.groups[test]}))
        if (tuple(f.train_groups), tuple(f.test_groups)) != (train_groups, test_groups):
            raise _fold_error("declared well groups do not match the fold's rows", position)
        if protocol == "B":
            if set(train_groups) & set(test_groups):
                raise _fold_error("a physical well is on both sides", position)
            if len(test_groups) != 1:
                raise _fold_error("a blind-well fold must hold out exactly one well",
                                  position)
        verified.append(ExecutedFold(fold=position, train_idx=train, test_idx=test,
                                     train_groups=train_groups, test_groups=test_groups))
    if not tested.all():
        raise _fold_error(f"{int((~tested).sum())} development rows have no OOF fold")
    # An exact partition with one held-out group per fold and no group on both sides
    # implies (Protocol B) that every physical well is held out exactly once.
    return verified


def plan_folds(protocol: Protocol, dev: DevelopmentSet, seed: int) -> list[ExecutedFold]:
    """SPEC 5.1 outer splits: seeded KFold(5) rows (A) or LOGO wells (B).

    Raises:
        FoldIsolationError: a Protocol B fold has a group on both sides.
    """
    cv = make_cv(protocol, seed)
    splits = cv.split(dev.X, dev.y, groups=dev.groups if protocol == "B" else None)
    folds: list[ExecutedFold] = []
    for k, (train, test) in enumerate(splits, start=1):
        train_groups = tuple(sorted({str(g) for g in dev.groups[train]}))
        test_groups = tuple(sorted({str(g) for g in dev.groups[test]}))
        if protocol == "B" and set(train_groups) & set(test_groups):
            raise FoldIsolationError(
                "Cross-validation folds violate holdout isolation or cannot fit Passey",
                [{"field": "folds", "issue": f"fold {k} has a well on both sides"}],
            )
        folds.append(ExecutedFold(
            fold=k, train_idx=np.asarray(train, dtype=np.intp),
            test_idx=np.asarray(test, dtype=np.intp),
            train_groups=train_groups, test_groups=test_groups,
        ))
    return verify_folds(protocol, dev, folds)


# --------------------------------------------------------------------- one protocol


@dataclass(frozen=True)
class ProtocolRun:
    """Serializable result plus the fitted conformal predictors (for audits/export)."""

    result: ProtocolResult
    folds: list[ExecutedFold]
    fold_predictors: list[Any]
    final_predictor: Any


def _scope(
    y: FloatArray, lower: FloatArray, pred: FloatArray, upper: FloatArray, *,
    n_wells: int, well_id: str | None = None, physical_well_key: str | None = None,
    members: Sequence[str] = (),
) -> ScopeMetrics:
    rmse, mae = regression_errors(y, pred)
    coverage, hits, mpiw = compute_conformal_metrics(y, lower, upper)
    return ScopeMetrics(
        well_id=well_id, physical_well_key=physical_well_key, member_well_ids=list(members),
        n_samples=int(y.size), n_wells=n_wells, rmse=rmse, mae=mae, r2=compute_r2(y, pred),
        coverage_90=coverage, coverage_hit_count=hits, mpiw_90=mpiw,
    )


def _rows(
    well_ids: ObjectArray, groups: Sequence[str], depths: FloatArray, y: FloatArray,
    lower: FloatArray, pred: FloatArray, upper: FloatArray,
) -> list[PredictionRow]:
    return [
        PredictionRow(
            well_id=str(well_ids[i]), group_key=str(groups[i]), depth_m=float(depths[i]),
            measured_toc=float(y[i]), lower_90=float(lower[i]), prediction=float(pred[i]),
            upper_90=float(upper[i]), residual=float(y[i] - pred[i]),
        )
        for i in range(y.size)
    ]


def _fit_predict(
    model_type: ModelType, protocol: Protocol, predictors: list[str], seed: int,
    overrides: Mapping[str, HyperparameterValue] | None,
    X_train: pd.DataFrame, y_train: FloatArray, groups_train: ObjectArray,
    X_test: pd.DataFrame,
) -> tuple[Any, tuple[FloatArray, FloatArray, FloatArray, int]]:
    template = build_pipeline(model_type, predictors, seed, overrides)
    enforce_predictor_matrix(X_train.columns)  # last-line guard right before fitting
    enforce_predictor_matrix(X_test.columns)
    predictor = fit_conformal_predictor(
        template, X_train, y_train, protocol, seed, groups_train
    )
    return predictor, predict_intervals_audited(predictor, X_test)


# --------------------------------------------------------------------- run guards


def select_declared_predictors(X: pd.DataFrame, predictors: Sequence[str]) -> pd.DataFrame:
    """Return ``X`` sliced to exactly the declared ``predictor_columns``, in order.

    The matrix must contain the declared predictors and nothing else, so the reported
    ``predictor_columns`` always equal the fitted columns 1:1.

    Raises:
        MLConfigError: ``predictor_columns`` is empty, or the matrix columns differ.
        LeakageDetectedError / ForbiddenPredictorRequestError: a blocked column in either
            the declared list or the matrix.
    """
    if not predictors:
        raise MLConfigError(
            "predictor_columns must be a non-empty list",
            [{"field": "predictor_columns", "issue": "empty"}],
        )
    declared = enforce_predictor_matrix(predictors)
    present = enforce_predictor_matrix(X.columns)
    missing = [c for c in declared if c not in present]
    extra = [c for c in present if c not in declared]
    if missing or extra:
        raise MLConfigError(
            "Predictor matrix columns differ from the declared predictor_columns",
            [{"field": c, "issue": "declared but absent from the matrix"} for c in missing]
            + [{"field": c, "issue": "in the matrix but not declared"} for c in extra],
        )
    return X.loc[:, declared]


def _require_preflight(
    preflight: RedTeamGateResult, protocol: Protocol, dev: DevelopmentSet,
    holdout: HoldoutSet | None, predictors: list[str],
) -> None:
    """Bind a passed preflight assurance result to exactly this run's inputs."""
    def fail(issue: str) -> AssuranceGateError:
        return AssuranceGateError(
            "A passed preflight assurance result for this run is required",
            [{"field": "preflight", "issue": issue}], result=preflight,
        )

    if preflight.stage != "preflight" or not preflight.passed:
        raise fail("not a passed preflight-stage result")
    blind = preflight.checks.blind_well_integrity
    if blind.protocol != protocol:
        raise fail("protocol mismatch")
    if list(preflight.checks.leakage_firewall.predictor_columns_used) != predictors:
        raise fail("predictor_columns mismatch")
    if list(blind.train_wells) != list(dev.group_order) or not (
        {str(g) for g in dev.groups} <= set(dev.group_order)
    ):
        raise fail("development wells mismatch")
    holdout_id = holdout.well_id if holdout is not None else None
    if blind.holdout_well_id != holdout_id or (
        holdout is not None and holdout.group_key not in blind.test_wells
    ):
        raise fail("reserved holdout mismatch")


def require_holdout_isolated(dev: DevelopmentSet, holdout: HoldoutSet | None) -> None:
    """The reserved holdout (business id, physical key and every normalized alias) must
    be strictly absent from the development set.

    Raises:
        FoldIsolationError: any holdout identifier appears among the development rows,
            groups, member uploads or their identifiers.
    """
    if holdout is None:
        return
    held = {holdout.well_id, holdout.group_key} | set(holdout.identity_keys)
    development = (
        {str(w) for w in dev.well_ids} | {str(g) for g in dev.groups}
        | set(dev.group_order) | set(dev.identity_keys)
        | {m for members in dev.group_members.values() for m in members}
    )
    if held & development:
        raise FoldIsolationError(
            "Reserved holdout is present in the development set",
            [{"field": "holdout_well_id",
              "issue": "holdout or one of its aliases appears in the development set"}],
        )


def _group_well_ids(dev: DevelopmentSet) -> dict[str, str]:
    """The single v1 business ``well_id`` of every development group."""
    ids: dict[str, set[str]] = {}
    for group, well_id in zip(dev.groups.tolist(), dev.well_ids.tolist(), strict=True):
        ids.setdefault(str(group), set()).add(str(well_id))
    if any(len(v) != 1 for v in ids.values()):
        raise MLConfigError(
            "Development rows of one physical well carry different well ids",
            [{"field": "well_ids", "issue": "must be one business id per physical well"}],
        )
    return {g: next(iter(v)) for g, v in ids.items()}


def run_protocol(
    model_type: ModelType,
    protocol: Protocol,
    dev: DevelopmentSet,
    holdout: HoldoutSet | None,
    predictors: list[str],
    seed: int,
    *,
    preflight: RedTeamGateResult,
    folds: list[ExecutedFold] | None = None,
    hyperparameters: Mapping[str, HyperparameterValue] | None = None,
) -> ProtocolRun:
    """Outer CV (nested CV+ intervals) + full-development CV+ fit for the holdout.

    Before anything is fit: the matrices are sliced to exactly ``predictors``; the
    ``preflight`` result must be a passed preflight gate for this protocol, predictor
    list, development groups and holdout; the holdout (and its aliases) must be absent
    from ``dev``; and every fold is re-verified against its row indices
    (:func:`verify_folds`).

    Raises:
        AssuranceGateError: missing, failed or mismatched preflight result.
        FoldIsolationError: holdout overlap or an invalid fold partition.
        MLConfigError: empty ``predictors`` or a matrix/declaration mismatch.
    """
    predictors = list(predictors)
    X_dev = select_declared_predictors(dev.X, predictors)
    X_holdout = (select_declared_predictors(holdout.X, predictors)
                 if holdout is not None else None)
    _require_preflight(preflight, protocol, dev, holdout, predictors)
    require_holdout_isolated(dev, holdout)
    well_of = _group_well_ids(dev)
    folds = verify_folds(
        protocol, dev, folds if folds is not None else plan_folds(protocol, dev, seed)
    )
    resolve_hyperparameters(model_type, hyperparameters)  # fail before the first fit

    n = dev.y.size
    lower, pred, upper = np.full(n, np.nan), np.full(n, np.nan), np.full(n, np.nan)
    fold_predictors: list[Any] = []
    fold_metrics: list[FoldMetrics] = []
    widened_oof = widened_holdout = 0
    for f in folds:
        fold_seed = get_model_seed(seed, f.fold)
        predictor, (lo, p, hi, widened) = _fit_predict(
            model_type, protocol, predictors, fold_seed, hyperparameters,
            X_dev.iloc[f.train_idx], dev.y[f.train_idx], dev.groups[f.train_idx],
            X_dev.iloc[f.test_idx],
        )
        fold_predictors.append(predictor)
        widened_oof += widened
        lower[f.test_idx], pred[f.test_idx], upper[f.test_idx] = lo, p, hi
        y_test = dev.y[f.test_idx]
        scope = _scope(y_test, lo, p, hi, n_wells=len(f.test_groups))
        fold_metrics.append(FoldMetrics(
            fold=f.fold,
            test_well_id=well_of[f.test_groups[0]] if protocol == "B" else None,
            train_groups=list(f.train_groups), test_groups=list(f.test_groups),
            n_train=int(f.train_idx.size), n_test=int(f.test_idx.size),
            model_seed=fold_seed, rmse=scope.rmse, mae=scope.mae, r2=scope.r2,
            coverage_90=scope.coverage_90, coverage_hit_count=scope.coverage_hit_count,
            mpiw_90=scope.mpiw_90,
        ))

    pooled = _scope(dev.y, lower, pred, upper, n_wells=len(dev.group_order))
    per_well = []
    for group in dev.group_order:
        mask = dev.groups == group
        per_well.append(_scope(
            dev.y[mask], lower[mask], pred[mask], upper[mask], n_wells=1,
            well_id=well_of[group], physical_well_key=group,
            members=dev.group_members[group],
        ))

    final_seed = get_model_seed(seed, 0)
    holdout_scope: ScopeMetrics | None = None
    holdout_rows: list[PredictionRow] = []
    if holdout is not None and X_holdout is not None:
        final, (h_lo, h_p, h_hi, widened_holdout) = _fit_predict(
            model_type, protocol, predictors, final_seed, hyperparameters,
            X_dev, dev.y, dev.groups, X_holdout,
        )
        holdout_scope = _scope(holdout.y, h_lo, h_p, h_hi, n_wells=1,
                               well_id=holdout.well_id, physical_well_key=holdout.group_key,
                               members=[holdout.well_id])
        holdout_rows = _rows(
            np.asarray([holdout.well_id] * holdout.y.size, dtype=object),
            [holdout.group_key] * holdout.y.size, holdout.depths, holdout.y,
            h_lo, h_p, h_hi,
        )
    else:
        final = fit_conformal_predictor(
            build_pipeline(model_type, predictors, final_seed, hyperparameters),
            X_dev, dev.y, protocol, final_seed, dev.groups,
        )

    result = ProtocolResult(
        protocol=protocol,
        evaluation_label=evaluation_label(protocol),
        model_type=model_type,
        random_seed=seed,
        predictor_columns=cast(list[PredictorName], list(predictors)),
        derived_features=[DELTA_LOG_R] if derives_delta_log_r(predictors) else [],
        hyperparameters=resolve_hyperparameters(model_type, hyperparameters),
        metrics=MetricsBlock(pooled_oof=pooled, per_well=per_well, holdout=holdout_scope),
        conformal=ConformalSummary(
            mapie_version=MAPIE_VERSION, cv_strategy=cv_strategy(protocol),
            widened_oof_rows=widened_oof, widened_holdout_rows=widened_holdout,
        ),
        per_fold_metrics=fold_metrics,
        oof_predictions=_rows(dev.well_ids, [str(g) for g in dev.groups], dev.depths,
                              dev.y, lower, pred, upper),
        holdout_predictions=holdout_rows,
    )
    return ProtocolRun(result=result, folds=folds, fold_predictors=fold_predictors,
                       final_predictor=final)


# --------------------------------------------------------------------- selection


def optimism_gap(protocol_a: ProtocolResult, protocol_b: ProtocolResult) -> OptimismGap:
    """Positive = Protocol A (row CV) looks better than blind-well Protocol B."""
    a, b = protocol_a.metrics.pooled_oof, protocol_b.metrics.pooled_oof
    r2_gap = (a.r2.value - b.r2.value
              if a.r2.value is not None and b.r2.value is not None else None)
    return OptimismGap(rmse_gap=b.rmse - a.rmse, mae_gap=b.mae - a.mae, r2_gap=r2_gap)


def select_champion(candidates: Sequence[ModelCandidate]) -> ChampionSelection:
    """Lowest Protocol B pooled-OOF RMSE; ties -> MAE -> fixed ``MODEL_TYPES`` order."""
    ordered = sorted(candidates, key=lambda c: (
        c.protocol_b.metrics.pooled_oof.rmse,
        c.protocol_b.metrics.pooled_oof.mae,
        MODEL_TYPES.index(c.model_type),
    ))
    ranking = [
        ChampionRank(
            rank=i, model_type=c.model_type,
            protocol_b_pooled_oof_rmse=c.protocol_b.metrics.pooled_oof.rmse,
            protocol_b_pooled_oof_mae=c.protocol_b.metrics.pooled_oof.mae,
        )
        for i, c in enumerate(ordered, start=1)
    ]
    return ChampionSelection(model_type=ordered[0].model_type, ranking=ranking)


# --------------------------------------------------------------------- certification


def certify_folds(
    *,
    experiment_id: UUID,
    protocol: Protocol,
    development_wells: Sequence[LoadedWell],
    holdout_well: LoadedWell | None,
    predictor_columns: Sequence[str],
    folds: Sequence[ExecutedFold],
    development: DevelopmentSet,
    evaluated_at: datetime,
) -> RedTeamGateResult:
    """Evaluation-stage Red-Team Gate on the folds actually executed, then enforce
    certification (raises on Grade D, non-LOGO / overlapping folds, holdout leakage).

    The gate receives group lists **re-derived from each fold's row indices** in
    ``development`` (:func:`verify_folds`), never the caller's group lists alone.
    """
    verified = verify_folds(protocol, development, folds)
    return certification_gate(run_red_team_gate(
        experiment_id=experiment_id, protocol=protocol,
        development_wells=development_wells, holdout_well=holdout_well,
        predictor_columns=list(predictor_columns), stage="evaluation",
        folds=[f.as_gate_fold() for f in verified], evaluated_at=evaluated_at,
    ))


# --------------------------------------------------------------------- orchestration


@dataclass(frozen=True)
class DualProtocolRun:
    report: DualProtocolReport
    runs: dict[tuple[ModelType, Protocol], ProtocolRun] = field(default_factory=dict)
    development: DevelopmentSet | None = None
    preflight: dict[Protocol, RedTeamGateResult] = field(default_factory=dict)


def run_dual_protocol(
    development_wells: Sequence[LoadedWell],
    holdout_well: LoadedWell | None = None,
    *,
    config: DualProtocolConfig,
) -> DualProtocolRun:
    """Run every configured model family under Protocols A and B, select the champion
    and certify the executed folds.

    Raises:
        AssuranceGateError subclasses (``LEAKAGE_DETECTED``, ``FORBIDDEN_PREDICTOR``,
        ``INSUFFICIENT_WELLS``, ``UNPROCESSABLE_ENTITY``, ``DATA_GRADE_BLOCKED``) at
        preflight - before any fitting - or at certification; ``MLError`` subclasses for
        configuration, ``ALL_NAN_FEATURE`` and conformal failures.
    """
    evaluated_at = config.evaluated_at or datetime.now(UTC)
    for model_type in config.model_types:  # fail fast on bad overrides, before any fit
        resolve_hyperparameters(model_type, config.hyperparameters.get(model_type))

    # 1. Preflight (both protocols) before any data-dependent step.
    preflight: dict[Protocol, RedTeamGateResult] = {
        protocol: preflight_gate(
            experiment_id=config.experiment_id, protocol=protocol,
            development_wells=development_wells, holdout_well=holdout_well,
            predictor_columns=config.predictor_columns, evaluated_at=evaluated_at,
        )
        for protocol in PROTOCOLS
    }
    # The fitted feature set is the explicitly declared one (canonicalized by the gate),
    # never a cross-well intersection; both protocols must agree on it.
    predictors = enforce_predictor_matrix(
        preflight["B"].checks.leakage_firewall.predictor_columns_used
    )
    if not predictors or list(
        preflight["A"].checks.leakage_firewall.predictor_columns_used
    ) != predictors:
        raise MLConfigError(
            "predictor_columns must be a non-empty list",
            [{"field": "predictor_columns", "issue": "empty or inconsistent"}],
        )

    # 2. Canonicalize identities and reserve the holdout before any fitting.
    resolution = resolve_identities(development_wells, holdout_well)
    dev = build_development_set(development_wells, resolution, predictors)
    holdout = build_holdout_set(holdout_well, predictors) if holdout_well is not None else None

    # 3-5. Outer folds are planned once per protocol and shared by every model family.
    seed = config.random_seed
    folds = {protocol: plan_folds(protocol, dev, seed) for protocol in PROTOCOLS}
    runs: dict[tuple[ModelType, Protocol], ProtocolRun] = {}
    candidates: list[ModelCandidate] = []
    for model_type in config.model_types:
        overrides = config.hyperparameters.get(model_type)
        for protocol in PROTOCOLS:
            runs[(model_type, protocol)] = run_protocol(
                model_type, protocol, dev, holdout, predictors, seed,
                preflight=preflight[protocol], folds=folds[protocol],
                hyperparameters=overrides,
            )
        a, b = runs[(model_type, "A")].result, runs[(model_type, "B")].result
        candidates.append(ModelCandidate(
            model_type=model_type, protocol_a=a, protocol_b=b, optimism_gap=optimism_gap(a, b),
        ))

    # 6. Certify the folds actually executed.
    assurance = {
        protocol: certify_folds(
            experiment_id=config.experiment_id, protocol=protocol,
            development_wells=development_wells, holdout_well=holdout_well,
            predictor_columns=predictors, folds=folds[protocol], development=dev,
            evaluated_at=evaluated_at,
        )
        for protocol in PROTOCOLS
    }

    # 7. Champion under Protocol B (holdout never used).
    report = DualProtocolReport(
        experiment_id=config.experiment_id,
        random_seed=seed,
        predictor_columns=cast(list[PredictorName], predictors),
        derived_features=[DELTA_LOG_R] if derives_delta_log_r(predictors) else [],
        development_groups=dev.group_order,
        well_groups=dev.group_members,
        holdout_well_id=holdout.well_id if holdout is not None else None,
        holdout_group=holdout.group_key if holdout is not None else None,
        candidates=candidates,
        champion=select_champion(candidates),
        assurance=assurance,
    )
    return DualProtocolRun(report=report, runs=runs, development=dev, preflight=preflight)
