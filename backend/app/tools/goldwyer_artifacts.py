"""Paper-artifact exporters for the Goldwyer benchmark (``papers/artifacts/``).

Machine-generated outputs only (CLAUDE.md invariant 6): SPEC 5.6 ``metrics.json``,
booktabs LaTeX tables and 300-DPI PNG figures. No manuscript prose is written.

``metrics.json`` is validated against the JSON Schema parsed **verbatim from
docs/SPEC.md Section 5.6** at export time. The single tolerated deviation is
:data:`KNOWN_SCHEMA_DEVIATIONS`: SPEC 5.6 pins ``conformal.mapie_version`` to
``"0.8.6"`` while the approved runtime is MAPIE 1.6.0
(``backend.app.ml.conformal.APPROVED_MAPIE_VERSION``; SPEC amendment pending). The
truthful version is exported; any other violation fails the export.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

import numpy as np

from backend.app.assurance.contracts import RedTeamGateResult
from backend.app.assurance.ledger import format_timestamp
from backend.app.ml.contracts import DualProtocolReport, ProtocolResult, ScopeMetrics
from backend.app.ml.explain import ShapExplanation
from backend.app.petrophysics.contracts import (
    DEPTH_COLUMN,
    TARGET_COLUMN,
    WASHOUT_SEVERE_RATIO,
)
from backend.app.petrophysics.loader import LoadedWell
from backend.app.tools.goldwyer_staging import QC_MASKED_CURVES, FloatArray, StagedWell

if TYPE_CHECKING:  # pragma: no cover
    from matplotlib.figure import Figure

SPEC_PATH: Final = Path(__file__).resolve().parents[3] / "docs" / "SPEC.md"
KNOWN_SCHEMA_DEVIATIONS: Final[frozenset[tuple[str, str]]] = frozenset(
    {("conformal/mapie_version", "const")}
)
FIGURE_DPI: Final = 300

# Reference categorical palette (dataviz skill, light surface) + text inks.
INK: Final = "#191919"
INK_MUTED: Final = "#666666"
GRID: Final = "#e6e6e6"
SERIES_PRED: Final = "#257de0"  # slot 1 blue: model prediction
SERIES_MEAS: Final = "#f47230"  # slot 2 orange: measured TOC
BAND_PRED: Final = "#b6d5f8"  # blue step 150: 90% conformal interval
CRITICAL: Final = "#dc3c3d"  # status critical: QC removal / blocking defect
TRACK_COLORS: Final[dict[str, str]] = {
    "GR": "#008a17", "RHOB": "#6a4ce2", "NPHI": "#00b894", "DT": "#f2a600",
    "LOG10_RES": "#ee7fac",
}
TRACK_UNITS: Final[dict[str, str]] = {
    "GR": "gAPI", "RHOB": "g/cm$^3$", "NPHI": "v/v", "DT": r"$\mu$s/ft",
    "LOG10_RES": r"log$_{10}$($\Omega\cdot$m)",
}


class ArtifactError(RuntimeError):
    """An export would violate its contract (schema, finiteness...)."""


# --------------------------------------------------------------------- metrics.json


def load_spec_metrics_schema(spec_path: Path = SPEC_PATH) -> dict[str, Any]:
    """The ``ExperimentMetrics`` JSON Schema block of SPEC Section 5.6, verbatim."""
    text = spec_path.read_text(encoding="utf-8")
    section = text.split("### 5.6", 1)[1].split("### 5.7", 1)[0]
    match = re.search(r"```json\s*(\{.*?\})\s*```", section, re.DOTALL)
    if match is None:
        raise ArtifactError("SPEC 5.6 metrics.json schema block not found")
    schema: dict[str, Any] = json.loads(match.group(1))
    return schema


def schema_violations(document: Mapping[str, Any],
                      schema: Mapping[str, Any]) -> list[tuple[str, str, str]]:
    """``(json path, failing keyword, message)`` for every schema violation."""
    from jsonschema import Draft7Validator, FormatChecker  # type: ignore[import-untyped]

    validator = Draft7Validator(schema, format_checker=FormatChecker())
    return sorted(
        ("/".join(str(p) for p in error.absolute_path), str(error.validator), error.message)
        for error in validator.iter_errors(document)
    )


def unexpected_violations(document: Mapping[str, Any],
                          schema: Mapping[str, Any]) -> list[tuple[str, str, str]]:
    return [v for v in schema_violations(document, schema)
            if (v[0], v[1]) not in KNOWN_SCHEMA_DEVIATIONS]


def _r2(scope: ScopeMetrics) -> dict[str, Any]:
    return scope.r2.model_dump(mode="json")


def scope_json(scope: ScopeMetrics, *, with_well: bool) -> dict[str, Any]:
    """Project a scope onto exactly the SPEC 5.6 ``ScopeMetrics`` properties."""
    body: dict[str, Any] = {"well_id": scope.well_id} if with_well else {}
    body.update({
        "n_samples": scope.n_samples, "n_wells": scope.n_wells, "rmse": scope.rmse,
        "mae": scope.mae, "r2": _r2(scope), "coverage_90": scope.coverage_90,
        "coverage_hit_count": scope.coverage_hit_count, "mpiw_90": scope.mpiw_90,
    })
    return body


def build_metrics_json(experiment_id: str, exported_at: datetime, result: ProtocolResult,
                       explanation: ShapExplanation) -> dict[str, Any]:
    """SPEC 5.6 ``ExperimentMetrics`` for one protocol result (only schema properties)."""
    metrics = result.metrics
    return {
        "experiment_id": experiment_id,
        "exported_at": format_timestamp(exported_at),
        "protocol": result.protocol,
        "model_type": result.model_type,
        "random_seed": result.random_seed,
        "predictor_columns": list(result.predictor_columns),
        "evaluation_label": result.evaluation_label,
        "metrics": {
            "pooled_oof": scope_json(metrics.pooled_oof, with_well=False),
            "per_well": [scope_json(s, with_well=True) for s in metrics.per_well],
            "holdout": (scope_json(metrics.holdout, with_well=True)
                        if metrics.holdout is not None else None),
            "coverage_note": metrics.coverage_note,
        },
        "conformal": {
            "alpha": result.conformal.alpha,
            "nominal_coverage": result.conformal.nominal_coverage,
            "mapie_version": result.conformal.mapie_version,
            "method": result.conformal.method,
            "cv_strategy": result.conformal.cv_strategy,
        },
        "feature_importance": [
            {"feature": f.feature, "mean_abs_shap": f.mean_abs_shap}
            for f in explanation.summary.feature_importance
        ],
        "per_fold_metrics": [
            {"fold": f.fold, "test_well_id": f.test_well_id, "rmse": f.rmse,
             "r2": f.r2.model_dump(mode="json"), "coverage_90": f.coverage_90}
            for f in result.per_fold_metrics
        ],
    }


def dumps_finite(document: Any) -> str:
    """Pretty, key-stable JSON; NaN/Infinity raise (SPEC 5.4 finite-JSON rule)."""
    try:
        return json.dumps(document, indent=2, allow_nan=False, ensure_ascii=True) + "\n"
    except ValueError as exc:
        raise ArtifactError("non-finite value in exported JSON") from exc


# --------------------------------------------------------------------- LaTeX

_LATEX_ESCAPES: Final = {
    "\\": r"\textbackslash{}", "&": r"\&", "%": r"\%", "$": r"\$", "#": r"\#",
    "_": r"\_", "{": r"\{", "}": r"\}", "~": r"\textasciitilde{}", "^": r"\^{}",
}


def latex_escape(text: object) -> str:
    return "".join(_LATEX_ESCAPES.get(ch, ch) for ch in str(text))


def _num(value: float | None, digits: int = 3) -> str:
    return "--" if value is None else f"{value:.{digits}f}"


def _table(caption: str, label: str, columns: str, header: Sequence[str],
           rows: Sequence[Sequence[str]], notes: Sequence[str] = ()) -> str:
    lines = [
        "% Generated by backend/app/tools/run_goldwyer_benchmark.py - do not edit.",
        "% Requires \\usepackage{booktabs}.",
        "\\begin{table}[htbp]", "\\centering", "\\small",
        f"\\caption{{{latex_escape(caption)}}}", f"\\label{{{label}}}",
        f"\\begin{{tabular}}{{{columns}}}", "\\toprule",
        " & ".join(header) + r" \\", "\\midrule",
        *[" & ".join(row) + r" \\" for row in rows],
        "\\bottomrule", "\\end{tabular}",
    ]
    for note in notes:
        lines.append(f"\\par\\smallskip{{\\footnotesize {latex_escape(note)}}}")
    lines.append("\\end{table}")
    return "\n".join(lines) + "\n"


_MASK_HEADS: Final = {"GR": "GR", "RHOB": "RHOB", "NPHI": "NPHI", "DT": "DT",
                      "RESD": "RES", TARGET_COLUMN: "TOC"}


def staging_table(raw: Sequence[StagedWell], qc: Sequence[StagedWell]) -> str:
    """Per-well raw vs QC-remediated row accounting and per-curve masked counts."""
    rows: list[list[str]] = []
    for r, q in zip(raw, qc, strict=True):
        rc, qcnt = r.counts, q.counts
        rows.append([
            latex_escape(r.name.replace("_", " ")), str(rc.raw_rows),
            str(rc.surface_rows_dropped), str(rc.staged_rows),
            str(qcnt.severe_washout_rows_dropped),
            *[str(qcnt.masked_values.get(c, 0)) for c in QC_MASKED_CURVES],
            str(qcnt.staged_rows), f"{rc.toc_rows_staged}/{qcnt.toc_rows_staged}",
            f"{q.bit_size_in:g}",
        ])
    header = ["Well", "Raw rows", "Surface", "Raw staged", "Washout",
              *[f"{_MASK_HEADS[c]}" for c in QC_MASKED_CURVES], "QC staged",
              "TOC raw/QC", "BS (in)"]
    notes = [
        ("Surface: rows at DEPTH <= 0 m dropped in both runs. Washout: rows with "
         f"CALI/BS >= {WASHOUT_SEVERE_RATIO} dropped (goldwyer_qc_remediated only). "
         "GR..TOC: values NaN-masked as outside SPEC 2.2 physical bounds "
         "(goldwyer_qc_remediated only). TOC raw/QC: depth-matched Rock-Eval samples "
         "staged in goldwyer_raw_preflight / goldwyer_qc_remediated."),
    ]
    return _table(
        "Goldwyer benchmark staging: raw (goldwyer_raw_preflight) versus QC-remediated "
        "(goldwyer_qc_remediated) inputs, exact per-well counts",
        "tab:goldwyer-staging", "l" + "r" * (len(header) - 1), header, rows, notes,
    )


def raw_preflight_table(gate: RedTeamGateResult, protocol: str,
                        wells: Sequence[LoadedWell]) -> str:
    """Raw-run preflight borehole QA outcome: bounds per column and washouts per well."""
    rows: list[list[str]] = []
    for column, stats in gate.checks.physical_bounds.column_stats.items():
        rows.append([latex_escape(column), "physical bounds",
                     str(stats.out_of_bounds_count), "pass" if stats.passed else "FAIL"])
    for well in wells:
        severities = [i.severity for i in well.washout.intervals]
        severe = severities.count("severe")
        rows.append([latex_escape(well.well_id), "washout (severe/moderate/minor)",
                     f"{severe}/{severities.count('moderate')}/{severities.count('minor')}",
                     "FAIL" if severe else "pass"])
    return _table(
        f"goldwyer_raw_preflight preflight borehole QA gate (Protocol {protocol}): Data Grade "
        f"{gate.data_grade}, blocking codes: {', '.join(gate.blocking_codes) or 'none'}",
        "tab:goldwyer-raw-preflight", "llrl", ["Item", "Check", "Count", "Result"], rows,
    )


def dual_protocol_table(report: DualProtocolReport) -> str:
    rows: list[list[str]] = []
    champion = report.champion.model_type
    for c in report.candidates:
        a, b = c.protocol_a.metrics.pooled_oof, c.protocol_b.metrics.pooled_oof
        name = latex_escape(c.model_type) + (r"$^{\ast}$" if c.model_type == champion else "")
        rows.append([
            name, _num(a.rmse), _num(b.rmse), _num(a.r2.value), _num(b.r2.value),
            _num(a.coverage_90), _num(b.coverage_90), _num(b.mpiw_90),
            _num(c.optimism_gap.rmse_gap),
        ])
    header = ["Model", "RMSE A", "RMSE B", "$R^2$ A", "$R^2$ B", "Cov$_{90}$ A",
              "Cov$_{90}$ B", "MPIW B", r"$\Delta$RMSE"]
    return _table(
        "goldwyer_qc_remediated pooled out-of-fold TOC (wt%) metrics: Protocol A "
        "(row-level KFold, within-well interpolation) vs Protocol B (blind-well LOGO)",
        "tab:goldwyer-dual-protocol", "l" + "r" * 8, header, rows,
        [("* Champion: lowest Protocol B pooled-OOF RMSE. Delta RMSE = RMSE B - RMSE A "
          "(optimism gap). Coverage is nominal 90% (CV+, alpha = 0.10).")],
    )


def per_well_table(result: ProtocolResult) -> str:
    rows = [[latex_escape(s.well_id or ""), str(s.n_samples), _num(s.rmse), _num(s.mae),
             _num(s.r2.value) if s.r2.value is not None else latex_escape(s.r2.reason),
             _num(s.coverage_90), f"{s.coverage_hit_count}/{s.n_samples}", _num(s.mpiw_90)]
            for s in result.metrics.per_well]
    return _table(
        f"goldwyer_qc_remediated blind-well (Protocol B) per-well metrics, champion "
        f"{result.model_type}",
        "tab:goldwyer-per-well", "lrrrrrrr",
        ["Blind well", "n", "RMSE", "MAE", "$R^2$", "Cov$_{90}$", "Hits", "MPIW"], rows,
    )


def shap_table(explanation: ShapExplanation) -> str:
    rows = [[latex_escape(f.feature), _num(f.mean_abs_shap, 4), _num(f.mean_shap, 4)]
            for f in explanation.summary.feature_importance]
    return _table(
        f"goldwyer_qc_remediated TreeSHAP global importance, Protocol B champion "
        f"{explanation.summary.model_type} (n = {explanation.summary.n_samples})",
        "tab:goldwyer-shap", "lrr", ["Feature", "mean |SHAP|", "mean SHAP"], rows,
    )


# --------------------------------------------------------------------- figures


def _pyplot() -> Any:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update({
        "font.size": 8, "axes.edgecolor": INK_MUTED, "axes.labelcolor": INK,
        "xtick.color": INK_MUTED, "ytick.color": INK_MUTED, "text.color": INK,
        "axes.grid": True, "axes.axisbelow": True, "grid.color": GRID, "grid.linewidth": 0.5,
        "axes.spines.top": False, "axes.spines.right": False, "svg.hashsalt": "pvqa",
    })
    return plt


def save_figure(fig: Figure, path: Path) -> Path:
    fig.savefig(path, dpi=FIGURE_DPI, metadata={"Software": None}, facecolor="white",
                bbox_inches="tight")
    _pyplot().close(fig)
    return path


def depth_profile_figure(well: LoadedWell, result: ProtocolResult, staged: StagedWell,
                         predictors: Sequence[str], path: Path) -> Path:
    """Log tracks plus measured vs blind-well (Protocol B OOF) TOC with 90% intervals."""
    plt = _pyplot()
    rows = [r for r in result.oof_predictions if r.well_id == well.well_id]
    depths = np.asarray([r.depth_m for r in rows])
    top, base = (float(depths.min()) - 25.0, float(depths.max()) + 25.0) if rows else (
        float(well.frame[DEPTH_COLUMN].min()), float(well.frame[DEPTH_COLUMN].max()))
    frame = well.frame[(well.frame[DEPTH_COLUMN] >= top) & (well.frame[DEPTH_COLUMN] <= base)]
    tracks = [p for p in predictors if p in frame.columns]
    fig, axes = plt.subplots(1, len(tracks) + 1, sharey=True,
                             figsize=(1.35 * (len(tracks) + 1) + 1.2, 6.0),
                             gridspec_kw={"width_ratios": [1] * len(tracks) + [1.8]})
    for ax, name in zip(axes, tracks, strict=False):
        ax.plot(frame[name], frame[DEPTH_COLUMN], color=TRACK_COLORS.get(name, INK),
                linewidth=0.6)
        ax.set_xlabel(f"{name}\n({TRACK_UNITS.get(name, '')})")
        ax.xaxis.set_label_position("top")
    toc_ax = axes[-1]
    if rows:
        pred = np.asarray([r.prediction for r in rows])
        lower = np.asarray([r.lower_90 for r in rows])
        upper = np.asarray([r.upper_90 for r in rows])
        toc_ax.hlines(depths, lower, upper, color=BAND_PRED, linewidth=2.0,
                      label="90% CV+ interval")
        toc_ax.scatter(pred, depths, s=10, color=SERIES_PRED, zorder=3,
                       label=f"Blind-well prediction ({result.model_type})")
        toc_ax.scatter([r.measured_toc for r in rows], depths, s=12, marker="D",
                       facecolor="white", edgecolor=SERIES_MEAS, linewidth=1.0, zorder=4,
                       label="Measured Rock-Eval TOC")
    removed = [d for d in staged.dropped_washout_depths_m if top <= d <= base]
    if removed:
        toc_ax.scatter(np.zeros(len(removed)), removed, marker="_", s=30, color=CRITICAL,
                       zorder=2, label=f"QC: severe-washout rows removed ({len(removed)})")
    toc_ax.set_xlabel("TOC (wt%)")
    toc_ax.xaxis.set_label_position("top")
    toc_ax.legend(loc="lower center", bbox_to_anchor=(0.5, -0.24), frameon=False,
                  fontsize=6.5)
    axes[0].set_ylabel("Depth (m)")
    axes[0].set_ylim(base, top)
    fig.suptitle(f"{staged.name.replace('_', ' ')} ({well.well_id}) - goldwyer_qc_remediated, "
                 "Protocol B blind-well OOF",
                 fontsize=9, color=INK)
    return save_figure(fig, path)


def shap_global_figure(explanation: ShapExplanation, path: Path) -> Path:
    plt = _pyplot()
    importance = list(reversed(explanation.summary.feature_importance))
    fig, ax = plt.subplots(figsize=(4.2, 0.35 * len(importance) + 1.0))
    values = [f.mean_abs_shap for f in importance]
    ax.barh([f.feature for f in importance], values, color=SERIES_PRED, height=0.6)
    for y, v in enumerate(values):
        ax.text(v, y, f" {v:.3f}", va="center", fontsize=7, color=INK)
    ax.set_xlabel("mean |SHAP| (TOC wt%)")
    ax.grid(axis="y", visible=False)
    ax.set_title(f"Global TreeSHAP importance - {explanation.summary.model_type} "
                 "(Protocol B champion)", fontsize=8)
    return save_figure(fig, path)


def shap_per_well_figure(explanation: ShapExplanation, path: Path) -> Path:
    plt = _pyplot()
    wells = explanation.summary.per_well
    order = [f.feature for f in explanation.summary.feature_importance]
    fig, axes = plt.subplots(1, len(wells), sharex=True, sharey=True,
                             figsize=(1.9 * len(wells) + 0.8, 0.32 * len(order) + 1.2))
    axes_list = list(np.atleast_1d(axes))
    xmax = max(f.mean_abs_shap for w in wells for f in w.feature_importance)
    for ax, well in zip(axes_list, wells, strict=True):
        by_name = {f.feature: f.mean_abs_shap for f in well.feature_importance}
        ax.barh(list(reversed(order)), [by_name.get(f, 0.0) for f in reversed(order)],
                color=SERIES_PRED, height=0.6)
        ax.set_title(f"{well.well_id} (n={well.n_samples})", fontsize=7.5)
        ax.set_xlim(0, xmax * 1.1)
        ax.grid(axis="y", visible=False)
    axes_list[0].set_xlabel("mean |SHAP|")
    fig.suptitle("Per-well TreeSHAP importance (Protocol B champion)", fontsize=8.5)
    return save_figure(fig, path)


def staged_caliper_ratio(stage: StagedWell) -> tuple[FloatArray, FloatArray]:
    """``(depth_m, CALI / bit size)`` from the staged LAS bytes - the *unmasked* caliper
    the SPEC 2.5 washout classifier sees (the loader frame NaN-masks CALI outside
    [4, 24] in, which would hide slimhole calipers)."""
    import io

    import lasio  # type: ignore[import-untyped]

    las = lasio.read(io.StringIO(stage.las_bytes.decode("ascii")), null_policy="none")
    depth = np.asarray(las.index, dtype=np.float64)
    cali = np.asarray(las["CALI"], dtype=np.float64)
    cali = np.where(np.isfinite(cali) & (cali > 0), cali, np.nan)
    return depth, cali / stage.bit_size_in


def raw_preflight_figure(wells: Sequence[LoadedWell], staged: Sequence[StagedWell],
                         predictors: Sequence[str], path: Path) -> Path:
    """Caliper ratio per raw-staged well with the severe threshold and flagged intervals."""
    plt = _pyplot()
    fig, axes = plt.subplots(1, len(wells), figsize=(1.9 * len(wells) + 0.6, 6.0))
    axes_arr = np.atleast_1d(axes)
    gated = {*predictors, TARGET_COLUMN}
    for ax, well, stage in zip(axes_arr, wells, staged, strict=True):
        depth, ratio = staged_caliper_ratio(stage)
        ax.plot(ratio, depth, color=INK_MUTED, linewidth=0.5, label="CALI / BS")
        ax.axvline(WASHOUT_SEVERE_RATIO, color=CRITICAL, linewidth=0.8, linestyle="--",
                   label=f"severe ratio {WASHOUT_SEVERE_RATIO}")
        severe = [i for i in well.washout.intervals if i.severity == "severe"]
        for n, interval in enumerate(severe):
            ax.axhspan(interval.start_depth_m, interval.end_depth_m, color=CRITICAL,
                       alpha=0.25, linewidth=0,
                       label="severe interval (run >= 1.1, peak >= 1.5)" if n == 0 else None)
        oob = {k: v for k, v in well.validation.out_of_bounds_counts.items()
               if v and k in gated}
        ax.set_title(f"{stage.name.replace('_', ' ')} ({well.well_id})\n"
                     f"severe washouts: {len(severe)}\n"
                     + ("bounds: " + ", ".join(f"{k} {v}" for k, v in oob.items())
                        if oob else "bounds: pass"), fontsize=6.5)
        ax.set_xlim(0.0, 2.5)
        ax.set_xlabel(f"CALI / BS (BS {stage.bit_size_in:g} in)")
        ax.invert_yaxis()
    axes_arr[0].set_ylabel("Depth (m)")
    handles: dict[str, Any] = {}
    for ax in axes_arr:
        for handle, label in zip(*ax.get_legend_handles_labels(), strict=True):
            handles.setdefault(label, handle)
    fig.legend(list(handles.values()), list(handles), loc="lower center", ncol=3,
               fontsize=6.5, frameon=False, bbox_to_anchor=(0.5, -0.03))
    fig.suptitle("goldwyer_raw_preflight: preflight borehole QA defects (Data Grade D)",
                 fontsize=9)
    return save_figure(fig, path)
