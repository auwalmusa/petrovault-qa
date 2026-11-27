"""Experiment routes (SPEC 3.4.4): submit, status/results, cancel, predictions, SHAP,
script-bundle and certificate exports."""

from __future__ import annotations

import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query, status
from fastapi.responses import Response

from backend.app.api.deps import IdempotencyDep, PrincipalDep, RuntimeDep
from backend.app.api.errors import NO_STORE
from backend.app.api.v1.schemas import (
    WELL_ID_PATTERN,
    AssuranceSummary,
    CancelResponse,
    CertificateResponse,
    ExperimentAccepted,
    ExperimentCreate,
    ExperimentResponse,
    PredictionOut,
    PredictionsResponse,
    ScriptExportResponse,
)
from backend.app.db.models import Experiment
from backend.app.ml.contracts import NOMINAL_COVERAGE, evaluation_label
from backend.app.services import experiments, exports
from backend.app.services.errors import ServiceError

router = APIRouter(tags=["experiments"])


def _assurance(metrics: dict[str, Any], protocol: str) -> AssuranceSummary | None:
    gate = (metrics.get("assurance") or {}).get(protocol)
    if not gate:
        return None
    checks = gate["checks"]
    return AssuranceSummary(
        data_grade=gate["data_grade"], passed=gate["passed"],
        blocking_codes=list(gate["blocking_codes"]),
        flags={
            "leakage_firewall_passed": checks["leakage_firewall"]["passed"],
            "blocked_columns": checks["leakage_firewall"]["blocked_columns"],
            "physical_bounds_passed": checks["physical_bounds"]["passed"],
            "blind_well_integrity": checks["blind_well_integrity"]["status"],
            "severe_washout_intervals": checks["washout_analysis"]["severe_intervals"],
            "drift_flags": [
                {"feature": f["feature"], "drift_severity": f["drift_severity"],
                 "drifted": f["drifted"]}
                for f in checks["covariate_drift"]["drift_flags"]
            ],
        },
    )


def _experiment_out(experiment: Experiment, manifest_sha: str) -> ExperimentResponse:
    metrics = experiment.metrics_json or {}
    shap = metrics.get("shap")
    return ExperimentResponse(
        id=experiment.id, experiment_name=experiment.experiment_name,
        protocol=experiment.protocol, model_type=experiment.model_type,
        status=experiment.status, holdout_well_id=experiment.holdout_well_id,
        evaluation_label=evaluation_label("B" if experiment.protocol == "B" else "A"),
        predictor_columns=list(experiment.predictor_columns),
        input_manifest_sha256=manifest_sha,
        metrics=metrics.get("metrics"), conformal=metrics.get("conformal"),
        optimism_gap=metrics.get("optimism_gap"),
        shap_summary={"feature_importance": shap["feature_importance"],
                      "base_value": shap["base_value"], "n_samples": shap["n_samples"],
                      "features": shap["features"]} if shap else None,
        assurance=_assurance(metrics, experiment.protocol),
        export=metrics.get("export"),
        error_code=experiment.error_code, error_message=experiment.error_message,
        created_at=experiment.created_at, started_at=experiment.started_at,
        completed_at=experiment.completed_at,
    )


@router.post("/experiments", status_code=status.HTTP_202_ACCEPTED,
             response_model=ExperimentAccepted)
def create_experiment(body: ExperimentCreate, runtime: RuntimeDep, principal: PrincipalDep,
                      key: IdempotencyDep) -> ExperimentAccepted:
    spec = experiments.ExperimentSpec(
        experiment_name=body.experiment_name, protocol=body.protocol,
        model_type=body.model_type, random_seed=body.random_seed,
        well_ids=list(body.well_ids), holdout_well_id=body.holdout_well_id,
        predictor_columns=list(body.predictor_columns),
        hyperparameters=dict(body.hyperparameters), conformal_alpha=body.conformal_alpha,
    )
    experiment, _ = experiments.accept_experiment(runtime, principal, spec, key)
    _, manifest = experiments.get_experiment(runtime, principal, experiment.id)
    return ExperimentAccepted(
        id=experiment.id, experiment_name=experiment.experiment_name,
        # Replays return the original acceptance body, never the live status.
        status="pending",
        input_manifest_sha256=manifest.manifest_sha256, created_at=experiment.created_at,
        message="Experiment queued for execution",
    )


@router.get("/experiments/{experiment_id}", response_model=ExperimentResponse,
            response_model_exclude_none=True)
def get_experiment(experiment_id: uuid.UUID, runtime: RuntimeDep,
                   principal: PrincipalDep) -> ExperimentResponse:
    experiment, manifest = experiments.get_experiment(runtime, principal, experiment_id)
    return _experiment_out(experiment, manifest.manifest_sha256)


@router.post("/experiments/{experiment_id}/cancel", response_model=CancelResponse)
def cancel_experiment(experiment_id: uuid.UUID, runtime: RuntimeDep,
                      principal: PrincipalDep) -> CancelResponse:
    experiment = experiments.cancel(runtime, principal, experiment_id)
    return CancelResponse(id=experiment.id, status=experiment.status,
                          completed_at=experiment.completed_at)


@router.get("/experiments/{experiment_id}/predictions", response_model=PredictionsResponse)
def get_predictions(
    experiment_id: uuid.UUID, runtime: RuntimeDep, principal: PrincipalDep,
    set_: Annotated[Literal["oof", "holdout"], Query(alias="set")] = "oof",
    well_id: Annotated[str | None, Query(pattern=WELL_ID_PATTERN)] = None,
) -> PredictionsResponse:
    experiment, rows = experiments.predictions(runtime, principal, experiment_id, set_,
                                               well_id)
    depths = [float(r["depth_m"]) for r in rows]
    return PredictionsResponse(
        experiment_id=experiment.id, set=set_, holdout_well_id=experiment.holdout_well_id,
        evaluation_label=evaluation_label("B" if experiment.protocol == "B" else "A"),
        predictions=[PredictionOut.model_validate(r) for r in rows],
        summary={"row_count": len(rows),
                 "depth_range": [min(depths), max(depths)] if depths else None,
                 "nominal_coverage": NOMINAL_COVERAGE},
    )


@router.get("/experiments/{experiment_id}/shap")
def get_shap(
    experiment_id: uuid.UUID, runtime: RuntimeDep, principal: PrincipalDep,
    scope: Literal["global", "well"] = "global",
    well_id: Annotated[str | None, Query(pattern=WELL_ID_PATTERN)] = None,
) -> dict[str, Any]:
    if scope == "well":
        if well_id is None:
            raise ServiceError("VALIDATION_ERROR", "Request validation failed",
                               [{"field": "well_id", "issue": "required when scope=well"}])
        rows = experiments.shap_well(runtime, principal, experiment_id, well_id)
        return {"experiment_id": str(experiment_id), "scope": "well", "well_id": well_id,
                "shap_values": rows}
    summary = experiments.shap_summary(runtime, principal, experiment_id)
    return {
        "experiment_id": str(experiment_id), "scope": "global",
        "base_value": summary["base_value"],
        "feature_importance": summary["feature_importance"],
        "shap_values_summary": {"total_samples": summary["n_samples"],
                                "features": summary["features"]},
    }


@router.get("/experiments/{experiment_id}/export/script",
            response_model=ScriptExportResponse)
def export_script(experiment_id: uuid.UUID, runtime: RuntimeDep, principal: PrincipalDep,
                  include_real_rows: bool = False) -> ScriptExportResponse:
    result = exports.export_script(runtime, principal, experiment_id,
                                   include_real_rows=include_real_rows)
    return ScriptExportResponse(experiment_id=result.experiment_id, files=result.files,
                                verification=result.verification)


@router.get("/experiments/{experiment_id}/export/certificate",
            response_model=CertificateResponse,
            responses={200: {"content": {"application/pdf": {}}}})
def export_certificate(experiment_id: uuid.UUID, runtime: RuntimeDep,
                       principal: PrincipalDep,
                       format: Literal["pdf", "json"] = "pdf") -> Response | CertificateResponse:
    result = exports.export_certificate(runtime, principal, experiment_id, format)
    if format == "json":
        return CertificateResponse(certificate=result.certificate)
    return Response(
        content=result.pdf, media_type="application/pdf",
        headers={"Cache-Control": NO_STORE,
                 "Content-Disposition":
                     f'attachment; filename="certificate-{experiment_id}.pdf"'},
    )
