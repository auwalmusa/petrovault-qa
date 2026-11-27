"""Well registry and curve-ingest routes (SPEC 3.4.2, 3.4.3)."""

from __future__ import annotations

import uuid
from typing import Annotated, Final

from fastapi import APIRouter, File, Form, Path, Request, UploadFile, status
from starlette.concurrency import run_in_threadpool

from backend.app.api.deps import IdempotencyDep, PrincipalDep, RuntimeDep
from backend.app.api.upload_limit import MULTIPART_OVERHEAD, too_large_details
from backend.app.api.v1.schemas import (
    WELL_ID_PATTERN,
    ErrorBody,
    IngestAccepted,
    IngestForm,
    IngestJobResponse,
    IngestValidation,
    WellCreate,
    WellResponse,
)
from backend.app.db.models import Well
from backend.app.services import ingest, wells
from backend.app.services.errors import ServiceError

router = APIRouter(tags=["wells"])

_CHUNK: Final = 1024 * 1024
WellIdPath = Annotated[str, Path(pattern=WELL_ID_PATTERN)]


def _too_large(limit: int) -> ServiceError:
    return ServiceError("PAYLOAD_TOO_LARGE", "File exceeds size limit",
                        too_large_details(limit))


def _well_out(well: Well) -> WellResponse:
    return WellResponse(id=well.id, well_id=well.well_id, well_name=well.well_name,
                        tenant_id=well.tenant_id, created_at=well.created_at)


@router.post("/wells", status_code=status.HTTP_201_CREATED, response_model=WellResponse)
def create_well(body: WellCreate, runtime: RuntimeDep, principal: PrincipalDep) -> WellResponse:
    well = wells.create_well(runtime, principal, wells.WellSpec(
        well_id=body.well_id, well_name=body.well_name, field_name=body.field_name,
        operator=body.operator, spud_date=body.spud_date, latitude=body.latitude,
        longitude=body.longitude, kb_elevation_m=body.kb_elevation_m,
        total_depth_m=body.total_depth_m, osdu_well_id=body.osdu_well_id,
        metadata=body.metadata,
    ))
    return _well_out(well)


@router.get("/wells/{well_id}", response_model=WellResponse)
def get_well(well_id: WellIdPath, runtime: RuntimeDep, principal: PrincipalDep) -> WellResponse:
    return _well_out(wells.get_well(runtime, principal, well_id))


async def _read_limited(upload: UploadFile, limit: int) -> bytes:
    chunks: list[bytes] = []
    size = 0
    while chunk := await upload.read(_CHUNK):
        size += len(chunk)
        if size > limit:
            raise _too_large(limit)
        chunks.append(chunk)
    return b"".join(chunks)


@router.post("/wells/{well_id}/curves/ingest", status_code=status.HTTP_202_ACCEPTED,
             response_model=IngestAccepted)
async def ingest_curves(
    request: Request,
    well_id: WellIdPath,
    runtime: RuntimeDep,
    principal: PrincipalDep,
    key: IdempotencyDep,
    file: Annotated[UploadFile, File()],
    file_format: Annotated[str, Form()],
    depth_unit: Annotated[str, Form()] = "m",
    null_value: Annotated[str | None, Form()] = None,
    bit_size_in: Annotated[str | None, Form()] = None,
) -> IngestAccepted:
    limit = runtime.settings.max_upload_bytes
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit + MULTIPART_OVERHEAD:
        raise _too_large(limit)
    form = IngestForm.model_validate({
        "file_format": file_format, "depth_unit": depth_unit,
        **({"null_value": null_value} if null_value not in (None, "") else {}),
        **({"bit_size_in": bit_size_in} if bit_size_in not in (None, "") else {}),
    })
    body = await _read_limited(file, limit)
    request_fields = ingest.IngestRequest(
        file_format=form.file_format, depth_unit=form.depth_unit,
        null_value=form.null_value, bit_size_in=form.bit_size_in,
        filename=ingest.sanitize_filename(file.filename),
    )
    job, well, _ = await run_in_threadpool(
        ingest.accept_ingest, runtime, principal, well_id=well_id, body=body,
        request=request_fields, idempotency_key=key,
    )
    # A replay returns the original acceptance body (the job was accepted as
    # ``pending``), never the job's live status - poll ``/ingest/jobs/{id}`` for that.
    return IngestAccepted(job_id=job.id, status="pending", well_id=well.well_id,
                          raw_sha256=job.raw_sha256, message="Curve ingest job queued")


@router.get("/ingest/jobs/{job_id}", response_model=IngestJobResponse,
            response_model_exclude_none=True)
def get_ingest_job(job_id: uuid.UUID, runtime: RuntimeDep,
                   principal: PrincipalDep) -> IngestJobResponse:
    job, well, curves = ingest.get_job(runtime, principal, job_id)
    validation = job.validation_result_json or {}
    return IngestJobResponse(
        job_id=job.id, status=job.status, well_id=well.well_id,
        curve_version=curves.curve_version if curves else None,
        sha256=curves.sha256_hash if curves else None,
        validation=IngestValidation(
            row_count=int(validation["row_count"]),
            available_mnemonics=list(validation["available_mnemonics"]),
            dropped_columns=list(validation["dropped_columns"]),
            blocked_columns=list(validation["blocked_columns"]),
            warnings=list(validation["warnings"]),
        ) if validation else None,
        error=ErrorBody.model_validate(job.error_json) if job.error_json else None,
        created_at=job.created_at, completed_at=job.completed_at,
    )
