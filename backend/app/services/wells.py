"""Well registry (SPEC 3.4.2): create + tenant-scoped lookup, audited as ``well.create``."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import date
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.db.models import Well, WellCurves
from backend.app.db.session import tenant_transaction
from backend.app.petrophysics.mnemonics import physical_well_key
from backend.app.runtime import Runtime
from backend.app.services import ledger
from backend.app.services.context import Principal
from backend.app.services.errors import ServiceError, not_found


@dataclass(frozen=True)
class WellSpec:
    well_id: str
    well_name: str
    field_name: str | None = None
    operator: str | None = None
    spud_date: date | None = None
    latitude: float | None = None
    longitude: float | None = None
    kb_elevation_m: float | None = None
    total_depth_m: float | None = None
    osdu_well_id: str | None = None
    metadata: dict[str, Any] | None = None


def _conflict(well_id: str) -> ServiceError:
    return ServiceError("CONFLICT", f"Well with well_id '{well_id}' already exists",
                        [{"field": "well_id", "issue": "already exists in this partition"}])


def find_well(session: Session, tenant_id: str, well_id: str) -> Well | None:
    return session.execute(
        select(Well).where(Well.tenant_id == tenant_id, Well.well_id == well_id)
    ).scalar_one_or_none()


def require_well(session: Session, tenant_id: str, well_id: str) -> Well:
    well = find_well(session, tenant_id, well_id)
    if well is None:
        raise not_found()
    return well


def latest_curves(session: Session, tenant_id: str, well_fk: uuid.UUID) -> WellCurves | None:
    return session.execute(
        select(WellCurves).where(WellCurves.tenant_id == tenant_id,
                                 WellCurves.well_fk == well_fk)
        .order_by(WellCurves.curve_version.desc()).limit(1)
    ).scalar_one_or_none()


def create_well(runtime: Runtime, principal: Principal, spec: WellSpec) -> Well:
    tenant = principal.tenant_id
    now = runtime.clock()
    well = Well(
        id=uuid.uuid4(), tenant_id=tenant, well_id=spec.well_id,
        physical_well_key=physical_well_key(spec.well_id) or spec.well_id.upper(),
        well_name=spec.well_name, field_name=spec.field_name, operator=spec.operator,
        spud_date=spec.spud_date, latitude=spec.latitude, longitude=spec.longitude,
        kb_elevation_m=spec.kb_elevation_m, total_depth_m=spec.total_depth_m,
        osdu_well_id=spec.osdu_well_id, metadata_json=dict(spec.metadata or {}),
        created_at=now, updated_at=now,
    )
    try:
        with tenant_transaction(runtime.session_factory, tenant) as session:
            if find_well(session, tenant, spec.well_id) is not None:
                raise _conflict(spec.well_id)
            session.add(well)
            session.flush()
            ledger.append(
                runtime, session, tenant_id=tenant, actor_id=principal.actor_id,
                action="well.create", resource_type="well", resource_id=well.id,
                payload={"well_id": well.well_id, "well_name": well.well_name,
                         "physical_well_key": well.physical_well_key},
                event=ledger.event_id(well.id, "well.create"),
            )
    except IntegrityError:  # concurrent create of the same well_id
        raise _conflict(spec.well_id) from None
    return well


def get_well(runtime: Runtime, principal: Principal, well_id: str) -> Well:
    with tenant_transaction(runtime.session_factory, principal.tenant_id) as session:
        return require_well(session, principal.tenant_id, well_id)
