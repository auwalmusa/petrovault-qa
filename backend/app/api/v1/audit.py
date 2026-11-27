"""Audit ledger routes (SPEC 3.4.5): paged listing and hash-chain verification."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Query
from sqlalchemy import func, select

from backend.app.api.deps import PrincipalDep, RuntimeDep
from backend.app.api.v1.schemas import LedgerEntry, LedgerPage, VerifyRequest
from backend.app.assurance.errors import LedgerRangeError
from backend.app.assurance.ledger import format_timestamp, ledger_resource_id
from backend.app.db.models import AuditLedgerRow
from backend.app.db.session import tenant_transaction
from backend.app.services import ledger
from backend.app.services.errors import from_domain

router = APIRouter(tags=["audit"])


@router.get("/audit/ledger", response_model=LedgerPage)
def list_ledger(
    runtime: RuntimeDep, principal: PrincipalDep,
    resource_type: Annotated[str | None, Query(max_length=64)] = None,
    resource_id: uuid.UUID | None = None,
    action: Annotated[str | None, Query(max_length=64)] = None,
    since: datetime | None = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> LedgerPage:
    tenant = principal.tenant_id
    conditions: list[Any] = [AuditLedgerRow.tenant_id == tenant]
    if resource_type is not None:
        conditions.append(AuditLedgerRow.resource_type == resource_type)
    if resource_id is not None:
        conditions.append(AuditLedgerRow.resource_id == resource_id)
    if action is not None:
        conditions.append(AuditLedgerRow.action == action)
    if since is not None:
        conditions.append(AuditLedgerRow.created_at > since)
    with tenant_transaction(runtime.session_factory, tenant) as session:
        total = session.execute(
            select(func.count()).select_from(AuditLedgerRow).where(*conditions)
        ).scalar_one()
        rows = session.execute(
            select(AuditLedgerRow).where(*conditions)
            .order_by(AuditLedgerRow.sequence).limit(limit).offset(offset)
        ).scalars().all()
        entries = [LedgerEntry(
            sequence=r.sequence, event_id=r.event_id, actor_id=r.actor_id, action=r.action,
            resource_type=r.resource_type, resource_id=r.resource_id,
            payload_hash=r.payload_hash, prev_hash=r.prev_hash, record_hash=r.record_hash,
            created_at=format_timestamp(r.created_at),
        ) for r in rows]
    return LedgerPage(entries=entries,
                      pagination={"total": int(total), "limit": limit, "offset": offset})


@router.post("/audit/ledger/verify")
def verify_ledger(runtime: RuntimeDep, principal: PrincipalDep,
                  body: VerifyRequest | None = None) -> dict[str, Any]:
    request = body or VerifyRequest()
    try:
        result = ledger.verify(runtime, principal.tenant_id, request.from_sequence,
                               request.to_sequence)
    except LedgerRangeError as exc:
        raise from_domain(exc) from None
    out: dict[str, Any] = result.model_dump(mode="json")
    out["verification_timestamp"] = format_timestamp(result.verification_timestamp)
    with tenant_transaction(runtime.session_factory, principal.tenant_id) as session:
        ledger.append(
            runtime, session, tenant_id=principal.tenant_id, actor_id=principal.actor_id,
            action="ledger.verify", resource_type="ledger",
            resource_id=ledger_resource_id(principal.tenant_id),
            payload={"valid": result.valid, "verification_scope": result.verification_scope,
                     "verified_entries": result.verified_entries,
                     "first_sequence": result.first_sequence,
                     "last_sequence": result.last_sequence,
                     "break_at_sequence": result.break_at_sequence,
                     "break_reason": result.break_reason},
        )
    return out
