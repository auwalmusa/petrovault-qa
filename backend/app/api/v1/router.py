"""Versioned ``/api/v1`` router.

Only the health probes are public. Every other router is mounted behind the
:func:`~backend.app.api.deps.principal` dependency, so a route added later is
authenticated and - until it is registered in the SPEC 3.2.3 matrix
(:mod:`backend.app.api.authorization`) - denied with 403 for every role.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from backend.app.api.deps import principal
from backend.app.api.errors import API_PREFIX
from backend.app.api.v1 import audit, experiments, health, wells

api_router = APIRouter(prefix=API_PREFIX)
api_router.include_router(health.router)
for _data_router in (wells.router, experiments.router, audit.router):
    api_router.include_router(_data_router, dependencies=[Depends(principal)])
