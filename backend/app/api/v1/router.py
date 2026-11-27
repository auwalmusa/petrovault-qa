"""Versioned ``/api/v1`` router."""

from __future__ import annotations

from fastapi import APIRouter

from backend.app.api.errors import API_PREFIX
from backend.app.api.v1 import audit, experiments, health, wells

api_router = APIRouter(prefix=API_PREFIX)
api_router.include_router(health.router)
api_router.include_router(wells.router)
api_router.include_router(experiments.router)
api_router.include_router(audit.router)
