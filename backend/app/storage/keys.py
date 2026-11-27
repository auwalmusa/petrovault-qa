"""Bucket names and object-key layouts (docs/SPEC.md Sections 1.2.1-1.2.2).

Keys are derived only from DB-resolved identifiers (verified tenant, sanitized business
well id, server-generated UUIDs, fencing tokens and SHA-256 digests); clients never
supply object keys, and client filenames never form part of a key.
"""

from __future__ import annotations

import re
import uuid
from typing import Final, Literal

RAW_BUCKET: Final = "petrovault-raw"
CURVES_BUCKET: Final = "petrovault-curves"
MODELS_BUCKET: Final = "petrovault-models"
SHAP_BUCKET: Final = "petrovault-shap"
CERTS_BUCKET: Final = "petrovault-certs"
EXPORTS_BUCKET: Final = "petrovault-exports"
ANCHORS_BUCKET: Final = "petrovault-ledger-anchors"
ALL_BUCKETS: Final = (RAW_BUCKET, CURVES_BUCKET, MODELS_BUCKET, SHAP_BUCKET, CERTS_BUCKET,
                      EXPORTS_BUCKET, ANCHORS_BUCKET)

_SAFE_SEGMENT: Final = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SHA256: Final = re.compile(r"^[0-9a-f]{64}$")
_EXPORT_FILE: Final = re.compile(r"^[A-Za-z0-9_]+\.[a-z]+$")


def _segment(value: str) -> str:
    if not _SAFE_SEGMENT.fullmatch(value):
        raise ValueError("unsafe object-key segment")
    return value


def raw_key(tenant_id: str, well_id: str, job_id: uuid.UUID, sha256: str,
            extension: Literal["las", "csv"]) -> str:
    if not _SHA256.fullmatch(sha256):
        raise ValueError("invalid sha256")
    return (f"{_segment(tenant_id)}/wells/{_segment(well_id)}/raw/{job_id}/"
            f"{sha256}.{extension}")


def curves_key(tenant_id: str, well_id: str, version: int) -> str:
    if version < 1:
        raise ValueError("curve versions start at 1")
    return f"{_segment(tenant_id)}/wells/{_segment(well_id)}/v{version}/curves.parquet"


def attempt_prefix(tenant_id: str, experiment_id: uuid.UUID, lease_token: int) -> str:
    return f"{_segment(tenant_id)}/experiments/{experiment_id}/attempts/{lease_token}/"


def export_key(tenant_id: str, experiment_id: uuid.UUID, filename: str) -> str:
    if not _EXPORT_FILE.fullmatch(filename):
        raise ValueError("invalid export filename")
    return f"{_segment(tenant_id)}/experiments/{experiment_id}/{filename}"


def certificate_key(tenant_id: str, experiment_id: uuid.UUID,
                    fmt: Literal["pdf", "json"]) -> str:
    return f"{_segment(tenant_id)}/experiments/{experiment_id}/certificate.{fmt}"
