"""Normalized-curve Parquet codec (docs/SPEC.md Section 1.2.3).

The file footer carries the SPEC 1.2.3 OSDU-aligned metadata plus an additive
``petrovault:well_profile`` document (validation result, washout analysis, header
identity, source mnemonics, LAS version, bit size). Workers rebuild the exact
:class:`LoadedWell` the assurance gate and ML pipeline consume from the frozen,
SHA-256-verified Parquet object alone - never from mutable DB state. The Parquet
SHA-256 is never embedded (a file cannot contain its own hash).

Encoding is deterministic for a given pyarrow version (no pandas index, fixed
compression, fixed metadata ordering), so re-encoding the same well yields the same
bytes and the same content address.
"""

from __future__ import annotations

import io
import json
from datetime import datetime
from typing import Any, Final

import pandas as pd  # type: ignore[import-untyped]
import pyarrow as pa  # type: ignore[import-untyped]
import pyarrow.parquet as pq  # type: ignore[import-untyped]

from backend.app.assurance.ledger import format_timestamp
from backend.app.petrophysics.contracts import (
    NULL_VALUE,
    CurveValidationResult,
    WashoutAnalysis,
    WellIdentity,
)
from backend.app.petrophysics.loader import LoadedWell

PROFILE_KEY: Final = b"petrovault:well_profile"
PROFILE_VERSION: Final = 1


class ParquetDecodeError(ValueError):
    """The object is not a PetroVault normalized-curve Parquet file."""


def _profile(well: LoadedWell) -> dict[str, Any]:
    return {
        "profile_version": PROFILE_VERSION,
        "well_id": well.well_id,
        "physical_well_key": well.physical_well_key,
        "las_version": well.las_version,
        "bit_size_in": well.bit_size_in,
        "validation": well.validation.model_dump(mode="json"),
        "washout": well.washout.model_dump(mode="json"),
        "error_codes": list(well.error_codes),
        "identity": well.identity.model_dump(mode="json") if well.identity else None,
        "source_curves": list(well.source_curves),
        "curve_version": well.curve_version,
    }


def encode_well(well: LoadedWell, *, version: int, created_at: datetime,
                osdu_welllog_id: str = "") -> bytes:
    columns = [str(c) for c in well.frame.columns]
    metadata = {
        b"osdu:welllog:id": osdu_welllog_id.encode(),
        b"osdu:welllog:wellId": well.well_id.encode(),
        b"osdu:welllog:curveMnemonics": json.dumps(columns).encode(),
        b"osdu:welllog:depthUnit": b"m",
        b"osdu:welllog:nullValue": json.dumps(NULL_VALUE).encode(),
        b"petrovault:version": str(version).encode(),
        b"petrovault:createdAt": format_timestamp(created_at).encode(),
        PROFILE_KEY: json.dumps(_profile(well), sort_keys=True, allow_nan=False).encode(),
    }
    table = pa.Table.from_pandas(well.frame, preserve_index=False)
    table = table.replace_schema_metadata(metadata)
    sink = io.BytesIO()
    pq.write_table(table, sink, compression="snappy", write_statistics=False)
    return sink.getvalue()


def decode_well(data: bytes) -> LoadedWell:
    try:
        table = pq.read_table(io.BytesIO(data))
        raw = (table.schema.metadata or {})[PROFILE_KEY]
        profile = json.loads(raw)
    except (KeyError, ValueError, OSError, pa.ArrowException) as exc:
        raise ParquetDecodeError("not a PetroVault curve file") from exc
    if profile.get("profile_version") != PROFILE_VERSION:
        raise ParquetDecodeError("unsupported well profile version")
    frame = table.to_pandas()
    frame["WELL_ID"] = frame["WELL_ID"].astype(object)
    identity = profile["identity"]
    return LoadedWell(
        well_id=str(profile["well_id"]),
        physical_well_key=str(profile["physical_well_key"]),
        las_version=float(profile["las_version"]),
        bit_size_in=float(profile["bit_size_in"]),
        frame=frame,
        validation=CurveValidationResult.model_validate(profile["validation"]),
        washout=WashoutAnalysis.model_validate(profile["washout"]),
        error_codes=tuple(str(c) for c in profile["error_codes"]),
        identity=WellIdentity.model_validate(identity) if identity is not None else None,
        source_curves=tuple(str(c) for c in profile["source_curves"]),
        curve_version=str(profile["curve_version"]),
    )


def frame_to_parquet(frame: pd.DataFrame, metadata: dict[str, str] | None = None) -> bytes:
    """Deterministic Parquet for artifact tables (predictions, SHAP values)."""
    table = pa.Table.from_pandas(frame, preserve_index=False)
    table = table.replace_schema_metadata(
        {k.encode(): v.encode() for k, v in sorted((metadata or {}).items())}
    )
    sink = io.BytesIO()
    pq.write_table(table, sink, compression="snappy", write_statistics=False)
    return sink.getvalue()


def parquet_to_frame(data: bytes) -> pd.DataFrame:
    try:
        return pq.read_table(io.BytesIO(data)).to_pandas()
    except (ValueError, OSError, pa.ArrowException) as exc:
        raise ParquetDecodeError("unreadable parquet artifact") from exc
