"""FastAPI v1 end-to-end and error-handling tests (Sprint 3, T-13; docs/SPEC.md Section 3).

The module-scoped ``stack`` drives the real pipeline hermetically: four synthetic LAS
wells are uploaded through ``POST /wells/{id}/curves/ingest`` (raw object staged and
verified, eager Celery ingest task -> alias resolution, physical bounds, leakage
firewall -> normalized Parquet -> ``well_curves`` + hash-chained ledger), then a
Protocol B experiment is submitted (preflight gate, frozen input manifest) and executed
by the eager Celery worker (Dual-Protocol CV + MAPIE CV+ -> TreeSHAP -> signed
parity bundle + subprocess parity gate -> fenced publish -> WORM checkpoint). The
remaining tests read status/results, verify the audit chain, export the script bundle
and the signed PDF/JSON certificate, and exercise every sanitized error path.
"""

from __future__ import annotations

import base64
import itertools
import json
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi import Request
from sqlalchemy import func, select, update

from backend.app.assurance.canonical_json import canonicalize
from backend.app.codegen import BUNDLE_FILES, verify_bundle
from backend.app.db.models import AuditLedgerRow, Experiment, IngestJob, WellCurves
from backend.app.db.session import tenant_transaction
from backend.app.main import create_app
from backend.app.ml.conformal import APPROVED_MAPIE_VERSION
from backend.app.services import ingest as ingest_service
from backend.app.services.context import Principal
from backend.app.services.errors import ServiceError
from backend.app.storage.broker import sha256_hex
from backend.app.storage.keys import (
    CERTS_BUCKET,
    CURVES_BUCKET,
    EXPORTS_BUCKET,
    RAW_BUCKET,
)
from backend.tests.pv_harness import (
    OTHER_TENANT,
    PACK,
    PREDICTORS,
    SYNTHETIC_WELLS,
    TENANT,
    Stack,
    create_well,
    experiment_body,
    ingest_pack_well,
    make_stack,
    strip_volatile,
    upload,
)

LEAK_MARKERS = ("Traceback", "File \"", ".py", "sqlalchemy", "botocore", "petrovault-raw/",
                "SELECT ", "Exception")


def assert_sanitized(text: str) -> None:
    for marker in LEAK_MARKERS:
        assert marker not in text, marker


def assert_envelope(response: Any, status: int, code: str) -> dict[str, Any]:
    assert response.status_code == status, response.text
    body: dict[str, Any] = response.json()
    assert set(body) == {"error"}
    assert set(body["error"]) == {"code", "message", "request_id", "timestamp", "details"}
    assert body["error"]["code"] == code
    uuid.UUID(body["error"]["request_id"])
    assert_sanitized(response.text)
    return body


# ============================================================ end-to-end fixture


@pytest.fixture(scope="module")
def stack(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Stack]:
    st = make_stack(tmp_path_factory.mktemp("e2e"), wheelhouse=True)
    st.ids["ingest_jobs"] = {w: ingest_pack_well(st, w) for w in SYNTHETIC_WELLS}
    response = st.client.post(
        "/api/v1/experiments", headers=st.headers(key="exp-b-1"),
        json=experiment_body(SYNTHETIC_WELLS, holdout="SYN_WELL_04"),
    )
    assert response.status_code == 202, response.text
    st.ids["accepted"] = response.json()
    st.ids["experiment"] = response.json()["id"]
    yield st


def _experiment(stack: Stack) -> dict[str, Any]:
    response = stack.client.get(f"/api/v1/experiments/{stack.ids['experiment']}",
                                headers=stack.headers())
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


# ============================================================ ingest -> parquet -> ledger


def test_ingest_jobs_succeed_and_store_verified_parquet(stack: Stack) -> None:
    for well_id, job_id in stack.ids["ingest_jobs"].items():
        response = stack.client.get(f"/api/v1/ingest/jobs/{job_id}", headers=stack.headers())
        assert response.status_code == 200
        assert response.headers["Cache-Control"] == "private, no-store"
        body = response.json()
        assert body["status"] == "succeeded"
        assert body["well_id"] == well_id and body["curve_version"] == 1
        assert "MEASURED_TOC" in body["validation"]["available_mnemonics"]
        assert body["validation"]["blocked_columns"] == []
        key = f"{TENANT}/wells/{well_id}/v1/curves.parquet"
        (version,) = stack.store.versions(CURVES_BUCKET, key)
        assert sha256_hex(version.body) == body["sha256"]
    raw_keys = stack.store.keys(RAW_BUCKET)
    assert len(raw_keys) == 4 and all(k.startswith(f"{TENANT}/wells/") for k in raw_keys)
    with tenant_transaction(stack.runtime.session_factory, TENANT) as session:
        rows = session.execute(select(WellCurves)).scalars().all()
        assert {r.sha256_hash for r in rows} == {
            sha256_hex(stack.store.versions(CURVES_BUCKET, r.minio_key)[0].body)
            for r in rows
        }


def test_experiment_completed_with_metrics_conformal_shap_and_assurance(stack: Stack) -> None:
    accepted = stack.ids["accepted"]
    assert accepted["status"] == "pending" and len(accepted["input_manifest_sha256"]) == 64
    body = _experiment(stack)
    assert body["status"] == "completed", body
    assert body["protocol"] == "B" and body["evaluation_label"] == "blind_well"
    assert body["holdout_well_id"] == "SYN_WELL_04"
    assert body["predictor_columns"] == PREDICTORS
    metrics = body["metrics"]
    pooled = metrics["pooled_oof"]
    assert pooled["n_wells"] == 3 and 0.0 <= pooled["coverage_90"] <= 1.0
    assert {w["well_id"] for w in metrics["per_well"]} == set(SYNTHETIC_WELLS[:3])
    assert metrics["holdout"]["well_id"] == "SYN_WELL_04"
    assert "nominal marginal coverage" in metrics["coverage_note"]
    assert body["conformal"]["mapie_version"] == APPROVED_MAPIE_VERSION
    assert body["conformal"]["cv_strategy"] == "LeaveOneGroupOut"
    assert body["conformal"]["alpha"] == 0.10
    features = {f["feature"] for f in body["shap_summary"]["feature_importance"]}
    assert "WELL_ID" not in features and "DEPTH_M" not in features
    assert features <= {*PREDICTORS, "DELTA_LOG_R"}
    assurance = body["assurance"]
    assert assurance["data_grade"] in {"A", "B", "C"} and assurance["passed"] is True
    assert assurance["flags"]["leakage_firewall_passed"] is True
    assert assurance["flags"]["blind_well_integrity"] == "passed"
    assert body["optimism_gap"] is not None
    assert body["export"]["parity_gate_passed"] is True
    assert body["started_at"] <= body["completed_at"]


def test_predictions_carry_bracketed_conformal_bounds(stack: Stack) -> None:
    exp = stack.ids["experiment"]
    oof = stack.client.get(f"/api/v1/experiments/{exp}/predictions", headers=stack.headers())
    holdout = stack.client.get(f"/api/v1/experiments/{exp}/predictions?set=holdout",
                               headers=stack.headers())
    assert oof.status_code == holdout.status_code == 200
    oof_rows, holdout_rows = oof.json()["predictions"], holdout.json()["predictions"]
    assert {r["well_id"] for r in oof_rows} == set(SYNTHETIC_WELLS[:3])
    assert {r["well_id"] for r in holdout_rows} == {"SYN_WELL_04"}
    for row in oof_rows + holdout_rows:
        assert row["lower_90"] <= row["prediction"] <= row["upper_90"]
        assert row["residual"] == pytest.approx(row["measured_toc"] - row["prediction"])
    assert holdout.json()["summary"]["nominal_coverage"] == 0.90
    one = stack.client.get(f"/api/v1/experiments/{exp}/predictions?well_id=SYN_WELL_02",
                           headers=stack.headers())
    assert {r["well_id"] for r in one.json()["predictions"]} == {"SYN_WELL_02"}


def test_shap_global_and_per_well(stack: Stack) -> None:
    exp = stack.ids["experiment"]
    glob = stack.client.get(f"/api/v1/experiments/{exp}/shap", headers=stack.headers()).json()
    assert glob["scope"] == "global" and glob["shap_values_summary"]["total_samples"] > 0
    well = stack.client.get(f"/api/v1/experiments/{exp}/shap?scope=well&well_id=SYN_WELL_01",
                            headers=stack.headers())
    assert well.status_code == 200
    row = well.json()["shap_values"][0]
    assert "depth_m" in row and all(k.startswith("shap_") for k in row if k != "depth_m")
    # The reserved holdout is never explained; missing well_id is a validation error.
    assert_envelope(stack.client.get(
        f"/api/v1/experiments/{exp}/shap?scope=well&well_id=SYN_WELL_04",
        headers=stack.headers()), 404, "NOT_FOUND")
    assert_envelope(stack.client.get(f"/api/v1/experiments/{exp}/shap?scope=well",
                                     headers=stack.headers()), 400, "VALIDATION_ERROR")


def test_audit_ledger_lists_and_verifies_signed_chain(stack: Stack) -> None:
    listing = stack.client.get("/api/v1/audit/ledger?limit=1000", headers=stack.headers())
    assert listing.status_code == 200
    actions = [e["action"] for e in listing.json()["entries"]]
    for action in ("well.create", "curves.ingest", "curves.version", "experiment.create",
                   "experiment.start", "experiment.complete", "ledger.checkpoint"):
        assert action in actions
    sequences = [e["sequence"] for e in listing.json()["entries"]]
    assert sequences == list(range(1, len(sequences) + 1))
    entries = listing.json()["entries"]
    assert all(b["prev_hash"] == a["record_hash"] for a, b in itertools.pairwise(entries))
    filtered = stack.client.get("/api/v1/audit/ledger?action=experiment.complete",
                                headers=stack.headers()).json()
    assert filtered["pagination"]["total"] == 1
    assert filtered["entries"][0]["resource_id"] == stack.ids["experiment"]

    result = stack.client.post("/api/v1/audit/ledger/verify", headers=stack.headers(),
                               json={"from_sequence": 1})
    assert result.status_code == 200
    body = result.json()
    assert body["valid"] is True and body["verification_scope"] == "full"
    assert body["latest_checkpoint"]["signature_valid"] is True
    assert body["latest_checkpoint"]["matches_ledger"] is True
    assert body["verification_timestamp"].endswith("Z")
    bad = stack.client.post("/api/v1/audit/ledger/verify", headers=stack.headers(),
                            json={"from_sequence": 5, "to_sequence": 2})
    assert_envelope(bad, 400, "VALIDATION_ERROR")


def test_script_export_returns_signed_verified_bundle(stack: Stack, tmp_path: Path) -> None:
    exp = stack.ids["experiment"]
    response = stack.client.get(f"/api/v1/experiments/{exp}/export/script",
                                headers=stack.headers())
    assert response.status_code == 200, response.text
    body = response.json()
    assert set(body["files"]) == set(BUNDLE_FILES)
    for name, encoded in body["files"].items():
        (tmp_path / name).write_bytes(base64.b64decode(encoded))
    manifest, manifest_sha, _ = verify_bundle(tmp_path,
                                              stack.runtime.keyring.export_verifier)
    verification = body["verification"]
    assert verification["bundle_manifest_sha256"] == manifest_sha
    assert verification["fixture_kind"] == "synthetic" == manifest.fixture_kind
    assert verification["parity_gate_passed"] is True
    assert verification["tolerance"] == {"abs": 1e-10, "rel": 1e-10}
    assert len(stack.store.keys(EXPORTS_BUCKET)) == len(BUNDLE_FILES)
    real = stack.client.get(f"/api/v1/experiments/{exp}/export/script?include_real_rows=true",
                            headers=stack.headers())
    assert_envelope(real, 403, "FORBIDDEN")


def test_certificate_json_is_signed_and_pdf_is_stored(stack: Stack) -> None:
    exp = stack.ids["experiment"]
    response = stack.client.get(f"/api/v1/experiments/{exp}/export/certificate?format=json",
                                headers=stack.headers())
    assert response.status_code == 200, response.text
    cert = dict(response.json()["certificate"])
    signature = base64.b64decode(cert.pop("signature"))
    keyring = stack.runtime.keyring
    assert keyring.export_verifier.verify(cert["signing_key_id"], canonicalize(cert),
                                          signature)
    # High #10: the certificate is not verifiable under the checkpoint trust store.
    assert not keyring.checkpoint_verifier.verify(cert["signing_key_id"],
                                                  canonicalize(cert), signature)
    assert cert["audit_chain_valid"] is True and cert["evaluation_label"] == "blind_well"
    assert cert["anchored_checkpoint"]["sequence"] >= 1
    pdf = stack.client.get(f"/api/v1/experiments/{exp}/export/certificate",
                           headers=stack.headers())
    assert pdf.status_code == 200 and pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF") and pdf.headers["Cache-Control"] == "private, no-store"
    assert stack.store.keys(CERTS_BUCKET) == [
        f"{TENANT}/experiments/{exp}/certificate.json",
        f"{TENANT}/experiments/{exp}/certificate.pdf",
    ]
    actions = stack.client.get("/api/v1/audit/ledger?action=export.certificate",
                               headers=stack.headers()).json()
    assert actions["pagination"]["total"] == 2
    assert stack.client.post("/api/v1/audit/ledger/verify", headers=stack.headers()
                             ).json()["valid"] is True


def test_experiment_idempotency_replay_and_conflict(stack: Stack) -> None:
    body = experiment_body(SYNTHETIC_WELLS, holdout="SYN_WELL_04")
    replay = stack.client.post("/api/v1/experiments", headers=stack.headers(key="exp-b-1"),
                               json=body)
    assert replay.status_code == 202 and replay.json()["id"] == stack.ids["experiment"]
    # Low #1: the experiment has completed, yet the replay returns the original body.
    assert replay.json()["status"] == "pending"
    assert replay.json()["message"] == "Experiment queued for execution"
    changed = {**body, "random_seed": 7}
    assert_envelope(stack.client.post("/api/v1/experiments",
                                      headers=stack.headers(key="exp-b-1"), json=changed),
                    409, "IDEMPOTENCY_CONFLICT")


def _experiment_count(stack: Stack) -> int:
    with tenant_transaction(stack.runtime.session_factory, TENANT) as session:
        return int(session.execute(select(func.count()).select_from(Experiment)).scalar_one())


def test_single_well_experiment_is_blocked_with_sanitized_error(stack: Stack) -> None:
    before = _experiment_count(stack)
    response = stack.client.post("/api/v1/experiments", headers=stack.headers(key="single"),
                                 json=experiment_body(["SYN_WELL_01"]))
    body = assert_envelope(response, 422, "INSUFFICIENT_WELLS")
    assert body["error"]["details"][0]["field"] == "well_ids"
    assert _experiment_count(stack) == before


@pytest.mark.parametrize(("predictors", "status", "code"), [
    (["GR", "TOC_ESTIMATE"], 400, "LEAKAGE_DETECTED"),
    (["GR", "DEPTH_M"], 400, "FORBIDDEN_PREDICTOR"),
    (["GR", "DELTA_LOG_R"], 400, "FORBIDDEN_PREDICTOR"),
])
def test_blocked_predictors_are_rejected_before_queueing(
    stack: Stack, predictors: list[str], status: int, code: str
) -> None:
    before = _experiment_count(stack)
    response = stack.client.post(
        "/api/v1/experiments", headers=stack.headers(key=f"leak-{code}-{predictors[1]}"),
        json=experiment_body(SYNTHETIC_WELLS[:3], predictors=predictors))
    assert_envelope(response, status, code)
    assert _experiment_count(stack) == before


def test_grade_d_preflight_blocks_training(stack: Stack) -> None:
    ingest_pack_well(stack, "GRADE_D", source="SYN_WELL_GRADE_D_WASHOUT")
    response = stack.client.post(
        "/api/v1/experiments", headers=stack.headers(key="grade-d"),
        json=experiment_body(["SYN_WELL_01", "SYN_WELL_02", "GRADE_D"]))
    assert_envelope(response, 422, "DATA_GRADE_BLOCKED")


def test_wells_without_target_curves_are_unprocessable(stack: Stack) -> None:
    create_well(stack, "EMPTY_WELL")
    response = stack.client.post(
        "/api/v1/experiments", headers=stack.headers(key="no-curves"),
        json=experiment_body(["SYN_WELL_01", "SYN_WELL_02", "EMPTY_WELL", "GHOST"]))
    body = assert_envelope(response, 422, "UNPROCESSABLE_ENTITY")
    assert len(body["error"]["details"]) == 2
    bad_holdout = experiment_body(SYNTHETIC_WELLS[:3], holdout="SYN_WELL_04")
    assert_envelope(stack.client.post("/api/v1/experiments",
                                      headers=stack.headers(key="bad-holdout"),
                                      json=bad_holdout), 400, "VALIDATION_ERROR")
    bad_hp = {**experiment_body(SYNTHETIC_WELLS[:3]), "hyperparameters": {"bogus": 1}}
    assert_envelope(stack.client.post("/api/v1/experiments", headers=stack.headers(key="hp"),
                                      json=bad_hp), 400, "VALIDATION_ERROR")


def test_completed_experiment_cannot_be_cancelled(stack: Stack) -> None:
    response = stack.client.post(f"/api/v1/experiments/{stack.ids['experiment']}/cancel",
                                 headers=stack.headers())
    body = assert_envelope(response, 409, "CONFLICT")
    assert body["error"]["details"] == [{"field": "status", "issue": "completed"}]


def test_other_partition_sees_identical_not_found(stack: Stack) -> None:
    exp = stack.ids["experiment"]
    job = stack.ids["ingest_jobs"]["SYN_WELL_01"]
    foreign = [
        stack.client.get(f"/api/v1/experiments/{exp}", headers=stack.headers(OTHER_TENANT)),
        stack.client.get(f"/api/v1/ingest/jobs/{job}", headers=stack.headers(OTHER_TENANT)),
        stack.client.get("/api/v1/wells/SYN_WELL_01", headers=stack.headers(OTHER_TENANT)),
    ]
    missing = [
        stack.client.get(f"/api/v1/experiments/{uuid.uuid4()}", headers=stack.headers()),
        stack.client.get(f"/api/v1/ingest/jobs/{uuid.uuid4()}", headers=stack.headers()),
        stack.client.get("/api/v1/wells/NOPE", headers=stack.headers()),
    ]
    bodies = {repr(strip_volatile(assert_envelope(r, 404, "NOT_FOUND")))
              for r in foreign + missing}
    assert len(bodies) == 1
    assert stack.client.get("/api/v1/wells/SYN_WELL_01",
                            headers=stack.headers()).json()["well_id"] == "SYN_WELL_01"


# ============================================================ error handling (fresh stacks)


@pytest.fixture
def fresh(tmp_path: Path) -> Stack:
    return make_stack(tmp_path)


def _job(stack: Stack, response: Any) -> dict[str, Any]:
    assert response.status_code == 202, response.text
    job = stack.client.get(f"/api/v1/ingest/jobs/{response.json()['job_id']}",
                           headers=stack.headers())
    assert job.status_code == 200
    body: dict[str, Any] = job.json()
    return body


def test_malformed_las_upload_fails_job_with_sanitized_error(fresh: Stack) -> None:
    create_well(fresh, "W1")
    for content in (b"this is not a LAS file\x00\xff", b"~Version\n VERS. 2.0 :\n~ASCII\n1 2\n"):
        job = _job(fresh, upload(fresh, "W1", content))
        assert job["status"] == "failed"
        assert job["error"]["code"] == "VALIDATION_ERROR"
        assert_sanitized(repr(job))
    assert fresh.store.keys(CURVES_BUCKET) == []
    entries = fresh.client.get("/api/v1/audit/ledger?action=curves.ingest_failed",
                               headers=fresh.headers()).json()
    assert entries["pagination"]["total"] == 2


def test_leakage_trap_upload_never_reaches_curves_bucket(fresh: Stack) -> None:
    create_well(fresh, "TRAP")
    job = _job(fresh, upload(fresh, "TRAP", (PACK / "SYN_WELL_TRAP_LEAKAGE.las").read_bytes()))
    assert job["status"] == "failed" and job["error"]["code"] == "LEAKAGE_DETECTED"
    assert job["validation"]["blocked_columns"]
    assert fresh.store.keys(CURVES_BUCKET) == []


def test_ingest_request_validation_and_limits(tmp_path: Path) -> None:
    stack = make_stack(tmp_path, max_upload_bytes=64)
    create_well(stack, "W1")
    assert_envelope(upload(stack, "W1", b"x" * 65), 413, "PAYLOAD_TOO_LARGE")
    assert_envelope(upload(stack, "W1", b""), 400, "VALIDATION_ERROR")
    assert_envelope(upload(stack, "W1", b"abc", form={"file_format": "CSV"}),
                    400, "VALIDATION_ERROR")
    nan = assert_envelope(upload(stack, "W1", b"abc", form={"null_value": "nan"}),
                          422, "UNPROCESSABLE_ENTITY")
    assert nan["error"]["details"] == [{"field": "null_value",
                                        "issue": "must be a finite number"}]
    assert_envelope(upload(stack, "W1", b"abc", form={"bit_size_in": "99"}),
                    422, "UNPROCESSABLE_ENTITY")
    assert_envelope(upload(stack, "NOPE", b"abc"), 404, "NOT_FOUND")
    missing_key = stack.client.post(
        "/api/v1/wells/W1/curves/ingest", headers=stack.headers(),
        files={"file": ("a.las", b"abc")}, data={"file_format": "LAS"})
    assert_envelope(missing_key, 400, "MISSING_IDEMPOTENCY_KEY")
    assert stack.store.keys(RAW_BUCKET) == []


def test_ingest_idempotency_replays_and_discards_duplicate_raw(fresh: Stack) -> None:
    create_well(fresh, "SYN_WELL_01")
    content = (PACK / "SYN_WELL_01.las").read_bytes()
    first = upload(fresh, "SYN_WELL_01", content, key="ingest-1")
    second = upload(fresh, "SYN_WELL_01", content, key="ingest-1")
    assert first.status_code == second.status_code == 202
    assert first.json()["job_id"] == second.json()["job_id"]
    assert len(fresh.store.keys(RAW_BUCKET)) == 1
    assert_envelope(upload(fresh, "SYN_WELL_01", content + b"\n", key="ingest-1"),
                    409, "IDEMPOTENCY_CONFLICT")
    assert len(fresh.store.keys(RAW_BUCKET)) == 1


def test_failed_db_transaction_discards_staged_raw_object(
    fresh: Stack, monkeypatch: pytest.MonkeyPatch
) -> None:
    create_well(fresh, "W1")

    def boom(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("simulated failure inside the ingest transaction")

    monkeypatch.setattr(ingest_service, "_insert_job", boom)
    response = upload(fresh, "W1", (PACK / "SYN_WELL_01.las").read_bytes())
    assert_envelope(response, 500, "INTERNAL_ERROR")
    assert fresh.store.keys(RAW_BUCKET) == []
    with tenant_transaction(fresh.runtime.session_factory, TENANT) as session:
        assert session.execute(select(func.count()).select_from(IngestJob)).scalar_one() == 0


def test_storage_outage_on_upload_returns_503_without_job(fresh: Stack) -> None:
    create_well(fresh, "W1")

    def outage(operation: str, bucket: str, key: str) -> None:
        from backend.app.storage.object_store import StorageUnavailable

        if operation in ("put", "check"):
            raise StorageUnavailable("down")

    fresh.store.fault = outage
    body = assert_envelope(upload(fresh, "W1", b"~V"), 503, "SERVICE_UNAVAILABLE")
    assert body["error"]["details"] == [{"field": "minio", "issue": "unavailable"}]
    readiness = fresh.client.get("/api/v1/readyz")
    fresh.store.fault = None
    ready = assert_envelope(readiness, 503, "SERVICE_UNAVAILABLE")
    assert ready["error"]["details"] == [{"field": "minio", "issue": "unavailable"}]
    assert "Cache-Control" not in readiness.headers


def test_tampered_ledger_is_detected_by_verify(fresh: Stack) -> None:
    for well_id in ("W1", "W2", "W3"):
        create_well(fresh, well_id)
    assert fresh.client.post("/api/v1/audit/ledger/verify",
                             headers=fresh.headers()).json()["valid"] is True
    with tenant_transaction(fresh.runtime.session_factory, TENANT) as session:
        session.execute(update(AuditLedgerRow)
                        .where(AuditLedgerRow.tenant_id == TENANT,
                               AuditLedgerRow.sequence == 2)
                        .values(payload_json={"well_id": "FORGED"}))
    body = fresh.client.post("/api/v1/audit/ledger/verify", headers=fresh.headers()).json()
    assert body["valid"] is False
    assert body["break_at_sequence"] == 2 and body["break_reason"] == "payload_hash_mismatch"
    with tenant_transaction(fresh.runtime.session_factory, TENANT) as session:
        session.execute(update(AuditLedgerRow)
                        .where(AuditLedgerRow.tenant_id == TENANT,
                               AuditLedgerRow.sequence == 1)
                        .values(actor_id="intruder"))
    body = fresh.client.post("/api/v1/audit/ledger/verify", headers=fresh.headers()).json()
    assert body["break_at_sequence"] == 1 and body["break_reason"] == "record_hash_mismatch"
    # The other partition's chain is unaffected.
    create_well(fresh, "W9", tenant=OTHER_TENANT)
    assert fresh.client.post("/api/v1/audit/ledger/verify",
                             headers=fresh.headers(OTHER_TENANT)).json()["valid"] is True


def test_duplicate_well_conflicts(fresh: Stack) -> None:
    create_well(fresh, "W1")
    response = fresh.client.post("/api/v1/wells", headers=fresh.headers(),
                                 json={"well_id": "W1", "well_name": "again"})
    assert_envelope(response, 409, "CONFLICT")
    create_well(fresh, "W1", tenant=OTHER_TENANT)  # well_id is unique per partition only


@pytest.mark.parametrize("headers", [
    {},
    {"X-Data-Partition-ID": "UPPER-case"},
    {"X-Data-Partition-ID": "tenant-abc,tenant-xyz"},
    {"X-Data-Partition-ID": "x"},
])
def test_partition_header_is_validated_first(fresh: Stack, headers: dict[str, str]) -> None:
    assert_envelope(fresh.client.get("/api/v1/wells/W1", headers=headers),
                    400, "INVALID_PARTITION_HEADER")


def test_repeated_partition_header_is_rejected(fresh: Stack) -> None:
    response = fresh.client.get("/api/v1/wells/W1", headers=[
        ("X-Data-Partition-ID", TENANT), ("X-Data-Partition-ID", TENANT)])
    assert_envelope(response, 400, "INVALID_PARTITION_HEADER")


def test_request_schema_errors_never_echo_input(fresh: Stack) -> None:
    response = fresh.client.post(
        "/api/v1/wells", headers={**fresh.headers(), "Content-Type": "application/json"},
        content=b'{"well_id": "W1", "well_name": "x", "latitude": NaN, "secret": "s3cr3t"}')
    body = assert_envelope(response, 422, "UNPROCESSABLE_ENTITY")
    assert {"field": "latitude", "issue": "must be a finite number"} in body["error"]["details"]
    assert {"field": "<unknown>", "issue": "unexpected field"} in body["error"]["details"]
    assert "secret" not in response.text
    assert "s3cr3t" not in response.text
    malformed = fresh.client.post(
        "/api/v1/wells", headers={**fresh.headers(), "Content-Type": "application/json"},
        content=b"{not json")
    assert_envelope(malformed, 422, "UNPROCESSABLE_ENTITY")
    infinite = experiment_body(["A", "B", "C"])
    infinite["hyperparameters"] = {"learning_rate": float("inf")}
    assert_envelope(fresh.client.post(
        "/api/v1/experiments",
        headers={**fresh.headers(key="k"), "Content-Type": "application/json"},
        content=json.dumps(infinite).encode()), 422, "UNPROCESSABLE_ENTITY")
    alpha = {**experiment_body(["A", "B", "C"]), "conformal_alpha": 0.2}
    assert_envelope(fresh.client.post("/api/v1/experiments", headers=fresh.headers(key="k"),
                                      json=alpha), 422, "UNPROCESSABLE_ENTITY")


def test_framework_errors_use_the_envelope(fresh: Stack) -> None:
    missing = fresh.client.get("/api/v1/nope", headers=fresh.headers())
    assert_envelope(missing, 404, "NOT_FOUND")
    assert missing.headers["Cache-Control"] == "private, no-store"
    assert_envelope(fresh.client.delete("/api/v1/wells/W1", headers=fresh.headers()),
                    405, "METHOD_NOT_ALLOWED")
    rid = str(uuid.uuid4())
    echoed = fresh.client.get("/api/v1/wells/NOPE", headers={**fresh.headers(),
                                                             "X-Request-ID": rid})
    assert echoed.json()["error"]["request_id"] == rid == echoed.headers["X-Request-ID"]
    replaced = fresh.client.get("/api/v1/wells/NOPE", headers={**fresh.headers(),
                                                               "X-Request-ID": "not-a-uuid"})
    assert replaced.json()["error"]["request_id"] != "not-a-uuid"


def test_unhandled_errors_are_sanitized_500(fresh: Stack,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    from backend.app.services import wells as wells_service

    def explode(*args: Any, **kwargs: Any) -> None:
        raise KeyError("C:\\secret\\path.py SELECT * FROM petrovault.wells")

    monkeypatch.setattr(wells_service, "get_well", explode)
    response = fresh.client.get("/api/v1/wells/W1", headers=fresh.headers())
    assert_envelope(response, 500, "INTERNAL_ERROR")
    assert "secret" not in response.text
    assert response.headers["Cache-Control"] == "private, no-store"


def test_health_and_readiness(fresh: Stack) -> None:
    health = fresh.client.get("/api/v1/healthz")
    assert health.status_code == 200 and health.json()["status"] == "ok"
    assert "Cache-Control" not in health.headers
    ready = fresh.client.get("/api/v1/readyz")
    assert ready.status_code == 200
    assert ready.json()["checks"] == {"database": "ok", "redis": "ok", "minio": "ok"}

    def broken_redis() -> None:
        raise ConnectionError("redis://user:pw@host:6379")

    fresh.runtime.redis_check = broken_redis
    body = assert_envelope(fresh.client.get("/api/v1/readyz"), 503, "SERVICE_UNAVAILABLE")
    assert body["error"]["details"] == [{"field": "redis", "issue": "unavailable"}]
    assert "pw@host" not in repr(body)


# ============================================================ authentication / RBAC hooks


class _FixedAuthenticator:
    def __init__(self, principal: Principal | None) -> None:
        self._principal = principal

    def authenticate(self, request: Request, partition: str) -> Principal:
        if self._principal is None:
            raise ServiceError("UNAUTHORIZED", "Authentication required")
        return self._principal


def _client_with(stack: Stack, principal: Principal | None) -> Any:
    from fastapi.testclient import TestClient

    return TestClient(create_app(stack.runtime, _FixedAuthenticator(principal)),
                      raise_server_exceptions=False)


def test_disabled_auth_fails_closed(tmp_path: Path) -> None:
    stack = make_stack(tmp_path)
    from fastapi.testclient import TestClient

    from backend.app.api.deps import DisabledAuthenticator

    client = TestClient(create_app(stack.runtime, DisabledAuthenticator()),
                        raise_server_exceptions=False)
    response = client.get("/api/v1/wells/W1", headers=stack.headers())
    assert_envelope(response, 401, "UNAUTHORIZED")
    assert response.headers["WWW-Authenticate"] == "Bearer"
    assert client.get("/api/v1/healthz").status_code == 200


def test_rbac_matrix_and_tenant_binding(fresh: Stack) -> None:
    create_well(fresh, "W1")
    viewer = _client_with(fresh, Principal(TENANT, "viewer-1", frozenset({"viewer"})))
    assert viewer.get("/api/v1/wells/W1", headers=fresh.headers()).status_code == 200
    assert_envelope(viewer.post("/api/v1/wells", headers=fresh.headers(),
                                json={"well_id": "W2", "well_name": "x"}), 403, "FORBIDDEN")
    assert_envelope(viewer.get("/api/v1/audit/ledger", headers=fresh.headers()),
                    403, "FORBIDDEN")
    analyst = _client_with(fresh, Principal(TENANT, "analyst-2", frozenset({"analyst"})))
    assert_envelope(analyst.post("/api/v1/audit/ledger/verify", headers=fresh.headers()),
                    403, "FORBIDDEN")
    assert_envelope(analyst.get(f"/api/v1/experiments/{uuid.uuid4()}/export/script",
                                headers=fresh.headers()), 403, "FORBIDDEN")
    unknown_role = _client_with(fresh, Principal(TENANT, "x", frozenset({"superuser"})))
    assert_envelope(unknown_role.get("/api/v1/wells/W1", headers=fresh.headers()),
                    403, "FORBIDDEN")
    other = _client_with(fresh, Principal(OTHER_TENANT, "y", frozenset({"admin"})))
    assert_envelope(other.get("/api/v1/wells/W1", headers=fresh.headers()),
                    403, "TENANT_MISMATCH")


# ============================================================ T-13 audit regressions


def _forbid_multipart(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    from starlette import formparsers

    calls: list[int] = []
    original = formparsers.MultiPartParser.parse

    async def spy(self: Any) -> Any:
        calls.append(1)
        return await original(self)

    monkeypatch.setattr(formparsers.MultiPartParser, "parse", spy)
    return calls


def test_oversized_upload_is_rejected_before_multipart_parsing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """High #11: a declared oversized body gets 413 before any multipart parsing."""
    stack = make_stack(tmp_path, max_upload_bytes=1024)
    create_well(stack, "W1")
    calls = _forbid_multipart(monkeypatch)
    response = upload(stack, "W1", b"x" * (200 * 1024))
    body = assert_envelope(response, 413, "PAYLOAD_TOO_LARGE")
    assert body["error"]["details"] == [{"field": "file", "issue": "maximum size is 1024 bytes"}]
    assert calls == [] and stack.store.keys(RAW_BUCKET) == []
    assert response.headers["Cache-Control"] == "private, no-store"


def test_streamed_oversized_upload_is_cut_off_with_413(tmp_path: Path) -> None:
    """High #11: without ``Content-Length`` the body is counted as it streams."""
    stack = make_stack(tmp_path, max_upload_bytes=1024)
    create_well(stack, "W1")
    boundary = "pvqa-boundary"
    head = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file_format\"\r\n\r\n"
            f"LAS\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
            f"filename=\"a.las\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            ).encode()

    def chunks() -> Iterator[bytes]:
        yield head
        for _ in range(20):
            yield b"x" * (16 * 1024)
        yield f"\r\n--{boundary}--\r\n".encode()

    response = stack.client.post(
        "/api/v1/wells/W1/curves/ingest", content=chunks(),
        headers={**stack.headers(key="stream-1"),
                 "Content-Type": f"multipart/form-data; boundary={boundary}"})
    assert_envelope(response, 413, "PAYLOAD_TOO_LARGE")
    assert stack.store.keys(RAW_BUCKET) == []
    ok = upload(stack, "W1", b"~V\n" * 10, key="small-1")
    assert ok.status_code == 202  # within the limit: the guard is transparent


def test_ingest_replay_returns_original_202_without_staging(fresh: Stack) -> None:
    """Low #1 / High #4: a replay checks idempotency before staging any raw version and
    returns the original acceptance body even after the job has finished."""
    create_well(fresh, "SYN_WELL_01")
    content = (PACK / "SYN_WELL_01.las").read_bytes()
    first = upload(fresh, "SYN_WELL_01", content, key="replay-1")
    assert first.status_code == 202
    job_id = first.json()["job_id"]
    key = fresh.store.keys(RAW_BUCKET)
    assert len(key) == 1 and len(fresh.store.versions(RAW_BUCKET, key[0])) == 1
    job = fresh.client.get(f"/api/v1/ingest/jobs/{job_id}", headers=fresh.headers())
    assert job.json()["status"] == "succeeded"
    puts: list[str] = []
    fresh.store.fault = lambda op, bucket, k: puts.append(bucket) if op == "put" else None
    second = upload(fresh, "SYN_WELL_01", content, key="replay-1")
    assert second.status_code == 202 and second.json() == first.json()
    assert second.json()["status"] == "pending"
    assert puts == [] and len(fresh.store.versions(RAW_BUCKET, key[0])) == 1


def test_excessive_hyperparameters_and_unknown_keys_are_sanitized(fresh: Stack) -> None:
    """Medium #3 / #5: tree sizes are bounded; arbitrary caller keys are never echoed."""
    body = experiment_body(["A", "B", "C"])
    body["hyperparameters"] = {"n_estimators": 100_000}
    big = assert_envelope(fresh.client.post("/api/v1/experiments",
                                            headers=fresh.headers(key="big"), json=body),
                          400, "VALIDATION_ERROR")
    assert big["error"]["details"] == [{"field": "hyperparameters.n_estimators",
                                        "issue": "out of range"}]
    body["hyperparameters"] = {"max_depth": 33}
    assert_envelope(fresh.client.post("/api/v1/experiments",
                                      headers=fresh.headers(key="deep"), json=body),
                    400, "VALIDATION_ERROR")
    body["hyperparameters"] = {"<script>evil_key": 1}
    evil = fresh.client.post("/api/v1/experiments", headers=fresh.headers(key="evil"),
                             json=body)
    assert evil.status_code in (400, 422) and "evil_key" not in evil.text
    assert {"field": "hyperparameters.<unknown>", "issue": "not tunable for RandomForest"
            } in evil.json()["error"]["details"]
    extra = {**experiment_body(["A", "B", "C"]), "attacker_controlled_key": "x"}
    reply = fresh.client.post("/api/v1/experiments", headers=fresh.headers(key="extra"),
                              json=extra)
    envelope = assert_envelope(reply, 422, "UNPROCESSABLE_ENTITY")
    assert "attacker_controlled_key" not in reply.text
    assert {"field": "<unknown>", "issue": "unexpected field"} in envelope["error"]["details"]


def test_validation_details_only_echo_known_fields() -> None:
    from backend.app.api.errors import validation_details

    details = validation_details([
        {"loc": ("body", "hyperparameters", "weird key"), "type": "int_type"},
        {"loc": ("body", "well_ids", 0), "type": "string_type"},
        {"loc": ("body", "secret"), "type": "extra_forbidden"},
        {"loc": ("body", "well_id"), "type": "extra_forbidden"},
        {"loc": ("query", "set"), "type": "literal_error"},
        {"loc": ("body", "secret"), "type": "extra_forbidden"},
    ])
    assert details == [
        {"field": "hyperparameters.<unknown>", "issue": "must be an integer"},
        {"field": "well_ids.0", "issue": "must be a string"},
        {"field": "<unknown>", "issue": "unexpected field"},
        {"field": "set", "issue": "must be one of the allowed values"},
    ]
