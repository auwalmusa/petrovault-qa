"""T-19 Goldwyer benchmark: staging, QC remediation, ledger, SPEC 5.6 export, artifacts.

The end-to-end fixture runs the real runner on the committed raw pack with a reduced
model set (RandomForest, 10 trees) into ``tmp_path``; the committed
``papers/artifacts`` outputs come from the full four-family run.
"""

from __future__ import annotations

import base64
import itertools
import json
import shutil
import struct
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd  # type: ignore[import-untyped]
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from backend.app.assurance.canonical_json import canonicalize
from backend.app.petrophysics.loader import load_las
from backend.app.reports.certificate import certificate_lines
from backend.app.tools import goldwyer_artifacts as art
from backend.app.tools import goldwyer_staging as stg
from backend.app.tools import run_goldwyer_benchmark as bench

AS_OF = datetime(2026, 12, 6, tzinfo=UTC)


# --------------------------------------------------------------------- staging


def test_raw_pack_matches_manifest() -> None:
    manifest = stg.verify_raw_pack()
    assert len(manifest) == 8


def test_tampered_pack_fails_closed(tmp_path: Path) -> None:
    pack = tmp_path / "pack"
    shutil.copytree(stg.PACK_DIR, pack)
    target = pack / stg.WELLS[0].rock_eval_file
    target.write_bytes(target.read_bytes() + b"\0")
    with pytest.raises(stg.StagingError, match="does not match"):
        stg.verify_raw_pack(pack)
    (pack / "MANIFEST.sha256").write_text("", encoding="utf-8")
    with pytest.raises(stg.StagingError, match="not listed"):
        stg.verify_raw_pack(pack)


@pytest.fixture(scope="module")
def raw_staged() -> list[stg.StagedWell]:
    return stg.stage_pack("raw")


def test_raw_staging_is_deterministic_and_leaves_raw_untouched(
    raw_staged: list[stg.StagedWell],
) -> None:
    again = stg.stage_pack("raw")
    assert [s.staged_sha256 for s in again] == [s.staged_sha256 for s in raw_staged]
    manifest = stg.read_manifest()
    for spec in stg.WELLS:
        assert stg.sha256_file(stg.PACK_DIR / spec.las_file) == manifest[spec.las_file]


def test_raw_staging_drops_surface_row_and_resolves_looma(
    raw_staged: list[stg.StagedWell],
) -> None:
    by_name = {s.name: s for s in raw_staged}
    for name in ("Theia_1", "Nicolay_1", "Solanum_1"):
        assert by_name[name].counts.surface_rows_dropped == 1
    looma = by_name["Looma_1"]
    assert looma.counts.surface_rows_dropped == 0
    text = looma.las_bytes.decode("ascii")
    assert " CGR" not in text and " SGR" not in text and " DEPT " not in text
    well = load_las(looma.las_bytes)  # unmodified loader: no AMBIGUOUS_MAPPING
    assert well.validation.depth_range[0] > 0.0
    assert "GR" in well.frame.columns
    for stage in raw_staged:
        assert stage.counts.masked_total == 0
        assert stage.counts.severe_washout_rows_dropped == 0
        assert stage.counts.toc_rows_staged > 0


def test_toc_matching_counts() -> None:
    depth = np.array([100.0, 100.5, 101.0, 101.5])
    support = np.array([True, True, False, True])
    samples = pd.DataFrame({
        "depth_m": [100.1, 100.0, 101.0, 250.0, 101.4, np.nan],
        "toc": [1.0, 3.0, 2.0, 1.0, 4.0, 1.0],
    })
    counts = stg.StagingCounts()
    target = stg.match_toc(depth, support, samples, counts)
    assert target[0] == pytest.approx(2.0)  # two samples merged onto 100.0 m
    assert np.isnan(target[2]) and target[3] == pytest.approx(4.0)
    assert (counts.rock_eval_rows, counts.toc_finite, counts.toc_merged) == (6, 5, 1)
    assert (counts.toc_out_of_log_range, counts.toc_no_log_support) == (1, 1)
    empty = stg.StagingCounts()
    assert stg.match_toc(np.empty(0), np.empty(0, bool), samples, empty).size == 0
    assert empty.toc_out_of_log_range == 5


def test_qc_mask_and_severe_washout_rows() -> None:
    frame = pd.DataFrame({
        "GR": [50.0, 600.0, np.nan], "RHOB": [2.5, 0.5, 2.4], "NPHI": [0.2, 0.1, 0.3],
        "DT": [30.0, 80.0, 210.0], "RESD": [0.003, 10.0, -1.0],
        stg.TARGET_COLUMN: [1.0, 31.0, np.nan], "CALI": [8.5, 12.75, 13.0],
    })
    units = {"GR": "gAPI", "RHOB": "g/cm3", "NPHI": "v/v", "DT": "us/ft", "RESD": "ohmm",
             "CALI": "in"}
    counts = stg.StagingCounts()
    stg.qc_mask_values(frame, units, counts)
    assert counts.masked_values == {"GR": 1, "RHOB": 1, "NPHI": 0, "DT": 2, "RESD": 2,
                                    stg.TARGET_COLUMN: 1}
    assert counts.masked_total == 7
    assert frame["RESD"].isna().tolist() == [True, False, True]
    severe = stg.severe_washout_rows(frame, "in", 8.5)
    assert severe.tolist() == [False, True, True]  # 12.75 / 8.5 == 1.5 inclusive


def test_modal_bit_size() -> None:
    assert stg.modal_bit_size(np.array([12.25, 12.25, 8.5, np.nan])) == (12.25, "BS curve mode")
    assert stg.modal_bit_size(None)[0] == stg.DEFAULT_BIT_SIZE_IN
    assert stg.modal_bit_size(np.array([np.nan]))[1].startswith("loader default")


def test_missing_source_curve_is_rejected(tmp_path: Path) -> None:
    spec = stg.WellSpec("Theia_1", stg.WELLS[0].las_file, stg.WELLS[0].rock_eval_file,
                        {**stg.WELLS[0].curves, "GR": "NOPE"})
    with pytest.raises(stg.StagingError, match="NOPE"):
        stg.stage_well(spec, "raw")


# --------------------------------------------------------------------- exporters


def test_latex_escape_and_finite_json() -> None:
    assert art.latex_escape("a_b%c&d#e$f{g}~^\\") == (
        r"a\_b\%c\&d\#e\$f\{g\}\textasciitilde{}\^{}\textbackslash{}")
    with pytest.raises(art.ArtifactError):
        art.dumps_finite({"x": float("nan")})


def test_spec_schema_is_parsed_verbatim(tmp_path: Path) -> None:
    schema = art.load_spec_metrics_schema()
    assert schema["title"] == "ExperimentMetrics"
    assert schema["properties"]["conformal"]["properties"]["mapie_version"]["const"] == "0.8.6"
    bogus = tmp_path / "SPEC.md"
    bogus.write_text("### 5.6 nothing\n### 5.7\n", encoding="utf-8")
    with pytest.raises(art.ArtifactError):
        art.load_spec_metrics_schema(bogus)


# --------------------------------------------------------------------- end to end


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> tuple[bench.BenchmarkResult, Path,
                                                             Ed25519PrivateKey]:
    out = tmp_path_factory.mktemp("artifacts")
    key = Ed25519PrivateKey.generate()
    cfg = bench.BenchmarkConfig(
        as_of=AS_OF, out_dir=out, model_types=("RandomForest",),
        hyperparameters={"RandomForest": {"n_estimators": 10}}, signing_key=key,
    )
    return bench.run_benchmark(cfg), out, key


def _load(out: Path, name: str) -> Any:
    return json.loads((out / name).read_text(encoding="utf-8"))


def test_raw_run_is_blocked_and_ledgered(run: Any) -> None:
    result, out, _ = run
    assert result.raw.blocked_code == "DATA_GRADE_BLOCKED"
    assert {g.data_grade for g in result.raw.gates.values()} == {"D"}
    gate = _load(out, "raw_preflight_gate.json")
    assert gate["run_label"] == bench.RAW_LABEL and gate["blocked_code"] == "DATA_GRADE_BLOCKED"
    tex = (out / "table_goldwyer_raw_preflight.tex").read_text(encoding="utf-8")
    assert "Data Grade D" in tex and "FAIL" in tex


def test_qc_run_metrics_match_spec_5_6(run: Any) -> None:
    result, out, _ = run
    assert result.qc.run.report.assurance["B"].data_grade != "D"
    metrics = _load(out, "metrics.json")
    violations = art.schema_violations(metrics, art.load_spec_metrics_schema())
    assert violations == [("conformal/mapie_version", "const", "'0.8.6' was expected")]
    assert metrics["protocol"] == "B" and metrics["evaluation_label"] == "blind_well"
    assert metrics["conformal"]["cv_strategy"] == "LeaveOneGroupOut"
    assert metrics["metrics"]["holdout"] is None
    assert {w["well_id"] for w in metrics["metrics"]["per_well"]} == {
        "W005872", "Looma-1", "W003894", "W001277"}
    assert len(metrics["per_fold_metrics"]) == 4
    assert not {"WELL_ID", "DEPTH_M"} & {f["feature"] for f in metrics["feature_importance"]}
    assert metrics["experiment_id"] == str(bench.experiment_uuid(bench.QC_LABEL))
    broken = {**metrics, "protocol": "C"}
    assert art.unexpected_violations(broken, art.load_spec_metrics_schema())


def test_ledger_chain_and_distinct_runs(run: Any) -> None:
    result, out, _ = run
    assert result.verification.valid and result.verification.certified
    ledger = _load(out, "audit_ledger.json")
    records = ledger["records"]
    assert [r["sequence"] for r in records] == list(range(1, len(records) + 1))
    for prev, record in itertools.pairwise(records):
        assert record["prev_hash"] == prev["record_hash"]
    actions = {(r["payload_json"].get("run_label"), r["action"]) for r in records}
    assert (bench.RAW_LABEL, "experiment.fail") in actions
    assert (bench.QC_LABEL, "experiment.complete") in actions
    assert (bench.QC_LABEL, "export.certificate") in actions
    ingests = [r for r in records if r["action"] == "curves.ingest"]
    assert len(ingests) == 8
    raw_ids = {r["resource_id"] for r in records if r["resource_type"] == "experiment"
               and r["payload_json"]["run_label"] == bench.RAW_LABEL}
    qc_ids = {r["resource_id"] for r in records if r["resource_type"] == "experiment"
              and r["payload_json"]["run_label"] == bench.QC_LABEL}
    assert raw_ids and qc_ids and not raw_ids & qc_ids


def test_staging_counts_reach_table_and_certificate(run: Any) -> None:
    _, out, key = run
    manifest = _load(out, "staging_manifest.json")
    tex = (out / "table_goldwyer_staging.tex").read_text(encoding="utf-8")
    certificate = _load(out, "certificate.json")
    by_well = {w["well"]: w for w in certificate["input_staging"]["wells"]}
    for entry in manifest[bench.QC_LABEL]:
        counts = entry["counts"]
        row = next(line for line in tex.splitlines()
                   if line.startswith(entry["well"].replace("_", " ")))
        assert f" & {counts['severe_washout_rows_dropped']} & " in row
        assert f" & {counts['staged_rows']} & " in row
        assert by_well[entry["well"]]["masked_values"] == counts["masked_values"]
        assert by_well[entry["well"]]["staged_sha256"] == entry["staged_sha256"]
    nicolay = by_well["Nicolay_1"]
    assert nicolay["severe_washout_rows_dropped"] > 0 and nicolay["masked_values"]["DT"] == 4
    assert by_well["Solanum_1"]["masked_values"]["RESD"] == 9

    body = {k: v for k, v in certificate.items() if k != "signature"}
    key.public_key().verify(base64.b64decode(certificate["signature"]), canonicalize(body))
    assert certificate["audit_chain_valid"] is True
    assert certificate["experiment_name"] == bench.QC_LABEL
    pdf = (out / "certificate.pdf").read_bytes()
    assert pdf.startswith(b"%PDF") and b"Input staging and QC remediation" in pdf
    headings = [h for h, _ in certificate_lines(certificate)]
    assert "Input staging and QC remediation" in headings


def _png_dpi(path: Path) -> float:
    data = path.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    index = data.index(b"pHYs")
    x_ppm, _, unit = struct.unpack(">IIB", data[index + 4:index + 13])
    assert unit == 1
    return x_ppm * 0.0254


def test_figures_tables_and_summary(run: Any) -> None:
    result, out, _ = run
    pngs = sorted(out.glob("*.png"))
    assert len(pngs) == 7
    for png in pngs:
        assert _png_dpi(png) == pytest.approx(300, abs=0.5)
    for name in ("dual_protocol", "per_well", "shap", "staging", "raw_preflight"):
        text = (out / f"table_goldwyer_{name}.tex").read_text(encoding="utf-8")
        assert "\\begin{tabular}" in text and "\\bottomrule" in text
    summary = _load(out, "benchmark_summary.json")
    assert summary["runs"][bench.RAW_LABEL]["data_grade"] == "D"
    assert summary["spec_deviations"][0]["exported"] == "1.6.0"
    assert set(summary["artifacts_sha256"]) == set(result.artifacts) - {
        "benchmark_summary.json"}


# --------------------------------------------------------------------- CLI


def test_cli_parses_and_delegates(tmp_path: Path) -> None:
    key_path = tmp_path / "key.pem"
    from cryptography.hazmat.primitives import serialization

    key_path.write_bytes(Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    seen: list[bench.BenchmarkConfig] = []

    def fake(cfg: bench.BenchmarkConfig) -> Any:
        seen.append(cfg)

        return type("Result", (), {
            "artifacts": {},
            "verification": type("V", (), {"verified_entries": 0, "valid": True}),
        })()

    argv = ["--as-of", "2026-12-06T00:00:00Z", "--out-dir", str(tmp_path), "--models",
            "RandomForest,XGBoost", "--n-estimators", "5", "--signing-key", str(key_path)]
    assert bench.main(argv, runner=fake) == 0
    cfg = seen[0]
    assert cfg.as_of == AS_OF and cfg.model_types == ("RandomForest", "XGBoost")
    assert cfg.hyperparameters["XGBoost"] == {"n_estimators": 5}
    assert cfg.signing_key is not None
    assert bench.parse_args([]).signing_key is None
    with pytest.raises(SystemExit):
        bench.parse_args(["--models", "Nope"])
    with pytest.raises(Exception, match="timezone"):
        bench.parse_args(["--as-of", "2026-12-06T00:00:00"])


def test_deterministic_anchor_store_and_ids() -> None:
    store = bench.DeterministicAnchorStore()
    v1 = store.put("a/1.json", b"x", signing_key_id="k")
    assert store.get("a/1.json", v1) == b"x" and store.get("a/1.json", "nope") is None
    assert store.latest("a/") is not None and store.latest("b/") is None
    assert bench.experiment_uuid("x") == uuid.uuid5(bench.NAMESPACE, "experiment:x")
