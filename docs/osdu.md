# PetroVault-QA OSDU WellLog Mapping and Interoperability Guide

This guide explains how PetroVault-QA data lines up with OSDU R3 entities, so that IT and
data-management teams can plan an exchange. It separates what the code stores today from
what an integration adapter would have to produce.

[SPEC.md](SPEC.md) §1.2.3 is the only OSDU contract in the specification: it defines
OSDU-aligned metadata in the Parquet file footer. Everything else in this guide is a
mapping proposal. Related documents: [architecture.md](architecture.md) and
[security.md](security.md).

## Implementation Status

Each mapping row carries one of these labels:

| Label | Meaning |
|-------|---------|
| **Implemented** | The value exists in PetroVault-QA today, in the place named |
| **Adapter** | The value is derivable from stored data, but no code in this repository produces the OSDU field; an integration adapter must |
| **Roadmap** | Neither the value nor the code exists yet |

What exists today:

- `wells.osdu_well_id` (optional, `VARCHAR(255)`), accepted by `POST /api/v1/wells` as
  `osdu_well_id` ([schemas.py](../backend/app/api/v1/schemas.py)). It is stored, not
  validated against any OSDU platform, and not returned in `WellResponse`.
- `well_curves.osdu_welllog_id`, set by ingest to the PetroVault `well_curves` UUID
  ([services/ingest.py](../backend/app/services/ingest.py)). It is a local identifier, not
  an OSDU record ID.
- The Parquet footer keys of SPEC §1.2.3, written by `encode_well` in
  [storage/parquet.py](../backend/app/storage/parquet.py): `osdu:welllog:id`,
  `osdu:welllog:wellId`, `osdu:welllog:curveMnemonics`, `osdu:welllog:depthUnit` (always `m`),
  `osdu:welllog:nullValue` (`-999.25`), `petrovault:version`, `petrovault:createdAt`, and a
  `petrovault:well_profile` document (validation result, washout analysis, provenance).

What does not exist: no OSDU Storage, Search, Dataset or Wellbore DDMS client; no
`kind`, ACL or legal-tag handling; no OSDU schema validation. Field paths on the OSDU side
below follow the OSDU R3 schemas named in each table; confirm them against the target
platform's Schema service before building an adapter.

## Schema Alignment

| PetroVault-QA concept | Stored in | OSDU R3 entity |
|-----------------------|-----------|----------------|
| Well (business ID, name, operator, location, KB, TD) | `wells` table | `master-data--Well` |
| (implicit single bore per well) | none: PetroVault-QA has no wellbore entity | `master-data--Wellbore` (adapter creates one per well) |
| One ingested curve version (depth-indexed Parquet) | `well_curves` + `petrovault-curves/{tenant_id}/wells/{well_id}/v{version}/curves.parquet` | `work-product-component--WellLog` |
| The Parquet object (and the raw LAS/CSV) | MinIO, version-pinned, SHA-256 recorded | `dataset--File.Generic` |
| Experiment predictions with conformal intervals | `petrovault-models/.../predictions.parquet` | `work-product-component--WellLog` (derived, adapter) |

```mermaid
flowchart LR
    W["wells row<br/>well_id, osdu_well_id"] -->|"Adapter"| OW["master-data--Well"]
    W -->|"Adapter: one per well"| OB["master-data--Wellbore"]
    C["well_curves row<br/>curve_version, sha256_hash,<br/>available_mnemonics"] -->|"Adapter"| WL["work-product-component--WellLog"]
    P["curves.parquet<br/>OSDU footer (Implemented)"] -->|"Adapter"| DS["dataset--File.Generic"]
    WL -->|"data.WellboreID"| OB
    OB -->|"data.WellID"| OW
    WL -->|"data.Datasets"| DS
    PR["predictions.parquet<br/>lower_90, prediction, upper_90"] -->|"Adapter (derived)"| WL2["work-product-component--WellLog<br/>(TOC prediction)"]
    WL2 -->|"data.WellboreID"| OB
```

## Field Mapping Tables

### Well and Wellbore (`master-data--Well`, `master-data--Wellbore`)

| PetroVault-QA field | Source | OSDU target field | Status |
|---------------------|--------|-------------------|--------|
| `osdu_well_id` | `wells.osdu_well_id` | Record `id` of the existing `master-data--Well` (reuse if set) | Implemented (stored), Adapter (use) |
| `well_id` (UWI/API, `^[A-Za-z0-9_-]+$`, partition-unique) | `wells.well_id` | `data.NameAliases[]` (alias of the well and wellbore) | Adapter |
| `well_name` | `wells.well_name` | `data.FacilityName` | Adapter |
| `operator` | `wells.operator` | `data.FacilityOperators[]` | Adapter |
| `latitude`, `longitude` (WGS84) | `wells` | `data.SpatialLocation` | Adapter |
| `kb_elevation_m` | `wells.kb_elevation_m` | `data.VerticalMeasurements[]` (KB, metres) | Adapter |
| `total_depth_m` | `wells.total_depth_m` | `data.VerticalMeasurements[]` (total depth, metres) on the Wellbore | Adapter |
| `physical_well_key` (CV group key) | `wells.physical_well_key` | No direct field; keep in `data.ExtensionProperties` if needed | Adapter |
| `tenant_id` (data partition) | every table | `data-partition-id` of the target OSDU instance (chosen by the adapter, not copied) | Adapter |

### Curves (`work-product-component--WellLog`)

| PetroVault-QA field | Source | OSDU target field | Status |
|---------------------|--------|-------------------|--------|
| Curve set identity | `well_curves.id` (= `osdu_welllog_id`, = footer `osdu:welllog:id`) | Record `id` suffix; keep the UUID in `data.ExtensionProperties` | Implemented (local ID), Adapter |
| Curve version | `well_curves.curve_version`, footer `petrovault:version` | `data.ExtensionProperties` (OSDU record versions are platform-assigned) | Implemented, Adapter |
| Parent wellbore | `wells.osdu_well_id` / adapter-created Wellbore | `data.WellboreID` | Adapter |
| Depth index `DEPTH_M` (metres, strictly increasing, `0 < DEPTH_M < 15000`) | Parquet column; footer `osdu:welllog:depthUnit = m` | `data.ReferenceCurveID = "DEPTH_M"`, curve unit metres | Implemented, Adapter |
| Depth range | `well_curves.depth_min_m`, `depth_max_m` | `data.TopMeasuredDepth`, `data.BottomMeasuredDepth` | Implemented, Adapter |
| Depth step (NULL if irregular) | `well_curves.depth_step_m` | `data.SamplingInterval` | Implemented, Adapter |
| Mnemonics present | `well_curves.available_mnemonics`, footer `osdu:welllog:curveMnemonics` | `data.Curves[].Mnemonic` | Implemented, Adapter |
| Raw source name, unit and conversion per curve | `well_curves.curve_provenance_json` | `data.Curves[].CurveDescription` and `data.ExtensionProperties` | Implemented, Adapter |
| Null sentinel `-999.25` | footer `osdu:welllog:nullValue` | Null value of the dataset; nulls are NaN inside the Parquet | Implemented, Adapter |
| Parquet SHA-256 | `well_curves.sha256_hash` (never embedded in the file) | `dataset--File.Generic` `data.DatasetProperties.FileSourceInfo.Checksum` with `ChecksumAlgorithm = "SHA-256"` | Implemented, Adapter |
| Washout intervals and severity | footer `petrovault:well_profile` (`washout`), `CurveValidationResult.washout_intervals` | `data.Curves[].CurveQuality` for `CALI`; interval list in `data.ExtensionProperties` | Implemented, Adapter |
| Out-of-bounds and null counts | footer `petrovault:well_profile` (`validation`) | `data.ExtensionProperties` | Implemented, Adapter |

### Canonical mnemonics, aliases, units and physical bounds

From `ALIAS_REGISTRY` and `CANONICAL_UNITS` in
[mnemonics.py](../backend/app/petrophysics/mnemonics.py) and `PHYSICAL_BOUNDS` in
[contracts.py](../backend/app/petrophysics/contracts.py) (SPEC §2.1, §2.2). Values outside
the bounds are replaced by NaN at ingest and counted.

| Canonical mnemonic | Accepted aliases | Canonical unit | Physical bounds (min, max) | Role | OSDU curve note |
|--------------------|------------------|----------------|----------------------------|------|-----------------|
| `WELL_ID` | `UWI`, `API`, `WELLID`, `WELL_NAME` | - | - | Identifier, never a predictor | Not a curve; maps to the Wellbore |
| `DEPTH_M` | `DEPT`, `DEPTH`, `MD`, `MEASURED_DEPTH`, `DEPTH_FT` | m | (0.0, 15000.0) exclusive | Index, never a predictor | Reference curve |
| `GR` | `GAMMA`, `GR_CORR`, `CGR`, `SGR` | gAPI | (0.0, 500.0) | Predictor | Gamma ray |
| `RHOB` | `RHOZ`, `DEN`, `DENSITY`, `ZDEN` | g/cm3 | (1.0, 3.5) | Predictor | Bulk density |
| `NPHI` | `NPOR`, `NEUTRON`, `TNPH`, `NPHI_LS` | v/v | (-0.15, 1.0) | Predictor | Neutron porosity |
| `DT` | `SONIC`, `AC`, `DTC`, `DT_COMP` | us/ft | (40.0, 200.0) | Predictor | Compressional slowness |
| `LOG10_RES` | `ILD`, `RESD`, `RT`, `LLD`, `RES_DEEP` | log10(ohm.m) | (-2.0, 6.0) | Predictor | Stored as log10; the adapter either publishes `10**x` in ohm.m under the source mnemonic from provenance, or a dimensionless derived curve |
| `CALI` | `CALIPER`, `CAL`, `HCAL` | in | (4.0, 24.0) | Predictor and washout input | Caliper |
| `MEASURED_TOC` | `TOC`, `TOC_MEAS`, `PYRO_TOC`, `LECO_TOC` | wt% | (0.0, 30.0) | Target only, never a predictor | Core/lab TOC; consider a separate WellLog or a sample-analysis record |

`DELTA_LOG_R` is never stored: it exists only inside fitted pipelines (fold-isolated Passey
transformer) and must not be published as an input curve.

### Caliper bad-hole flags

PetroVault-QA does not store a per-sample bad-hole flag curve. It stores washout
**intervals** computed from `CALI` / bit size (default 8.5 in): minor for a ratio of 1.1 or
more, moderate for 1.25 or more, severe for 1.5 or more, with a minimum thickness of 0.5 m
([washout.py](../backend/app/petrophysics/washout.py), SPEC §2.5). An adapter that needs a
flag curve can rasterize the intervals onto `DEPTH_M` (Adapter).

### Data quality grade A–D

The grade is computed **per experiment** from its frozen inputs, not per curve
(SPEC §4.2, [grading.py](../backend/app/assurance/grading.py)):

| Grade | Criteria | Eligibility |
|-------|----------|-------------|
| A | All checks pass, no washouts, no drift | Full production use |
| B | All checks pass, minor washouts only, low drift | Production with monitoring |
| C | Checks pass, moderate washouts or medium drift | Research / validation only |
| D | Any check fails, severe washouts or high drift | Training blocked at preflight, certification blocked at evaluation (`422 DATA_GRADE_BLOCKED`) |

Mapping: put the grade on the derived prediction WellLog (`data.ExtensionProperties`) and
optionally a summary in `data.Curves[].CurveQuality` of the prediction curves (Adapter). Do
not copy an experiment's grade onto an input curve WellLog: the same curve can belong to
experiments with different grades.

### Predictions and provenance

| PetroVault-QA field | Source | OSDU target field | Status |
|---------------------|--------|-------------------|--------|
| `prediction`, `lower_90`, `upper_90` per depth | `GET /api/v1/experiments/{id}/predictions` (`format=json` or `parquet`) | Three curves in `data.Curves[]` of a derived WellLog, unit wt% | Implemented (API), Adapter |
| `evaluation_label` (`blind_well` / `within_well_interpolation`) | experiment | `data.ExtensionProperties` | Implemented, Adapter |
| Model type, protocol, seed, predictors | `experiments` | `data.ExtensionProperties` | Implemented, Adapter |
| `input_manifest_sha256` (RFC 8785 over frozen inputs) | `experiment_input_manifests.manifest_sha256` | `data.ExtensionProperties` | Implemented, Adapter |
| Audit `record_hash` of `experiment.complete` and the anchored checkpoint | `audit_ledger`, `ledger_checkpoints`, certificate JSON `anchored_checkpoint` | `data.ExtensionProperties` | Implemented, Adapter |
| Signed assurance certificate | `GET /api/v1/experiments/{id}/export/certificate` | `dataset--File.Generic` linked from `data.Artefacts[]` | Implemented, Adapter |
| OSDU lineage to the input WellLogs | not recorded | `data.LineageAssertions[]` | Roadmap |

## Example WellLog Record

The record below shows what an adapter could produce for one ingested curve version. It is
an illustration, not output of PetroVault-QA. `_pvqa_status` annotations are not OSDU fields:
they label each value and must be removed before submission. `<partition>` is the target
OSDU data partition, and the IDs and hashes are examples.

```json
{
  "_pvqa_status": "Every value below is Adapter-produced from Implemented PetroVault-QA data unless marked otherwise",
  "id": "<partition>:work-product-component--WellLog:pvqa-0f8e2c4a-6a1b-4d0e-9a57-3c2d1b0e7f11",
  "kind": "osdu:wks:work-product-component--WellLog:1.0.0",
  "acl": {
    "owners": ["data.default.owners@<partition>.example"],
    "viewers": ["data.default.viewers@<partition>.example"]
  },
  "legal": {
    "legaltags": ["<partition>-pvqa-legal-tag"],
    "otherRelevantDataCountries": ["NG"]
  },
  "data": {
    "Name": "WELL-001 curves v3",
    "WellboreID": "<partition>:master-data--Wellbore:pvqa-WELL-001:",
    "ReferenceCurveID": "DEPTH_M",
    "TopMeasuredDepth": 1000.0,
    "BottomMeasuredDepth": 4500.0,
    "SamplingInterval": 0.1524,
    "Datasets": ["<partition>:dataset--File.Generic:pvqa-curves-0f8e2c4a-v3:"],
    "Curves": [
      {"CurveID": "DEPTH_M", "Mnemonic": "DEPTH_M", "CurveUnit": "m", "CurveDescription": "source DEPT, ft_to_m(x0.3048)"},
      {"CurveID": "GR", "Mnemonic": "GR", "CurveUnit": "gAPI", "CurveDescription": "source GR, none"},
      {"CurveID": "RHOB", "Mnemonic": "RHOB", "CurveUnit": "g/cm3", "CurveDescription": "source RHOZ, none"},
      {"CurveID": "NPHI", "Mnemonic": "NPHI", "CurveUnit": "v/v", "CurveDescription": "source TNPH, percent_to_v/v(x0.01)"},
      {"CurveID": "DT", "Mnemonic": "DT", "CurveUnit": "us/ft", "CurveDescription": "source DTC, none"},
      {"CurveID": "LOG10_RES", "Mnemonic": "LOG10_RES", "CurveUnit": "log10(ohm.m)", "CurveDescription": "source ILD, log10(ohm.m)"},
      {"CurveID": "CALI", "Mnemonic": "CALI", "CurveUnit": "in", "CurveDescription": "source HCAL, none", "CurveQuality": "washout: 1 moderate interval"},
      {"CurveID": "MEASURED_TOC", "Mnemonic": "MEASURED_TOC", "CurveUnit": "wt%", "CurveDescription": "source TOC, none; target label only"}
    ],
    "ExtensionProperties": {
      "pvqa_status": "Implemented values, carried by the adapter",
      "pvqa_well_curves_id": "0f8e2c4a-6a1b-4d0e-9a57-3c2d1b0e7f11",
      "pvqa_curve_version": 3,
      "pvqa_parquet_sha256": "9b1d3c0a7e5f4b2a8c6d1e0f3a2b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d",
      "pvqa_raw_sha256": "4e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f",
      "pvqa_null_value": -999.25,
      "pvqa_alias_registry_version": "spec-v1",
      "pvqa_physical_bounds": {
        "GR": [0.0, 500.0], "RHOB": [1.0, 3.5], "NPHI": [-0.15, 1.0], "DT": [40.0, 200.0],
        "LOG10_RES": [-2.0, 6.0], "CALI": [4.0, 24.0], "MEASURED_TOC": [0.0, 30.0]
      },
      "pvqa_washout_intervals": [
        {"start_depth_m": 2150.0, "end_depth_m": 2152.5, "max_caliper_in": 10.9, "bit_size_in": 8.5, "severity": "moderate"}
      ],
      "pvqa_audit": {"action": "curves.version", "record_hash": "c3a1e5d7f9b2c4e6a8d0f1b3c5e7a9d2f4b6c8e0a1d3f5b7c9e2a4d6f8b0c1e3"}
    }
  }
}
```

Notes on the example:

- `CurveUnit` is shown as plain text. OSDU expects a `reference-data--UnitOfMeasure`
  record ID; the adapter must translate units through the target platform's reference
  data, and must decide how to publish `log10(ohm.m)` (see the mnemonic table).
- `pvqa_physical_bounds` copies `PHYSICAL_BOUNDS` exactly; `pvqa_washout_intervals` uses the
  `WashoutInterval` fields of SPEC §2.5.
- The `kind` version must match a WellLog schema version registered on the target platform.

## Enterprise Integration Patterns

### Pattern A: Offline / air-gapped export handoff

For sites where PetroVault-QA runs on an isolated network and the OSDU platform is on a
different network, data moves on approved media.

```mermaid
sequenceDiagram
    autonumber
    actor PA as Petrophysicist (analyst)
    participant PV as PetroVault-QA api
    participant M as Approved transfer media
    participant AD as Adapter on the OSDU side
    participant OS as OSDU platform

    PA->>PV: GET /experiments/{id}/predictions?format=parquet
    PA->>PV: GET /experiments/{id}/export/certificate?format=json
    PA->>PV: GET /experiments/{id}/export/script (export:script)
    PV-->>PA: files with SHA-256 values and Ed25519 signatures
    PA->>M: copy files, record hashes in the transfer log
    M->>AD: files arrive on the OSDU network
    AD->>AD: verify SHA-256 and the Ed25519 signatures against the published public keys
    AD->>OS: create dataset--File.Generic and WellLog records
```

- Implemented today: the predictions, certificate and signed export bundle endpoints.
  Curve Parquet download (`GET /wells/{well_id}/curves?format=parquet`) is in the SPEC but
  has no handler yet ([architecture.md](architecture.md), "Served routes").
- Adapter work: SHA-256 and signature verification on the receiving side, OSDU record
  creation, unit translation, ACL and legal tags.
- Data-management controls: the transfer log should keep the `bundle_manifest_sha256`,
  certificate `anchored_checkpoint` and audit `record_hash`, so an OSDU record can be traced
  back to a verifiable ledger entry.

### Pattern B: Connected API / service-account ingestion

For sites where an integration service may reach the PetroVault-QA API.

1. The enterprise offline issuer mints an RS256 `at+jwt` token for the integration
   principal with role `viewer` (read-only) and the target `tenant_id`. PetroVault-QA does
   not distinguish service principals from people; restricting that principal to
   non-interactive use is an issuer policy ([security.md](security.md), S-5).
2. The service calls `GET /api/v1/ingest/jobs/{job_id}`,
   `GET /api/v1/experiments/{id}`, `/predictions` and `/export/certificate` with
   `Authorization: Bearer ...` and `X-Data-Partition-ID: <tenant_id>`.
3. The adapter writes OSDU records as in Pattern A.

Constraints to plan for:

- There is no change feed, webhook or list endpoint for experiments in this release
  (`GET /experiments` is not served), so the integration needs the experiment IDs from
  the analysts or from `GET /api/v1/audit/ledger`, which requires the `admin` role.
- No request rate limiting exists; the integration should pace itself
  ([security.md](security.md), D-6).
- Pushing data **into** PetroVault-QA from OSDU (for example LAS files from a Wellbore
  DDMS) uses the normal ingest route with the `analyst` role and an `Idempotency-Key`; the
  OSDU record ID can be kept in `wells.osdu_well_id`.

### Responsibilities

| Area | PetroVault-QA | Integration adapter / data management |
|------|---------------|---------------------------------------|
| Curve QC, leakage firewall, grading | Implemented | Consumes results |
| Integrity evidence (SHA-256, ledger, Ed25519) | Implemented | Verifies on receipt and stores alongside OSDU records |
| OSDU IDs, `kind`, ACL, legal tags | Not implemented | Owns |
| Unit-of-measure reference IDs | Not implemented | Owns |
| Wellbore modelling | Not modelled | Creates one Wellbore per PetroVault well unless the site has a better mapping |
| Lineage (`LineageAssertions`) | Roadmap | Can record manually in the meantime |
