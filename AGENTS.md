# PetroVault-QA Engineering Constitution

## Authoritative Contracts
- `docs/SPEC.md` and `docs/openapi.json` are the source of truth. If an implementation detail conflicts with the spec, stop and ask before changing contracts.

## Hard Verification Commands (Definition of Done)
No backend task is complete until all four commands exit 0:
- `pytest backend/tests --cov=backend/app --cov-fail-under=85`
- `ruff check backend`
- `mypy backend/app`
- `bandit -r backend/app -ll`

No frontend task is complete until both exit 0:
- `npm --prefix frontend run typecheck`
- `npm --prefix frontend run build`

## Non-Negotiable Domain & Security Invariants
1. Blind-well integrity: Use `LeaveOneGroupOut` grouped by `WELL_ID`. Never include `WELL_ID` or `DEPTH_M` in predictor matrix `X`.
2. Target-leakage firewall: Reject any predictor column matching `(?i)(toc|passey|lom|rx_eval|stdev|pyrolysis|s1|s2)` before training.
3. Fold-isolated physics: Passey DeltaLogR and imputers must be scikit-learn transformers fit strictly inside CV training folds.
4. Cryptographic auditability: Every ingest and run appends a SHA-256 hash-chained record (`prev_hash`, `record_hash`) in PostgreSQL.
5. Zero stack-trace leakage: Sanitize all HTTP 4xx/5xx responses.
6. Human-only manuscripts: Never create or edit academic prose in `papers/*.qmd` or `papers/*.tex`. Only export JSON metrics, LaTeX tables, and 300-DPI figures to `papers/artifacts/`.