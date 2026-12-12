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

## Terminology, Venue & Framing Contract
Applies to all documentation, deliverables and external-facing text. `docs/SPEC.md` remains the authoritative technical contract (interval fields: SPEC 5.3).

### Target venues (zero-APC Hybrid Subscription Track)
- Manuscript 1: *Geoenergy Science and Engineering* (Elsevier, Hybrid Subscription Track, $0 APC). Title: `Leakage-Controlled Blind-Well Prediction of Total Organic Carbon from Wireline Logs Using Conformal Uncertainty Quantification and Explainable Machine Learning`
- Manuscript 2: *Computers & Geosciences* (Elsevier / IAMG, Hybrid Subscription Track, $0 APC). Title: `PetroVault-QA: An OSDU-Aligned, Cryptographically Auditable Software Platform for Reproducible Subsurface Geochemical Machine Learning`
- Never name *SoftwareX* as a target venue. Bibliography entries for papers published there are fine.

### Uncertainty wording
- Never use `P10/P50/P90` for conformal intervals. Always use `90% conformal bands (lower bound, prediction, upper bound)`.

### Domain terminology
- Never use `Red-Team` or `red-teaming` in external-facing titles, abstracts or prose. Use `preflight borehole QA gate`, `blind-well validation`, `domain-shift audit` and `leakage-controlled petrophysical assurance`.
- Exception: literal paths of existing `backend/` modules, such as `assurance/red_team.py`.

### Regional framing
- Frame the methodology as formation-agnostic for frontier basins (e.g., Kolmani / Upper Benue Trough). The open-access Goldwyer Formation (Canning Basin) is the public, reproducible validation benchmark.
- Keep Goldwyer out of the Manuscript 1 title.

### Demo vs. Live boundary
- Public Netlify (`https://petrovault-qa.netlify.app`) is a static browser preview. It defaults to real Goldwyer `Theia_1` curves (2,657 wireline samples; 43/109 = 39.4% blind-well coverage).
- Custom `.las` uploads and ML training run strictly on-premise via local Docker (`Live` mode).
