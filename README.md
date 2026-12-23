# PetroVault-QA

How well does a model trained on wireline logs generalise to a well it has never seen? PetroVault-QA checks LAS and CSV inputs, screens predictors for target leakage and evaluates total organic carbon predictions on held-out wells.

[Explore the static demo](https://petrovault-qa.netlify.app) · [Archived software](https://doi.org/10.5281/zenodo.25076662) · [Citation](CITATION.cff) · [Automated checks](https://github.com/auwalmusa/petrovault-qa/actions)

## Read the benchmark

The demo opens the Goldwyer Formation well `Theia_1` with **2,657 wireline samples**. Its 90% conformal bands (lower bound, prediction, upper bound) covered **43 of 109** blind-well assays, or **39.4%**. That gap between nominal and observed coverage is a reason to examine how the model transfers between wells.

| Task | Where to start |
| --- | --- |
| Inspect the curves and compare predictions with assays | [Browser preview](https://petrovault-qa.netlify.app) using the [bundled data](frontend/src/workspaces/theia.json) |
| Upload a custom LAS file or train a model | Run the software on premises using Docker and the [installation guide](deploy/AIRGAP_INSTALL.md) |
| Review data quality, validation and audit records | [Technical specification](docs/SPEC.md) and [test suite](backend/tests) |

## Verification and releases

Use the [CI workflow](.github/workflows/ci.yml) and [OpenAPI checks](.github/workflows/openapi-check.yml) to review a revision. Record the release or commit, input wells and held-out well when reporting results. Follow the [deployment runbook](deploy/README.md) for packaging, verification and rollback.

## Documentation

| Document | Contents |
|----------|----------|
| [docs/SPEC.md](docs/SPEC.md) | Engineering specification (authoritative contract) |
| [docs/openapi.json](docs/openapi.json) | API contract |
| [docs/architecture.md](docs/architecture.md) | C4 context, container and pipeline views and runtime reference |
| [docs/security.md](docs/security.md) | STRIDE threat model, trust boundaries, supply-chain controls |
| [docs/osdu.md](docs/osdu.md) | OSDU WellLog mapping and integration patterns |
| [deploy/README.md](deploy/README.md) | Deployment packaging, Helm, rollback |
| [deploy/AIRGAP_INSTALL.md](deploy/AIRGAP_INSTALL.md) | Offline installation runbook |
