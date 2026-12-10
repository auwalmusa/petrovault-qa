"""Doc-consistency gates for the T-22 architecture, security and OSDU documents.

``docs/architecture.md``, ``docs/security.md`` and ``docs/osdu.md`` restate facts whose
source of truth lives elsewhere (docs/SPEC.md, deploy/docker-compose.prod.yml, the
Dockerfiles, the Helm values, the CI workflow, the installers and backend/app). These
tests fail the suite when a document is malformed or when it drifts from those sources:

(a) the documents exist, are UTF-8 without BOM, LF-only, carry their required non-empty
    sections, and every fenced block - Mermaid in particular - is balanced and well formed;
(b) every relative Markdown link in them (and in the root README) resolves to a real file;
(c) service names, users, ports, networks, images, roles, mnemonics, physical bounds,
    installer limits, exit codes and CI gates match the code and the SPEC.
"""

from __future__ import annotations

import importlib.util
import re
from functools import cache
from pathlib import Path
from types import ModuleType
from typing import Any, get_args

import pytest
import yaml

from backend.app.api.authorization import ALL_ROLES
from backend.app.assurance.contracts import DataGrade
from backend.app.petrophysics import contracts as petro
from backend.app.petrophysics.mnemonics import ALIAS_REGISTRY, CANONICAL_UNITS

ROOT = Path(__file__).resolve().parents[2]
DOCS_DIR = ROOT / "docs"
SPEC = DOCS_DIR / "SPEC.md"
COMPOSE = ROOT / "deploy" / "docker-compose.prod.yml"
HELM_VALUES = ROOT / "deploy" / "helm" / "petrovault-qa" / "values.yaml"
DOCKER_DIR = ROOT / "deploy" / "docker"
INSTALL_SH = ROOT / "deploy" / "install_airgap.sh"
AIRGAP_RUNBOOK = ROOT / "deploy" / "AIRGAP_INSTALL.md"
CI = ROOT / ".github" / "workflows" / "ci.yml"

ARCHITECTURE = "architecture.md"
SECURITY = "security.md"
OSDU = "osdu.md"

REQUIRED_SECTIONS: dict[str, tuple[str, ...]] = {
    ARCHITECTURE: (
        "Scope and Conventions",
        "C4 Level 1: System Context",
        "C4 Level 2: Container Diagram",
        "C4 Level 3: Core Pipeline and Data Flow",
        "Offline Air-Gap Delivery Flow",
    ),
    SECURITY: (
        "Assets and Security Objectives",
        "Trust Boundaries and Host Threat Boundary",
        "STRIDE Threat Matrix",
        "Supply-Chain Controls",
        "Residual Risks and Roadmap",
        "Air-Gap Operational Security Checklist",
    ),
    OSDU: (
        "Implementation Status",
        "Schema Alignment",
        "Field Mapping Tables",
        "Example WellLog Record",
        "Enterprise Integration Patterns",
    ),
}
# Minimum Mermaid diagrams per document (C4 L1, L2, L3 component, L3 sequence, air gap).
MIN_MERMAID: dict[str, int] = {ARCHITECTURE: 5, SECURITY: 1, OSDU: 2}
STRIDE = ("Spoofing", "Tampering", "Repudiation", "Information Disclosure",
          "Denial of Service", "Elevation of Privilege")
OSDU_ENTITIES = ("master-data--Well", "master-data--Wellbore",
                 "work-product-component--WellLog", "dataset--File.Generic")
MERMAID_KINDS = frozenset({"flowchart", "graph", "sequenceDiagram"})

FENCE = re.compile(r"^(?P<ticks>`{3,})(?P<lang>[^`\s]*)\s*$")
H2 = re.compile(r"^## (?P<title>.+?)\s*$")
LINK = re.compile(r"(?<!!)\[[^\]]*\]\((?P<target>[^)\s]+)\)")
INLINE_CODE = re.compile(r"`[^`\n]*`")
QUOTED = re.compile(r'"[^"]*"')
SEQ_DECL = re.compile(r"^\s*(?:participant|actor)\s+(?P<name>\w+)\b")
SEQ_MSG = re.compile(r"^\s*(?P<src>\w+)\s*-{1,2}[>x)]{1,2}[+-]?\s*(?P<dst>\w+)\s*:")


# ------------------------------------------------------------------- helpers


@cache
def _doc(name: str) -> str:
    """The document text after the byte-level checks of (a)."""
    data = (DOCS_DIR / name).read_bytes()
    assert not data.startswith(b"\xef\xbb\xbf"), f"{name}: UTF-8 BOM"
    assert b"\r" not in data, f"{name}: CR / CRLF line endings (LF only)"
    assert data.endswith(b"\n"), f"{name}: missing final newline"
    return data.decode("utf-8", errors="strict")


@cache
def _source(path: Path) -> str:
    """A source-of-truth file, line endings normalized (checkouts may be CRLF)."""
    return path.read_text(encoding="utf-8").replace("\r\n", "\n")


def _fences(text: str, name: str) -> list[tuple[str, list[str]]]:
    """Every fenced block as ``(language, body lines)``; asserts the fences balance."""
    blocks: list[tuple[str, list[str]]] = []
    opener: str | None = None
    lang, body, start = "", [], 0
    for number, line in enumerate(text.split("\n"), start=1):
        match = FENCE.match(line)
        if opener is None:
            if match:
                opener, lang, body, start = match["ticks"], match["lang"], [], number
        elif line.strip() == opener:
            blocks.append((lang, body))
            opener = None
        else:
            body.append(line)
    assert opener is None, f"{name}: code fence opened on line {start} is never closed"
    return blocks


def _prose(text: str) -> str:
    """``text`` with fenced blocks removed (headings and links inside code do not count)."""
    out: list[str] = []
    inside: str | None = None
    for line in text.split("\n"):
        match = FENCE.match(line)
        if inside is None and match:
            inside = match["ticks"]
        elif inside is not None and line.strip() == inside:
            inside = None
        elif inside is None:
            out.append(line)
    return "\n".join(out)


def _sections(text: str) -> dict[str, str]:
    sections: dict[str, list[str]] = {}
    current: list[str] | None = None
    for line in text.split("\n"):
        match = H2.match(line)
        if match:
            current = sections.setdefault(match["title"], [])
        elif current is not None:
            current.append(line)
    return {title: "\n".join(lines) for title, lines in sections.items()}


def _table_row(text: str, first_cell: str) -> str:
    """The single Markdown table row whose first cell is exactly ``first_cell``."""
    rows = [line for line in text.split("\n")
            if line.startswith("|") and line.split("|")[1].strip() == first_cell]
    assert len(rows) == 1, f"expected one table row starting {first_cell!r}, found {len(rows)}"
    return rows[0]


def _section(name: str, title: str) -> str:
    return _sections(_doc(name))[title]


@cache
def _compose() -> dict[str, Any]:
    data = yaml.safe_load(_source(COMPOSE))
    assert isinstance(data, dict)
    return data


def _load_script(path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"_pv_{path.stem}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _sh_int(name: str) -> int:
    """An integer constant of the Python verifier embedded in install_airgap.sh."""
    match = re.search(rf"^{name} = (?P<value>[0-9_ <]+?)\s*(?:#.*)?$", _source(INSTALL_SH),
                      re.MULTILINE)
    assert match, f"{name} not found in install_airgap.sh"
    value = match["value"].replace("_", "").strip()
    if "<<" in value:
        base, shift = (int(part) for part in value.split("<<"))
        return base << shift
    return int(value)


def _human(size: int) -> str:
    for unit, factor in (("MiB", 1 << 20), ("KiB", 1 << 10)):
        if size % factor == 0:
            return f"{size // factor} {unit}"
    return f"{size} bytes"


# ------------------------------------------- (a) existence, encoding, structure


@pytest.mark.parametrize("name", sorted(REQUIRED_SECTIONS))
def test_doc_is_utf8_lf_and_has_required_nonempty_sections(name: str) -> None:
    text = _doc(name)
    assert text.startswith("# "), f"{name}: must start with a level-1 title"
    sections = _sections(_prose(text))
    for title in REQUIRED_SECTIONS[name]:
        assert title in sections, f"{name}: missing section '## {title}'"
    full = _sections(text)
    for title in REQUIRED_SECTIONS[name]:
        body = re.sub(r"^#{3,6} .*$", "", full[title], flags=re.MULTILINE)
        assert body.strip(), f"{name}: section '## {title}' is empty"


@pytest.mark.parametrize("name", sorted(REQUIRED_SECTIONS))
def test_fences_balance_and_mermaid_blocks_are_well_formed(name: str) -> None:
    blocks = _fences(_doc(name), name)
    diagrams = [body for lang, body in blocks if lang == "mermaid"]
    assert len(diagrams) >= MIN_MERMAID[name], f"{name}: expected Mermaid diagrams"
    for body in diagrams:
        lines = [line for line in body if line.strip() and not line.strip().startswith("%%")]
        assert lines, f"{name}: empty Mermaid block"
        kind = lines[0].split()[0]
        assert kind in MERMAID_KINDS, f"{name}: unsupported Mermaid diagram type {kind!r}"
        for line in lines:
            assert "```" not in line, f"{name}: stray fence inside Mermaid: {line!r}"
            bare = QUOTED.sub("", line)
            assert bare.count('"') == 0, f"{name}: unbalanced quote: {line!r}"
            for left, right in ("[]", "()", "{}"):
                assert bare.count(left) == bare.count(right), \
                    f"{name}: unbalanced {left}{right} in Mermaid line {line!r}"
        if kind in {"flowchart", "graph"}:
            opened = sum(1 for line in lines if line.strip().startswith("subgraph "))
            closed = sum(1 for line in lines if line.strip() == "end")
            assert opened == closed, f"{name}: {opened} subgraph(s) but {closed} end(s)"
        else:
            declared = {m["name"] for line in lines if (m := SEQ_DECL.match(line))}
            for line in lines:
                if message := SEQ_MSG.match(line):
                    for who in (message["src"], message["dst"]):
                        assert who in declared, f"{name}: undeclared participant {who!r}"


def test_json_examples_parse() -> None:
    import json

    for name in REQUIRED_SECTIONS:
        for lang, body in _fences(_doc(name), name):
            if lang == "json":
                json.loads("\n".join(body))


def test_security_doc_covers_all_six_stride_categories() -> None:
    matrix = _section(SECURITY, "STRIDE Threat Matrix")
    for category in STRIDE:
        assert f"### {category}" in matrix, f"STRIDE category {category} missing"
        rows = re.findall(rf"^\| {category[0]}-\d+ \|", matrix, re.MULTILINE)
        assert rows, f"no threat rows for {category}"


def test_osdu_doc_names_every_target_entity_and_labels_status() -> None:
    text = _doc(OSDU)
    for entity in OSDU_ENTITIES:
        assert f"`{entity}`" in text, entity
    status = _section(OSDU, "Implementation Status")
    for label in ("Implemented", "Adapter", "Roadmap"):
        assert f"**{label}**" in status, label


def test_unimplemented_features_are_never_claimed() -> None:
    """The ledger has no Merkle tree; any mention must say it is not implemented."""
    for name in REQUIRED_SECTIONS:
        for line in _doc(name).split("\n"):
            if "merkle" in line.lower():
                assert re.search(r"(?i)\bnot\b|roadmap|no merkle", line), \
                    f"{name}: Merkle mentioned as if implemented: {line!r}"


# --------------------------------------------------- (b) relative links resolve


def _links(path: Path) -> list[str]:
    text = INLINE_CODE.sub("", _prose(path.read_text(encoding="utf-8")))
    return [m["target"] for m in LINK.finditer(text)]


@pytest.mark.parametrize("path", [*(DOCS_DIR / n for n in sorted(REQUIRED_SECTIONS)),
                                  ROOT / "README.md"], ids=lambda p: p.name)
def test_relative_links_resolve_to_repository_files(path: Path) -> None:
    targets = _links(path)
    assert targets, f"{path.name}: no links found"
    for target in targets:
        if re.match(r"^(?:[a-z][a-z0-9+.-]*:|#)", target):
            continue  # external URL, mailto:, or in-page anchor
        relative = target.split("#", 1)[0]
        resolved = (path.parent / relative).resolve()
        assert resolved.is_relative_to(ROOT), f"{path.name}: link escapes the repo: {target}"
        assert resolved.exists(), f"{path.name}: broken link {target}"


def test_readme_links_the_three_documents() -> None:
    targets = set(_links(ROOT / "README.md"))
    for name in REQUIRED_SECTIONS:
        assert f"docs/{name}" in targets, f"README.md does not link docs/{name}"


def test_documents_link_each_other_and_the_runbook() -> None:
    for name in REQUIRED_SECTIONS:
        targets = set(_links(DOCS_DIR / name))
        for other in REQUIRED_SECTIONS.keys() - {name}:
            assert other in targets, f"{name} does not link {other}"
    for name in (ARCHITECTURE, SECURITY):
        assert "../deploy/AIRGAP_INSTALL.md" in set(_links(DOCS_DIR / name)), name


# ------------------------------------------- (c) no drift from the sources of truth


def _inventory() -> str:
    return _section(ARCHITECTURE, "C4 Level 2: Container Diagram")


def test_container_inventory_lists_exactly_the_compose_services() -> None:
    services = set(_compose()["services"])
    rows = re.findall(r"^\| `(?P<name>[a-z-]+)` \|", _inventory(), re.MULTILINE)
    assert set(rows) == services, "inventory rows differ from docker-compose.prod.yml services"
    assert len(rows) == len(services), "duplicate inventory rows"


@pytest.mark.parametrize("service", sorted(yaml.safe_load(COMPOSE.read_text(
    encoding="utf-8"))["services"]))
def test_inventory_row_matches_compose_service(service: str) -> None:
    spec = _compose()["services"][service]
    row = _table_row(_inventory(), f"`{service}`")
    assert f"`{spec['user']}`" in row, f"{service}: user {spec['user']} not in the row"
    for network in spec["networks"]:
        assert f"`{network}`" in row, f"{service}: network {network} not in the row"
    repo = re.search(r"\$\{PV_[A-Z_]+_IMAGE_REPO:-(?P<repo>[^}]+)\}", spec["image"])
    assert repo, f"{service}: image is not REPO@sha256:DIGEST"
    assert "@sha256:${" in spec["image"], f"{service}: image is not digest-pinned"
    assert f"`{repo['repo']}`" in row, f"{service}: image {repo['repo']} not in the row"
    for port in spec.get("ports", []):
        host, container = port.rsplit(":", 1)
        assert f"`{host}`" in row and container in row, f"{service}: port {port}"
    if not spec.get("ports"):
        assert "| none |" in row, f"{service}: publishes no port, row must say none"
    # The row inherits the x-hardening claims stated above the table.
    assert spec["read_only"] is True and spec["cap_drop"] == ["ALL"], service
    assert "no-new-privileges:true" in spec["security_opt"], service


def test_backend_network_is_internal_as_documented() -> None:
    assert _compose()["networks"]["backend"]["internal"] is True
    assert "`backend` network is `internal: true`" in _doc(ARCHITECTURE)


def test_helm_users_and_ports_agree_with_compose_and_docs() -> None:
    values = yaml.safe_load(_source(HELM_VALUES))
    services = _compose()["services"]
    pairs = {"api": "api", "worker": "worker", "frontend": "frontend",
             "postgres": "postgresql.primary", "redis": "redis", "minio": "minio"}
    for service, key in pairs.items():
        node: Any = values
        for part in key.split("."):
            node = node[part]
        ctx = node["podSecurityContext"]
        assert f"{ctx['runAsUser']}:{ctx['runAsGroup']}" == services[service]["user"], service
    text = _doc(ARCHITECTURE)
    assert f"port {values['api']['service']['port']}" in text
    assert f"port {values['frontend']['service']['port']}" in text
    assert f"`{values['ingress']['hosts'][0]['host']}`" in text
    assert f"`{values['ingress']['annotations']['cert-manager.io/issuer']}`" in text


def test_dockerfile_base_images_are_the_documented_ones() -> None:
    text = _doc(ARCHITECTURE)
    bases = re.findall(r"^ARG [A-Z_]+_IMAGE=(?P<ref>\S+)$",
                       "\n".join(_source(p) for p in sorted(DOCKER_DIR.glob("*.Dockerfile"))),
                       re.MULTILINE)
    assert len(bases) >= 4
    for ref in bases:
        assert "@sha256:" in ref, f"base image not digest-pinned: {ref}"
        assert f"`{ref.split('@', 1)[0]}`" in text, f"base image {ref} not documented"
    frontend = _source(DOCKER_DIR / "frontend.Dockerfile")
    pin = re.search(r"'(?P<pkg>nginx@nginx~[0-9.]+)'", frontend)
    assert pin and f"`{pin['pkg']}`" in text, "nginx.org package pin drifted"


def test_leakage_regex_matches_spec_code_and_docs() -> None:
    pattern = petro.LEAKAGE_PATTERN.pattern
    assert pattern == "(?i)(toc|passey|lom|rx_eval|stdev|pyrolysis|s1|s2)"
    assert pattern in _source(SPEC)
    assert f"`{pattern}`" in _doc(ARCHITECTURE)


def _spec_physical_bounds() -> dict[str, tuple[float, float]]:
    block = re.search(r"PHYSICAL_BOUNDS = \{(?P<body>.*?)\n\}", _source(SPEC), re.DOTALL)
    assert block, "PHYSICAL_BOUNDS not found in SPEC.md"
    return {m["name"]: (float(m["lo"]), float(m["hi"])) for m in re.finditer(
        r'"(?P<name>[A-Z0-9_]+)": \((?P<lo>-?[0-9.]+), (?P<hi>-?[0-9.]+)\)', block["body"])}


def test_physical_bounds_match_spec_code_and_osdu_doc() -> None:
    spec = _spec_physical_bounds()
    assert spec == petro.PHYSICAL_BOUNDS, "SPEC 2.2 and contracts.PHYSICAL_BOUNDS differ"
    text = _doc(OSDU)
    for name, (lo, hi) in spec.items():
        row = _table_row(text, f"`{name}`")
        assert f"({lo}, {hi})" in row, f"{name}: bounds ({lo}, {hi}) not in the mnemonic row"
        assert f'"{name}": [{lo}, {hi}]' in text, f"{name}: bounds missing from the JSON example"
    lo, hi = petro.DEPTH_BOUNDS_M
    assert f"({lo}, {hi}) exclusive" in _table_row(text, "`DEPTH_M`")


def _spec_aliases() -> dict[str, tuple[str, ...]]:
    section = _source(SPEC).split("### 2.1 Canonical Mnemonic Alias Map", 1)[1]
    section = section.split("**Alias Resolution Rules:**", 1)[0]
    aliases: dict[str, tuple[str, ...]] = {}
    for line in section.split("\n"):
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) == 4 and re.fullmatch(r"`[A-Z0-9_]+`", cells[0]):
            aliases[cells[0].strip("`")] = tuple(re.findall(r"`([^`]+)`", cells[2]))
    return aliases


def test_alias_registry_matches_spec_and_osdu_doc() -> None:
    assert _spec_aliases() == ALIAS_REGISTRY, "SPEC 2.1 and ALIAS_REGISTRY differ"
    text = _doc(OSDU)
    for canonical, aliases in ALIAS_REGISTRY.items():
        row = _table_row(text, f"`{canonical}`")
        cells = [cell.strip() for cell in row.strip().strip("|").split("|")]
        assert tuple(re.findall(r"`([^`]+)`", cells[1])) == aliases, canonical
        if canonical in CANONICAL_UNITS:
            assert cells[2] == CANONICAL_UNITS[canonical], f"{canonical}: unit drifted"


def test_washout_thresholds_and_grades_match_code() -> None:
    text = _doc(OSDU)
    for value in (petro.WASHOUT_MINOR_RATIO, petro.WASHOUT_MODERATE_RATIO,
                  petro.WASHOUT_SEVERE_RATIO, petro.WASHOUT_MIN_INTERVAL_M,
                  petro.DEFAULT_BIT_SIZE_IN):
        assert str(value) in text, f"washout constant {value} not documented"
    for grade in get_args(DataGrade):
        _table_row(text, grade)
    assert "422 DATA_GRADE_BLOCKED" in text


def test_rbac_roles_match_the_authorization_matrix() -> None:
    for name in (ARCHITECTURE, SECURITY):
        text = _doc(name)
        for role in ALL_ROLES:
            assert f"`{role}`" in text, f"{name}: role {role} not documented"
    for invented in ("`reviewer`", "`service_account`", "`superadmin`"):
        assert invented not in _doc(SECURITY), f"invented role {invented}"


def test_installer_bounds_match_install_script_spec_and_security_doc() -> None:
    spec = _source(SPEC).split("### 6.5 Amendment A-T20", 1)[1].split("#### 6.5.1", 1)[0]
    security = _doc(SECURITY)
    for constant in ("SIDECAR_MAX", "MANIFEST_MAX", "EXT_HEADER_MAX"):
        human = _human(_sh_int(constant))
        assert human in spec, f"SPEC 6.5 does not state {constant} = {human}"
        assert human in security, f"security.md does not state {constant} = {human}"
        assert f"`{constant}`" in security
    signature = _sh_int("SIG_BYTES")
    assert f"{signature}-byte" in spec and f"exactly {signature} bytes" in security
    members = _sh_int("MAX_ARCHIVE_MEMBERS")
    assert f"{members:,}" in spec and f"{members:,}" in security
    assert "pthread_sigmask" in _source(INSTALL_SH) and "pthread_sigmask" in security
    assert "RENAME_NOREPLACE" in _source(INSTALL_SH) and "RENAME_NOREPLACE" in security


def test_exit_codes_match_the_runbook() -> None:
    runbook = _source(AIRGAP_RUNBOOK)
    security = _section(SECURITY, "Air-Gap Operational Security Checklist")
    for code in ("`0`", "`1`", "`129` / `130` / `143`"):
        assert f"| {code} |" in runbook, f"runbook lost exit status {code}"
        assert f"| {code} |" in security, f"security.md lost exit status {code}"


def test_airgap_phases_match_the_runbook() -> None:
    runbook = _source(AIRGAP_RUNBOOK)
    phases = [int(n) for n in re.findall(r"^(\d)\. \*\*", runbook, re.MULTILINE)]
    phases += [int(n) for n in re.findall(r"^(\d)\. `docker load`", runbook, re.MULTILINE)]
    assert sorted(phases) == list(range(6)), "runbook no longer has phases 0-5"
    flow = _section(ARCHITECTURE, "Offline Air-Gap Delivery Flow")
    for phase in range(6):
        _table_row(flow, str(phase))
        assert f"Phase {phase}<br/>" in flow


def test_ci_gates_match_the_workflow() -> None:
    workflow = yaml.safe_load(_source(CI))
    security = _section(SECURITY, "Supply-Chain Controls")
    jobs = list(workflow["jobs"])
    assert len(jobs) == 5, "security.md documents five blocking CI jobs"
    for job in jobs:
        assert f"`{job}`" in security, f"CI job {job} not documented"
    assert f"`{workflow['env']['TRIVY_VERSION']}`" in security
    assert "40-character" in security
    trivyignore = _source(ROOT / ".trivyignore")
    entries = [line for line in trivyignore.split("\n")
               if line.strip() and not line.lstrip().startswith("#")]
    if not entries:
        assert "**no exceptions**" in security


def test_sbom_spec_versions_match_the_bundle_gate() -> None:
    bundle = _load_script(ROOT / "deploy" / "scripts" / "airgap_bundle.py")
    versions = tuple(bundle.CYCLONEDX_SPEC_VERSIONS)
    assert versions == ("1.4", "1.5", "1.6", "1.7")
    documented = ", ".join(versions[:-1]) + f" or {versions[-1]}"
    assert documented in _doc(SECURITY)
