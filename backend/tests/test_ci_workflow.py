"""Governance gates over the GitHub Actions workflows (docs/SPEC.md 6.4.1 / 6.4.2, T-21).

The CI definition is itself a supply-chain surface: these tests fail the suite when a
workflow loses least-privilege permissions, references an action by a mutable tag,
pulls a compromised Trivy release (CVE-2026-33634), or drops one of the blocking gates.
They also exercise the CI helpers (protected-path guard, diff-base resolver).
"""

from __future__ import annotations

import importlib.util
import os
import re
import shutil
import subprocess  # nosec B404 - runs git and the repo's own CI helper scripts
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
CI = WORKFLOWS / "ci.yml"
ALL_WORKFLOWS = sorted([*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")])
SHA40 = re.compile(r"^[0-9a-f]{40}$")
USES_LINE = re.compile(
    r"^\s*(?:-\s+)?uses:\s*(?P<action>[^@\s]+)@(?P<ref>\S+)(?:\s+#\s*(?P<comment>\S+))?\s*$")

# Every action CI may run, by the commit its release tag resolved to (`git ls-remote`;
# annotated tags peeled with ^{}). Updating an action means updating this table.
PINNED_ACTIONS: dict[str, dict[str, str]] = {
    "actions/checkout": {"3d3c42e5aac5ba805825da76410c181273ba90b1": "v7.0.1"},
    "actions/setup-python": {"6d4fd22b20465ccc0f7354476588e8df7c9ca0e0": "v7.1.0"},
    "actions/setup-node": {"8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce": "v7.2.0"},
    "actions/upload-artifact": {"cf430e030ddbb5b0abf93d22962f4752f3646cd9": "v7.0.2"},
    # v0.36.0 is an annotated tag: a9c7b0f0... is the tag object, ed142fd0... the commit.
    "aquasecurity/trivy-action": {"ed142fd0673e97e23eac54620cfb913e5ce36c25": "v0.36.0"},
}
FIRST_PARTY_IMAGES = ("api", "worker", "frontend", "minio-bootstrap")


# ------------------------------------------------------------------- strict loading


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate mapping keys (PyYAML keeps the last silently)."""


def _no_duplicates(loader: _StrictLoader, node: yaml.MappingNode,
                   deep: bool = False) -> dict[Any, Any]:
    seen: set[Any] = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise yaml.constructor.ConstructorError(
                None, None, f"duplicate key {key!r}", key_node.start_mark)
        seen.add(key)
    return loader.construct_mapping(node, deep=deep)


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_duplicates)


def _load(path: Path) -> dict[str, Any]:
    data = yaml.load(path.read_text(encoding="utf-8"), Loader=_StrictLoader)  # nosec B506
    assert isinstance(data, dict), f"{path.name}: not a mapping"
    return data


def _triggers(workflow: dict[str, Any]) -> dict[str, Any]:
    # YAML 1.1 (PyYAML) reads the bare key `on` as boolean True.
    on = workflow.get("on", workflow.get(True))
    assert isinstance(on, dict), "triggers must be a mapping"
    return on


WORKFLOW = _load(CI)
JOBS: dict[str, dict[str, Any]] = WORKFLOW["jobs"]


def _steps(job: str | None = None) -> Iterator[tuple[str, dict[str, Any]]]:
    for name, body in JOBS.items():
        if job is None or name == job:
            for step in body.get("steps", []):
                yield name, step


def _runs(job: str | None = None) -> str:
    return "\n".join(str(step.get("run", "")) for _, step in _steps(job))


def _job_with(text: str) -> str:
    owners = [name for name in JOBS if text in _runs(name)]
    assert owners, f"no CI job runs {text!r}"
    return owners[0]


def _env(value: str, job: str) -> str:
    """Resolve ${{ env.X }} against job- then workflow-level env."""
    def sub(m: re.Match[str]) -> str:
        name = m.group(1)
        scope = {**WORKFLOW.get("env", {}), **JOBS[job].get("env", {})}
        assert name in scope, f"undefined env {name}"
        return str(scope[name])
    return re.sub(r"\$\{\{\s*env\.([A-Z_]+)\s*\}\}", sub, value)


def _step_pins(var: str, job: str | None = None) -> list[str]:
    """``var`` as pinned on each step whose script uses ``$var`` (asserts it is step-local)."""
    pins = []
    for name, step in _steps(job):
        if re.search(rf"\${var}\b|\$\{{{var}\}}", str(step.get("run", ""))):
            value = step.get("env", {}).get(var)
            assert value, f"{name}/{step.get('name')}: ${var} used without a step-level pin"
            pins.append(str(value))
    assert pins, f"no step uses ${var}"
    return pins


# ------------------------------------------------------- (a) structure and triggers


@pytest.mark.parametrize("path", ALL_WORKFLOWS, ids=lambda p: p.name)
def test_workflows_are_strict_yaml(path: Path) -> None:
    workflow = _load(path)
    assert workflow.get("name") and isinstance(workflow.get("jobs"), dict) and workflow["jobs"]
    for name, job in workflow["jobs"].items():
        assert job.get("runs-on"), f"{name}: runs-on missing"
        assert isinstance(job.get("timeout-minutes"), int), f"{name}: no timeout"


def test_strict_loader_rejects_duplicate_keys() -> None:
    with pytest.raises(yaml.constructor.ConstructorError, match="duplicate key"):
        yaml.load("jobs: {}\njobs: {}\n", Loader=_StrictLoader)  # nosec B506


def test_ci_runs_on_push_and_pull_request_to_main_and_feature_branches() -> None:
    on = _triggers(WORKFLOW)
    assert set(on) >= {"push", "pull_request"}
    assert "pull_request_target" not in on and "workflow_run" not in on
    push_branches = on["push"]["branches"]
    assert "**" in push_branches or {"main", "t*"} <= set(push_branches)
    assert "main" in on["pull_request"]["branches"]


def test_ci_cancels_superseded_runs() -> None:
    concurrency = WORKFLOW["concurrency"]
    assert "github.ref" in concurrency["group"]
    assert "cancel-in-progress" in concurrency


# ----------------------------------------------------- (b) least-privilege token


@pytest.mark.parametrize("path", ALL_WORKFLOWS, ids=lambda p: p.name)
def test_top_level_permissions_are_read_only(path: Path) -> None:
    workflow = _load(path)
    assert workflow["permissions"] == {"contents": "read"}
    for name, job in workflow["jobs"].items():
        permissions = job.get("permissions", {})
        assert isinstance(permissions, dict), f"{name}: permissions must be explicit"
        assert "write" not in permissions.values(), f"{name}: write permission granted"


def test_checkouts_do_not_persist_the_token() -> None:
    for path in ALL_WORKFLOWS:
        for job in _load(path)["jobs"].values():
            for step in job.get("steps", []):
                if str(step.get("uses", "")).startswith("actions/checkout@"):
                    assert step.get("with", {}).get("persist-credentials") is False, path.name


def test_run_scripts_never_interpolate_expressions() -> None:
    """Untrusted event data reaches scripts only through env (no script injection)."""
    for path in ALL_WORKFLOWS:
        for job in _load(path)["jobs"].values():
            for step in job.get("steps", []):
                assert "${{" not in str(step.get("run", "")), f"{path.name}: {step.get('name')}"


# ----------------------------------------------------- (c) immutable action pins


def _uses_lines() -> list[tuple[str, int, re.Match[str]]]:
    found = []
    for path in ALL_WORKFLOWS:
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if re.match(r"^\s*(-\s+)?uses:", line):
                match = USES_LINE.match(line)
                assert match, f"{path.name}:{number}: unparsable uses: {line.strip()}"
                found.append((path.name, number, match))
    return found


def test_every_action_is_pinned_to_a_full_commit_sha() -> None:
    uses = _uses_lines()
    assert uses
    parsed = [str(step["uses"]) for path in ALL_WORKFLOWS
              for job in _load(path)["jobs"].values() for step in job.get("steps", [])
              if "uses" in step]
    assert len(parsed) == len(uses)  # every structured `uses:` was seen line-wise
    for name, number, match in uses:
        where = f"{name}:{number}"
        assert not match["action"].startswith(("./", "docker://")), where
        assert SHA40.match(match["ref"]), f"{where}: {match['ref']} is not a 40-hex SHA"
        assert match["comment"] and re.match(r"^v\d+\.\d+\.\d+$", match["comment"]), \
            f"{where}: pin needs an inline release comment (# vX.Y.Z)"


def test_pinning_covers_every_workflow_file() -> None:
    """The pin checks run over ALL .github/workflows/*.yml|*.yaml, not just ci.yml."""
    names = {p.name for p in ALL_WORKFLOWS}
    assert {"ci.yml", "openapi-check.yml"} <= names
    on_disk = {p.name for p in WORKFLOWS.iterdir() if p.suffix in (".yml", ".yaml")}
    assert names == on_disk
    pinned_files = {name for name, _, match in _uses_lines() if SHA40.match(match["ref"])}
    assert pinned_files == names, f"workflows without SHA-pinned actions: {names - pinned_files}"


def test_every_action_pin_is_an_approved_release_commit() -> None:
    for name, number, match in _uses_lines():
        approved = PINNED_ACTIONS.get(match["action"])
        assert approved, f"{name}:{number}: {match['action']} is not an approved action"
        assert match["ref"] in approved and approved[match["ref"]] == match["comment"], \
            f"{name}:{number}: {match['ref']} is not the approved commit of {match['comment']}"


# ------------------------------------------- (d) no compromised Trivy releases


def _version(text: str) -> tuple[int, int, int]:
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", text.strip())
    assert match, f"not an exact version: {text!r}"
    major, minor, patch = (int(g) for g in match.groups())
    return major, minor, patch


def trivy_version_problem(kind: str, version: str) -> str | None:
    """Why ``version`` of ``kind`` (trivy-action, setup-trivy, trivy) is banned, or None."""
    if version.strip().lower() in ("latest", "master", "main", ""):
        return f"{kind}: mutable reference {version!r}"
    try:
        v = _version(version)
    except AssertionError:
        return f"{kind}: not an exact version {version!r}"
    if kind == "trivy-action" and v < (0, 36, 0):   # covers the hijacked 0.0.1-0.34.2
        return f"trivy-action {version} is compromised or predates v0.36.0"
    if kind == "trivy-action" and not version.startswith("v"):
        return f"trivy-action {version}: unprefixed tags were hijacked"
    if kind == "setup-trivy" and v < (0, 2, 6):
        return f"setup-trivy {version} < 0.2.6"
    if kind == "trivy" and (0, 69, 4) <= v <= (0, 69, 6):
        return f"Trivy {version} is a compromised release (CVE-2026-33634)"
    return None


@pytest.mark.parametrize(("kind", "version", "banned"), [
    ("trivy-action", "0.0.1", True), ("trivy-action", "0.34.2", True),
    ("trivy-action", "v0.34.2", True), ("trivy-action", "v0.35.0", True),
    ("trivy-action", "0.36.0", True), ("trivy-action", "v0.36.0", False),
    ("trivy-action", "master", True), ("setup-trivy", "v0.2.5", True),
    ("setup-trivy", "v0.2.6", False), ("trivy", "v0.69.3", False),
    ("trivy", "v0.69.4", True), ("trivy", "v0.69.6", True), ("trivy", "v0.69.7", False),
    ("trivy", "latest", True), ("trivy", "v0.70", True), ("trivy", "v0.70.0", False),
])
def test_trivy_version_policy(kind: str, version: str, banned: bool) -> None:
    assert (trivy_version_problem(kind, version) is not None) is banned


def test_no_compromised_trivy_release_is_referenced() -> None:
    for name, number, match in _uses_lines():
        action = match["action"].split("/")[-1]
        if action in ("trivy-action", "setup-trivy"):
            problem = trivy_version_problem(action, match["comment"] or "")
            assert problem is None, f"{name}:{number}: {problem}"
    trivy_steps = [(job, step) for job, step in _steps()
                   if str(step.get("uses", "")).startswith("aquasecurity/trivy-action@")]
    assert trivy_steps
    for job, step in trivy_steps:
        version = _env(str(step.get("with", {}).get("version", "")), job)
        assert trivy_version_problem("trivy", version) is None, step.get("name")
        assert str(step["with"].get("skip-setup-trivy", "false")).lower() == "false"


@pytest.mark.parametrize("path", ALL_WORKFLOWS, ids=lambda p: p.name)
def test_banned_trivy_versions_and_latest_appear_nowhere(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert not re.search(r"(?i)\blatest\b", text), "mutable `latest` reference"
    assert not re.search(r"\bv?0\.69\.[4-6]\b", text), "compromised Trivy v0.69.4-v0.69.6"
    for line in text.splitlines():
        if "trivy" in line.lower():
            for token in re.findall(r"\bv?\d+\.\d+\.\d+\b", line):
                if "trivy-action" in line:
                    assert _version(token) > (0, 34, 2), f"compromised trivy-action: {line}"
                if "setup-trivy" in line:
                    assert _version(token) >= (0, 2, 6), f"setup-trivy < 0.2.6: {line}"
            assert not re.search(r"(trivy-action|setup-trivy)@(?![0-9a-f]{40}\b)", line), line


# ------------------------------------------------------- (e) required gates


def test_backend_gate_runs_tests_lint_types_and_sast() -> None:
    job = _job_with("--cov-fail-under=85")
    runs = _runs(job)
    assert re.search(r"pytest backend/tests\b", runs)
    assert "--cov=backend/app" in runs and "--cov-fail-under=85" in runs
    assert "ruff check backend deploy/scripts" in runs
    assert "mypy backend/app deploy/scripts" in runs
    assert "bandit -r backend/app -ll" in runs
    assert "git diff --check" in runs
    assert "--require-hashes" in runs


def test_frontend_gate_installs_cleanly_checks_and_builds() -> None:
    job = _job_with("npm run build")
    runs = _runs(job)
    assert re.search(r"\bnpm ci\b", runs)
    scripts = (ROOT / "frontend" / "package.json").read_text(encoding="utf-8")
    for script in ("lint", "typecheck", "build", "test:e2e"):
        if f'"{script}"' in scripts:
            assert f"npm run {script}" in runs, f"frontend script {script} not run in CI"
    uploads = [s for _, s in _steps(job) if "upload-artifact@" in str(s.get("uses", ""))]
    assert any(s["with"]["path"] == "frontend/dist" for s in uploads)


def test_helm_lint_strict_runs_with_defaults_and_rollback_hook() -> None:
    job = _job_with("petrovault-qa/ci/test-values.yaml")
    lints = [str(s.get("run", "")) for _, s in _steps(job) if " lint " in str(s.get("run", ""))]
    assert len(lints) >= 2 and all("--strict" in run for run in lints)
    assert any("rollbackHook.enabled=true" not in run for run in lints)
    assert any("migrations.rollbackHook.enabled=true" in run
               and "migrations.rollbackHook.image.digest=" in run for run in lints)
    for pin in _step_pins("HELM_IMAGE", job):
        assert re.match(r"^alpine/helm:[0-9.]+@sha256:[0-9a-f]{64}$", pin), pin
    assert all("--network none" in run for run in lints)


@pytest.mark.parametrize("path", ALL_WORKFLOWS, ids=lambda p: p.name)
def test_no_image_variable_leaks_from_workflow_or_job_env(path: Path) -> None:
    """`*_IMAGE` pins stay on the steps that run them: a workflow- or job-level HELM_IMAGE
    leaks into pytest, where install_airgap.sh rejects ambient image overrides."""
    workflow = _load(path)
    leaked = [k for k in workflow.get("env", {}) if str(k).endswith("_IMAGE")]
    assert not leaked, f"{path.name}: workflow-level env defines {leaked}"
    for name, job in workflow["jobs"].items():
        leaked = [k for k in job.get("env", {}) if str(k).endswith("_IMAGE")]
        assert not leaked, f"{path.name}/{name}: job-level env defines {leaked}"


def test_image_pins_never_reach_pytest_steps() -> None:
    for name, step in _steps():
        if re.search(r"\bpytest\b", str(step.get("run", ""))):
            leaked = [k for k in step.get("env", {}) if str(k).endswith("_IMAGE")]
            assert not leaked, f"{name}/{step.get('name')}: {leaked} set on a pytest step"


def test_deploy_job_runs_deploy_tests_and_protected_path_guard() -> None:
    job = _job_with("protected_paths.py")
    runs = _runs(job)
    assert "backend/tests/test_deploy_assets.py" in runs
    assert "backend/tests/test_migrate_rollback.py" in runs
    assert "deploy/scripts/protected_paths.py --base" in runs


def test_every_built_image_is_scanned_by_trivy_and_fails_on_critical_high() -> None:
    build = yaml.safe_load((ROOT / "deploy" / "docker-compose.build.yml").read_text("utf-8"))
    built = set(build["services"])
    assert built == set(FIRST_PARTY_IMAGES)
    job = _job_with("docker-compose.build.yml build")
    scanned = set()
    for _, step in _steps(job):
        if str(step.get("uses", "")).startswith("aquasecurity/trivy-action@"):
            args = step["with"]
            assert args["scan-type"] == "image"
            assert {"CRITICAL", "HIGH"} <= set(str(args["severity"]).split(","))
            assert str(args["exit-code"]) == "1"
            assert args["trivyignores"] == ".trivyignore"
            assert args["output"].startswith("ci-reports/trivy/")
            image = _env(str(args["image-ref"]), job)
            match = re.fullmatch(r"petrovault/([a-z-]+):ci-\$\{\{ github\.sha \}\}", image)
            assert match, image
            scanned.add(match.group(1))
    assert scanned == built


def test_trivy_reports_are_uploaded_as_artifacts() -> None:
    job = _job_with("trivy convert --format sarif")
    uploads = [s for _, s in _steps(job) if "upload-artifact@" in str(s.get("uses", ""))]
    trivy = [s for s in uploads if "trivy" in str(s["with"]["path"])]
    assert trivy and all("!cancelled()" in str(s.get("if", "")) for s in trivy)


def test_cyclonedx_sboms_are_generated_validated_and_uploaded() -> None:
    job = _job_with("airgap_bundle.py sbom-check")
    runs = _runs(job)
    assert runs.count("cyclonedx-json=") >= 2               # images + wheelhouse
    assert "$SYFT_IMAGE" in runs and "--network none" in runs
    syft = _step_pins("SYFT_IMAGE", job)
    assert len(syft) >= 2                                   # images + wheelhouse steps
    for pin in syft:
        assert re.match(r"^anchore/syft@sha256:[0-9a-f]{64}$", pin), pin
    assert len(set(syft)) == 1, f"SYFT_IMAGE pins diverge: {sorted(set(syft))}"
    assert "airgap_bundle.py wheel-sbom-check" in runs
    steps = [s for _, s in _steps(job)]
    gate = next(i for i, s in enumerate(steps)
                if "airgap_bundle.py sbom-check" in str(s.get("run", "")))
    upload = next(i for i, s in enumerate(steps)
                  if "upload-artifact@" in str(s.get("uses", ""))
                  and "sbom" in str(s["with"]["path"]))
    assert upload > gate
    assert "steps.sbom_gate.outcome == 'success'" in str(steps[upload].get("if", ""))
    assert steps[gate].get("id") == "sbom_gate"


def test_container_job_keeps_runner_disk_usage_bounded() -> None:
    """Hosted runners ran out of disk building + scanning four images (`No space left`)."""
    job = _job_with("docker-compose.build.yml build")
    steps = [s for _, s in _steps(job)]
    runs = [str(s.get("run", "")) for s in steps]
    assert "docker system prune -af" in runs[0] and "sudo rm -rf" in runs[0]
    for sdk in ("/usr/share/dotnet", "/usr/local/lib/android", "/opt/ghc",
                "/opt/hostedtoolcache/CodeQL", "/usr/local/share/boost"):
        assert sdk in runs[0], sdk
    build = next(i for i, r in enumerate(runs) if "docker-compose.build.yml build" in r)
    prune = next(i for i, r in enumerate(runs) if "docker builder prune -af" in r)
    first_scan = next(i for i, s in enumerate(steps)
                      if str(s.get("uses", "")).startswith("aquasecurity/trivy-action@"))
    sbom = next(i for i, r in enumerate(runs) if "docker save" in r)
    assert build < prune < first_scan < sbom
    assert "df -h /" in runs[prune] and "df -h /" in runs[sbom]
    # each archive is deleted inside the loop, right after syft scanned it
    loop = runs[sbom].split("for name in", 1)[1].split("done", 1)[0]
    assert loop.index("docker save") < loop.index("cyclonedx-json=") < loop.index("rm -f")


def test_trivyignore_documents_its_policy() -> None:
    text = (ROOT / ".trivyignore").read_text(encoding="utf-8")
    entries = [line for line in text.splitlines() if line.strip()
               and not line.lstrip().startswith("#")]
    assert "expiry" in text.lower()
    for entry in entries:   # every exception expires
        assert re.match(r"^(CVE|GHSA)-\S+ exp:\d{4}-\d{2}-\d{2}$", entry), entry


# --------------------------------------------------- CI helpers: protected paths


def _git(root: Path, *args: str) -> str:
    git = shutil.which("git")
    assert git
    return subprocess.run(  # nosec B603 - fixed argv, no shell
        [git, "-C", str(root), "-c", "user.name=ci", "-c", "user.email=ci@example.invalid",
         "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", *args],
        check=True, capture_output=True, text=True).stdout.strip()


def _guard() -> Any:
    spec = importlib.util.spec_from_file_location(
        "protected_paths_under_test", ROOT / "deploy" / "scripts" / "protected_paths.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    import hashlib
    root = tmp_path / "repo"
    raw = root / "field_packs" / "goldwyer_benchmark" / "raw" / "las"
    raw.mkdir(parents=True)
    (raw / "W1.las").write_bytes(b"~V\nVERS. 2.0\n")
    digest = hashlib.sha256(b"~V\nVERS. 2.0\n").hexdigest()
    (root / "field_packs" / "goldwyer_benchmark" / "MANIFEST.sha256").write_text(
        f"{digest}  raw/las/W1.las\n", encoding="utf-8")
    (root / "papers" / "artifacts").mkdir(parents=True)
    (root / "papers" / "artifacts" / "metrics.json").write_text("{}\n", encoding="utf-8")
    (root / "README").write_text("x\n", encoding="utf-8")
    _git(root, "init", "-q", "-b", "main")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "base")
    _git(root, "checkout", "-q", "-b", "feature")   # changes under test land on a branch
    return root


def _check(repo: Path, *extra: str) -> int:
    result: int = _guard().main(["--root", str(repo), "--base", "main", *extra])
    return result


def test_guard_passes_unrelated_changes(repo: Path) -> None:
    (repo / "README").write_text("y\n", encoding="utf-8")
    _git(repo, "commit", "-qam", "docs")
    assert _check(repo) == 0


@pytest.mark.parametrize("mutation", ["modify", "add", "delete", "manifest"])
def test_guard_rejects_any_raw_pack_mutation(repo: Path, mutation: str,
                                             capsys: pytest.CaptureFixture[str]) -> None:
    raw = repo / "field_packs" / "goldwyer_benchmark" / "raw" / "las"
    if mutation == "modify":
        (raw / "W1.las").write_bytes(b"tampered\n")
    elif mutation == "add":
        (raw / "W2.las").write_bytes(b"new\n")
    elif mutation == "delete":
        (raw / "W1.las").unlink()
    else:
        (repo / "field_packs" / "goldwyer_benchmark" / "MANIFEST.sha256").write_text(
            "0" * 64 + "  raw/las/W1.las\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", mutation)
    assert _check(repo) == 1
    assert _check(repo, "--allow-artifacts") == 1          # no approval path for raw
    assert "raw benchmark pack mutated" in capsys.readouterr().err


def test_guard_checks_raw_integrity_without_a_diff(repo: Path) -> None:
    # Uncommitted tampering (or a corrupted checkout) fails against the manifest.
    (repo / "field_packs" / "goldwyer_benchmark" / "raw" / "las" / "W1.las").write_bytes(b"x")
    problems = _guard().raw_integrity_problems(repo)
    assert problems == ["raw file hash mismatch: raw/las/W1.las"]


def test_guard_requires_approval_for_papers_artifacts(repo: Path) -> None:
    (repo / "papers" / "artifacts" / "metrics.json").write_text('{"r2": 1}\n', encoding="utf-8")
    _git(repo, "commit", "-qam", "metrics")
    assert _check(repo) == 1
    assert _check(repo, "--allow-artifacts") == 0


def test_guard_compares_against_the_merge_base(repo: Path) -> None:
    (repo / "README").write_text("feature\n", encoding="utf-8")
    _git(repo, "commit", "-qam", "feature")
    _git(repo, "checkout", "-q", "main")
    (repo / "papers" / "artifacts" / "metrics.json").write_text("{}\n\n", encoding="utf-8")
    _git(repo, "commit", "-qam", "main moved on")
    _git(repo, "checkout", "-q", "feature")
    assert _check(repo) == 0   # main's own artifact change is not the branch's change


# ------------------------------------------------------ CI helpers: diff base


def _bash() -> str | None:
    if os.name == "nt":  # Git for Windows' bash, not the WSL launcher in System32
        git = shutil.which("git")   # <Git>\cmd\git.exe or <Git>\mingw64\bin\git.exe
        for parent in Path(git).resolve().parents if git else ():
            candidate = parent / "bin" / "bash.exe"
            if candidate.is_file():
                return str(candidate)
        return None
    return shutil.which("bash")


BASH = _bash()


def _diff_base(repo: Path, **env: str) -> subprocess.CompletedProcess[str]:
    assert BASH
    script = ROOT / ".github" / "scripts" / "diff_base.sh"
    clean = {k: v for k, v in os.environ.items()
             if k not in ("EVENT_NAME", "PR_BASE_SHA", "PUSH_BEFORE", "GIT_REF")}
    return subprocess.run(  # nosec B603 - fixed argv, no shell
        [BASH, script.as_posix()], cwd=repo, env={**clean, **env}, check=False,
        capture_output=True, text=True)


@pytest.mark.skipif(BASH is None, reason="no bash")
def test_diff_base_resolves_the_merge_base_per_event(repo: Path) -> None:
    base = _git(repo, "rev-parse", "HEAD")
    _git(repo, "update-ref", "refs/remotes/origin/main", base)
    (repo / "README").write_text("f\n", encoding="utf-8")
    _git(repo, "commit", "-qam", "f")
    head = _git(repo, "rev-parse", "HEAD")
    zero = "0" * 40
    cases = {
        "push-branch": ({"EVENT_NAME": "push", "GIT_REF": "refs/heads/feature",
                         "PUSH_BEFORE": zero}, base),
        "pull-request": ({"EVENT_NAME": "pull_request", "PR_BASE_SHA": base,
                          "GIT_REF": "refs/pull/1/merge"}, base),
        "push-main": ({"EVENT_NAME": "push", "GIT_REF": "refs/heads/main",
                       "PUSH_BEFORE": base}, base),
        "push-main-new": ({"EVENT_NAME": "push", "GIT_REF": "refs/heads/main",
                           "PUSH_BEFORE": zero}, base),
    }
    for case, (env, expected) in cases.items():
        result = _diff_base(repo, **env)
        assert result.returncode == 0, (case, result.stderr)
        assert result.stdout.strip() == f"base={expected}", case
    assert head != base
    bad = _diff_base(repo, EVENT_NAME="pull_request", PR_BASE_SHA="f" * 40)
    assert bad.returncode != 0 and "not a commit" in bad.stderr
