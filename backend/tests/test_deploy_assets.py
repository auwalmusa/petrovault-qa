"""Static gates over the deployment assets (docs/SPEC.md 6.0, 6.4.2 "Image Pinning").

These run with the backend suite so CI fails on a mutable image tag, a `build:` key in
the production Compose file, a container that could run as root or with a writable root
filesystem, an unhashed lock entry, or drift between the Compose and Helm copies of the
PostgreSQL bootstrap files.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess  # nosec B404 - runs the repo's own deploy scripts / docker compose
import sys
import tarfile
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "deploy"
DIGEST_REF = re.compile(  # same as airgap_bundle.py / installers: repo[:port][:tag]@digest
    r"^[a-z0-9][a-z0-9._/-]*(:[0-9]+)?[a-z0-9._/-]*(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$")
# Every Compose image is ${PV_<NAME>_IMAGE_REPO:-repo}@sha256:${PV_<NAME>_IMAGE_DIGEST...}
# with the "@sha256:" literal in the file: no variable can supply a tag.
COMPOSE_IMAGE = re.compile(
    r"^\$\{(?P<prefix>PV_[A-Z_]+_IMAGE)_REPO:-(?P<repo>[^}]+)\}"
    r"@sha256:\$\{(?P=prefix)_DIGEST(?::-(?P<digest>[0-9a-f]{64})|:\?[^}]+)\}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
DOCKERFILES = sorted((DEPLOY / "docker").glob("*.Dockerfile"))


def _compose(name: str) -> dict[str, Any]:
    data = yaml.safe_load((DEPLOY / name).read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


PROD = _compose("docker-compose.prod.yml")
SERVICES: dict[str, dict[str, Any]] = PROD["services"]


# ----------------------------------------------------------------- Compose (production)


def test_prod_compose_has_all_services_and_no_build_keys() -> None:
    assert {"api", "worker", "frontend", "postgres", "redis", "minio", "migrate",
            "migrate-grants", "minio-bootstrap"} <= set(SERVICES)
    assert all("build" not in svc for svc in SERVICES.values())


FIRST_PARTY = {"api", "worker", "frontend", "migrate", "migrate-grants", "minio-bootstrap"}


@pytest.mark.parametrize("name", sorted(SERVICES))
def test_prod_images_are_digest_pinned(name: str) -> None:
    image = SERVICES[name]["image"]
    match = COMPOSE_IMAGE.match(image)
    assert match, f"{name}: image must be REPO@sha256:DIGEST, got {image}"
    if name in FIRST_PARTY:  # digest must be supplied (deploy/.env), never defaulted
        assert match["digest"] is None and ":?" in image
    else:
        assert match["digest"] and DIGEST_REF.match(f"{match['repo']}@sha256:{match['digest']}")


def _interpolate(value: str, env: dict[str, str]) -> str:
    """Compose's ${VAR:-default} / ${VAR:?error} semantics (enough for image fields)."""
    def sub(m: re.Match[str]) -> str:
        var, op, arg = m["var"], m["op"], m["arg"]
        current = env.get(var, "")
        if current:
            return current
        if op == ":?":
            raise ValueError(f"required variable {var} is missing a value: {arg}")
        return arg
    return re.sub(r"\$\{(?P<var>[A-Z0-9_]+)(?P<op>:-|:\?)(?P<arg>[^}]*)\}", sub, value)


def _resolved_images(env: dict[str, str]) -> list[str]:
    return [_interpolate(svc["image"], env) for svc in SERVICES.values()]


GOOD_ENV = {f"PV_{n}_IMAGE_DIGEST": c * 64 for n, c in
            (("API", "1"), ("WORKER", "2"), ("FRONTEND", "3"), ("MINIO_BOOTSTRAP", "4"))}


def test_prod_images_resolve_digest_pinned_from_env() -> None:
    images = _resolved_images(GOOD_ENV)
    assert images and all(DIGEST_REF.match(i) for i in images), images


@pytest.mark.parametrize("override", [
    {"PV_API_IMAGE": "petrovault/api:latest"},            # legacy full-ref variable
    {"PV_API_IMAGE_REPO": "petrovault/api:latest"},       # tag smuggled into the repo
    {"PV_API_IMAGE_DIGEST": "latest"},                    # tag in the digest slot
    {"PV_POSTGRES_IMAGE_DIGEST": "16-alpine"},
    {"PV_API_IMAGE_DIGEST": ""},                          # unset first-party digest
])
def test_tag_only_image_overrides_never_yield_a_mutable_reference(
        override: dict[str, str]) -> None:
    env = {**GOOD_ENV, **override}
    try:
        images = _resolved_images(env)
    except ValueError:
        return  # interpolation refuses: Compose will not start
    for image in images:
        assert "@sha256:" in image  # the literal is in the file, not in a variable
    bad = [i for i in images if not DIGEST_REF.match(i)]
    if "PV_API_IMAGE" in override or "PV_API_IMAGE_REPO" in override:
        assert not bad  # ignored, or tag+digest (the digest wins)
    else:
        assert bad, "an invalid digest must fail the digest-pinning validation"


DOCKER = shutil.which("docker")


def _compose_config_images(env_file: Path) -> subprocess.CompletedProcess[str]:
    assert DOCKER
    env = {k: v for k, v in os.environ.items() if not k.startswith("PV_")}
    return subprocess.run(  # nosec B603 - fixed argv, no shell
        [DOCKER, "compose", "-f", str(DEPLOY / "docker-compose.prod.yml"),
         "--env-file", str(env_file), "config", "--images"],
        check=False, capture_output=True, text=True, env=env, timeout=120)


@pytest.mark.skipif(DOCKER is None, reason="docker CLI not installed")
def test_docker_compose_config_images_are_all_digest_pinned(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("".join(f"{k}={v}\n" for k, v in GOOD_ENV.items()), encoding="utf-8")
    result = _compose_config_images(env_file)
    assert result.returncode == 0, result.stderr
    images = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    assert len(images) >= 7
    assert all(DIGEST_REF.match(i) for i in images), images


@pytest.mark.skipif(DOCKER is None, reason="docker CLI not installed")
@pytest.mark.parametrize("lines", [
    ["PV_API_IMAGE=petrovault/api:latest"],                   # only the legacy tag variable
    ["PV_API_IMAGE_REPO=petrovault/api:latest"],              # no digest at all
])
def test_docker_compose_rejects_tag_only_first_party_images(tmp_path: Path,
                                                            lines: list[str]) -> None:
    env = {k: v for k, v in GOOD_ENV.items() if not k.startswith("PV_API_")}
    env_file = tmp_path / ".env"
    env_file.write_text("".join(f"{k}={v}\n" for k, v in env.items()) + "\n".join(lines) + "\n",
                        encoding="utf-8")
    result = _compose_config_images(env_file)
    assert result.returncode != 0
    assert "PV_API_IMAGE_DIGEST" in result.stderr


@pytest.mark.skipif(DOCKER is None, reason="docker CLI not installed")
def test_docker_compose_tag_in_digest_slot_fails_pinning_validation(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env = {**GOOD_ENV, "PV_WORKER_IMAGE_DIGEST": "latest"}
    env_file.write_text("".join(f"{k}={v}\n" for k, v in env.items()), encoding="utf-8")
    result = _compose_config_images(env_file)
    images = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    assert result.returncode != 0 or not all(DIGEST_REF.match(i) for i in images)


def test_env_example_uses_repo_digest_pairs_only() -> None:
    text = (DEPLOY / ".env.example").read_text(encoding="utf-8")
    assert not re.search(r"(?m)^#?PV_[A-Z_]+_IMAGE=", text), "legacy full-ref variables"
    for prefix in ("API", "WORKER", "FRONTEND", "MINIO_BOOTSTRAP"):
        assert re.search(rf"(?m)^PV_{prefix}_IMAGE_DIGEST=[0-9a-f]{{64}}$", text)


@pytest.mark.parametrize("name", sorted(SERVICES))
def test_prod_services_are_hardened(name: str) -> None:
    svc = SERVICES[name]
    uid = int(str(svc["user"]).split(":")[0])
    assert uid != 0
    assert svc["read_only"] is True
    assert svc["cap_drop"] == ["ALL"]
    assert "no-new-privileges:true" in svc["security_opt"]
    assert "privileged" not in svc
    assert "backend" in svc["networks"] or name == "frontend"


def test_prod_data_plane_is_internal_and_only_edge_services_publish() -> None:
    assert PROD["networks"]["backend"]["internal"] is True
    published = {name for name, svc in SERVICES.items() if svc.get("ports")}
    assert published == {"api", "frontend"}
    for name in published:
        for mapping in SERVICES[name]["ports"]:
            assert mapping.startswith("${PV_"), mapping  # bind address is configurable
    assert SERVICES["frontend"]["networks"] == ["edge"]


def test_prod_secrets_come_from_files_not_environment() -> None:
    for name, svc in SERVICES.items():
        for key, value in (svc.get("environment") or {}).items():
            if re.search(r"(PASSWORD|SECRET|DSN|DATABASE_URL|REDIS_URL|ACCESS_KEY)", key):
                assert key.endswith("_FILE") and str(value).startswith("/run/secrets/"), \
                    f"{name}: {key}"
    for secret in PROD["secrets"].values():
        assert secret["file"].startswith("./secrets/")


def test_prod_bootstrap_ordering() -> None:
    for app in ("api", "worker"):
        deps = SERVICES[app]["depends_on"]
        assert deps["migrate-grants"]["condition"] == "service_completed_successfully"
        assert deps["minio-bootstrap"]["condition"] == "service_completed_successfully"
    assert SERVICES["migrate-grants"]["depends_on"]["migrate"]["condition"] == \
        "service_completed_successfully"
    assert SERVICES["migrate"]["depends_on"]["postgres"]["condition"] == "service_healthy"
    for job in ("migrate", "migrate-grants", "minio-bootstrap"):
        assert SERVICES[job]["restart"] == "no"


def test_tls_everywhere_in_prod_profile() -> None:
    pg = " ".join(SERVICES["postgres"]["command"])
    assert "ssl=on" in pg and "hba_file=" in pg
    redis = SERVICES["redis"]["command"]
    assert redis[redis.index("--port") + 1] == "0" and "--tls-port" in redis
    assert SERVICES["api"]["environment"]["MINIO_ENDPOINT"].startswith("https://")
    hba = (DEPLOY / "postgres" / "pg_hba.conf").read_text(encoding="utf-8")
    rules = [line.split() for line in hba.splitlines() if line and not line.startswith("#")]
    assert all(rule[0] in {"local", "hostssl"} or rule[-1] == "reject" for rule in rules)
    assert all(rule[-1] in {"scram-sha-256", "reject"} for rule in rules)


def test_build_compose_only_builds_first_party_images() -> None:
    build = _compose("docker-compose.build.yml")["services"]
    assert set(build) == {"api", "worker", "frontend", "minio-bootstrap"}
    for svc in build.values():
        assert (DEPLOY / svc["build"]["dockerfile"].removeprefix("deploy/")).is_file()


# --------------------------------------------------------------------------- Dockerfiles


@pytest.mark.parametrize("dockerfile", DOCKERFILES, ids=lambda p: p.name)
def test_dockerfiles_pin_bases_and_drop_root(dockerfile: Path) -> None:
    text = dockerfile.read_text(encoding="utf-8")
    args = dict(re.findall(r"(?m)^ARG ([A-Z_]+_IMAGE)=(\S+)$", text))
    assert args, "base images must be ARG-pinned"
    assert all(DIGEST_REF.match(ref) for ref in args.values()), args
    for base in re.findall(r"(?m)^FROM (\S+)", text):
        assert base.startswith("${") or base in {"wheels", "deps", "build"}, base
    users = re.findall(r"(?m)^USER (\S+)$", text)
    assert users, "final stage must set USER"
    final = users[-1]
    assert final not in {"0", "root", "0:0"} and not final.startswith("0:")
    assert "HEALTHCHECK" in text or "minio-bootstrap" in dockerfile.name


# --------------------------------------------------------------------- Python packaging


def test_pyproject_lists_every_backend_package() -> None:
    project = tomllib.loads((ROOT / "backend" / "pyproject.toml").read_text(encoding="utf-8"))
    declared = set(project["tool"]["setuptools"]["packages"])
    on_disk = {"backend"}
    for path in (ROOT / "backend" / "app").rglob("*.py"):
        if "__pycache__" in path.parts:
            continue
        rel = path.parent.relative_to(ROOT).as_posix().replace("/", ".")
        on_disk.add(rel)
    assert declared == on_disk
    extras = project["project"]["optional-dependencies"]
    assert {"dev", "benchmark"} <= set(extras)
    assert any(d.startswith("matplotlib") for d in extras["benchmark"])
    assert any(d.startswith("jsonschema") for d in extras["benchmark"])
    assert "MAPIE==1.6.0" in project["project"]["dependencies"]


@pytest.mark.parametrize("lock", ["requirements.lock", "requirements-dev.lock"])
def test_locks_are_fully_hash_pinned(lock: str) -> None:
    text = (ROOT / "backend" / lock).read_text(encoding="utf-8")
    entries = re.split(r"\n(?=[A-Za-z])", text.split("\n", 4)[-1].strip())
    names = set()
    for entry in entries:
        head = entry.splitlines()[0]
        match = re.match(r"^([A-Za-z0-9._-]+)==(\S+?)( ; sys_platform == '(linux|win32)')? \\$",
                         head)
        assert match, head
        names.add(match.group(1).lower())
        assert re.search(r"--hash=sha256:[0-9a-f]{64}", entry), head
    assert "mapie" in names
    assert re.search(r"(?m)^mapie==1\.6\.0 \\$", text)


# ----------------------------------------------------------------------------- Helm


def test_helm_postgres_files_match_compose_copies() -> None:
    files = DEPLOY / "helm" / "petrovault-qa" / "files"
    assert (files / "entrypoint-tls.sh").read_bytes() == \
        (DEPLOY / "postgres" / "entrypoint-tls.sh").read_bytes()
    assert (files / "10-petrovault-roles.sh").read_bytes() == \
        (DEPLOY / "postgres" / "initdb" / "10-petrovault-roles.sh").read_bytes()
    values = yaml.safe_load((DEPLOY / "helm" / "petrovault-qa" / "values.yaml")
                            .read_text(encoding="utf-8"))
    hba = (DEPLOY / "postgres" / "pg_hba.conf").read_text(encoding="utf-8")
    rules = [" ".join(line.split()) for line in hba.splitlines()
             if line and not line.startswith("#")]
    helm_rules = [" ".join(line.split()) for line in
                  values["postgresql"]["primary"]["pgHbaConfiguration"].splitlines() if line]
    assert helm_rules == rules


def test_helm_third_party_digests_match_compose() -> None:
    values = yaml.safe_load((DEPLOY / "helm" / "petrovault-qa" / "values.yaml")
                            .read_text(encoding="utf-8"))
    for service, key in (("postgres", "postgresql"), ("redis", "redis"), ("minio", "minio")):
        match = COMPOSE_IMAGE.match(SERVICES[service]["image"])
        assert match and match["digest"]
        image = values[key]["image"]
        assert image["digest"] == f"sha256:{match['digest']}"
        assert match["repo"].split(":")[0] == image["repository"]
    assert values["global"]["profile"] == "production"
    for key in ("postgresql", "redis", "minio"):
        assert values[key]["tls"]["enabled"] is True


def test_airgap_tar_consume_removes_read_only_staging(tmp_path: Path) -> None:
    """`docker cp` leaves wheels read-only; --consume must still empty the staging dir."""
    import stat
    import subprocess  # nosec B404 - runs the repo's own helper script
    import sys
    import tarfile

    staging = tmp_path / "bundle"
    (staging / "wheelhouse").mkdir(parents=True)
    wheel = staging / "wheelhouse" / "pkg-1.0-py3-none-any.whl"
    wheel.write_bytes(b"wheel")
    wheel.chmod(stat.S_IREAD)
    out = tmp_path / "bundle.tar"

    subprocess.run(  # nosec B603 - fixed argv, no shell
        [sys.executable, str(DEPLOY / "scripts" / "airgap_bundle.py"),
         "tar", "--src", str(staging), "--out", str(out), "--consume"],
        check=True, capture_output=True,
    )

    assert not wheel.exists()
    with tarfile.open(out) as tar:
        assert "bundle/wheelhouse/pkg-1.0-py3-none-any.whl" in tar.getnames()


# ------------------------------------------------- air-gap installer trust boundary
#
# A throw-away, correctly signed bundle whose archive-supplied scripts are booby-trapped:
# running any of them (airgap_bundle.py, init_secrets.py, the bundled installers) drops a
# marker file. The installers must verify the signature and every hash with the trusted
# key *before* extracting anything, must never run those scripts to do so, and must fail
# closed - nothing loaded, nothing left on disk - for every kind of tampering.

HELPER = DEPLOY / "scripts" / "airgap_bundle.py"
BUNDLE_VERSION = "9.9.9-test"
TOP = f"petrovault-airgap-{BUNDLE_VERSION}"
TEST_IMAGES = {
    "api": "petrovault/api@sha256:" + "a" * 64,
    "postgres": "postgres:16-alpine@sha256:" + "b" * 64,
}
CYCLONEDX_DOC: dict[str, Any] = {
    "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
    "metadata": {"tools": {"components": [{"type": "application", "name": "test"}]}},
    "components": [{"type": "library", "name": "pkg", "version": "1.0"},
                   {"type": "operating-system", "name": "alpine"}],
}
CYCLONEDX = json.dumps(CYCLONEDX_DOC).encode()
SH = shutil.which("sh")
PWSH = shutil.which("pwsh")


def _helper(*args: str | Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # nosec B603 - fixed argv, no shell
        [sys.executable, str(HELPER), *map(str, args)], check=False, capture_output=True,
        text=True)


def _pem(key: Ed25519PrivateKey, path: Path, *, public: bool) -> Path:
    if public:
        path.write_bytes(key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    else:
        path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return path


class Release:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.key = Ed25519PrivateKey.generate()
        self.key_pem = _pem(self.key, root / "release.pem", public=False)
        self.pub_pem = _pem(self.key, root / "release.pub.pem", public=True)
        self.marker = root / "ARCHIVE_SCRIPT_EXECUTED"

    def stage(self) -> Path:
        stage = self.root / "stage" / TOP
        stage.mkdir(parents=True)
        trap = (f"from pathlib import Path\nPath({str(self.marker)!r}).write_text('ran')\n")
        files: dict[str, bytes] = {
            "scripts/airgap_bundle.py": trap.encode(),
            "scripts/init_secrets.py": trap.encode(),
            "install_airgap.sh": f"#!/bin/sh\ntouch '{self.marker.as_posix()}'\n".encode(),
            "install_airgap.ps1": f"New-Item -Path '{self.marker}'\n".encode(),
            ".env.example": b"PV_LOG_LEVEL=INFO\n",
            "release.env": b"PV_API_IMAGE_DIGEST=" + b"a" * 64 + b"\n",
            "docker-compose.prod.yml": b"services: {}\n",
            "images.lock.json": json.dumps({"version": BUNDLE_VERSION,
                                            "images": list(TEST_IMAGES.values()),
                                            "services": TEST_IMAGES}).encode(),
            "sbom/sbom_wheelhouse.json": CYCLONEDX,
            "wheelhouse/pkg-1.0-py3-none-any.whl": b"wheel",
        }
        for image in TEST_IMAGES.values():
            safe = re.sub(r"[:/@]", "_", image)
            files[f"images/{safe}.tar"] = b"image " + image.encode()
            files[f"sbom/sbom_{safe}.json"] = CYCLONEDX
        for rel, data in files.items():
            (stage / rel).parent.mkdir(parents=True, exist_ok=True)
            (stage / rel).write_bytes(data)
        return stage

    def seal(self, stage: Path) -> None:
        result = _helper("seal", "--bundle", stage, "--key", self.key_pem,
                         "--version", BUNDLE_VERSION, "--sbom-tool", "test")
        assert result.returncode == 0, result.stderr

    def archive(self, stage: Path, name: str = "bundle.tar") -> Path:
        out = self.root / name
        result = _helper("tar", "--src", stage, "--out", out)
        assert result.returncode == 0, result.stderr
        return out

    def sealed_archive(self, tamper: Callable[[Path], None] | None = None) -> Path:
        stage = self.stage()
        self.seal(stage)
        if tamper is not None:
            tamper(stage)
        return self.archive(stage)


def _msys(path: Path) -> str:
    """Git-for-Windows sh needs /c/... paths (a drive colon reads as a remote host)."""
    if os.name != "nt":
        return str(path)
    posix = path.resolve().as_posix()
    return f"/{posix[0].lower()}{posix[2:]}"


API_REPO, API_DIGEST = TEST_IMAGES["api"].split("@sha256:")
PG_REPO, PG_DIGEST = TEST_IMAGES["postgres"].split("@sha256:")
_SH_STUB = """#!/bin/sh
printf '%s\\n' "$*" >> '{log}'
case "$*" in
  "load "*) [ "${{FAKE_DOCKER_FAIL:-}}" = load ] && exit 1 ;;
  *"config --images"*)
    [ "${{FAKE_DOCKER_FAIL:-}}" = config ] && exit 1
    if [ -n "${{FAKE_COMPOSE_IMAGES:-}}" ]; then printf '%s\\n' "$FAKE_COMPOSE_IMAGES"; exit 0; fi
    printf '%s@sha256:%s\\n' "${{PV_API_IMAGE_REPO:-{api_repo}}}" "${{PV_API_IMAGE_DIGEST:-{api_digest}}}"
    printf '%s@sha256:%s\\n' "${{PV_POSTGRES_IMAGE_REPO:-{pg_repo}}}" "${{PV_POSTGRES_IMAGE_DIGEST:-{pg_digest}}}" ;;
esac
exit 0
"""
_CMD_STUB = """@echo off
echo %* >> "{log}"
if /I "%~1"=="load" if "%FAKE_DOCKER_FAIL%"=="load" exit /b 1
echo %* | findstr /C:"config --images" >nul || exit /b 0
if "%FAKE_DOCKER_FAIL%"=="config" exit /b 1
if defined FAKE_COMPOSE_IMAGES (
  echo %FAKE_COMPOSE_IMAGES%
  exit /b 0
)
set "R={api_repo}"
if defined PV_API_IMAGE_REPO set "R=%PV_API_IMAGE_REPO%"
set "D={api_digest}"
if defined PV_API_IMAGE_DIGEST set "D=%PV_API_IMAGE_DIGEST%"
echo %R%@sha256:%D%
set "R={pg_repo}"
if defined PV_POSTGRES_IMAGE_REPO set "R=%PV_POSTGRES_IMAGE_REPO%"
set "D={pg_digest}"
if defined PV_POSTGRES_IMAGE_DIGEST set "D=%PV_POSTGRES_IMAGE_DIGEST%"
echo %R%@sha256:%D%
exit /b 0
"""


def _fake_bin(root: Path, *, python3: bool = True) -> tuple[Path, Path]:
    """docker stub (logs every call) and, optionally, a python3 shim on PATH.

    `compose config --images` behaves like Compose: shell variables win over the env
    file, so an ambient PV_API_IMAGE_DIGEST/_REPO that reached it would appear in the
    resolved images. FAKE_DOCKER_FAIL=load|config makes that step fail;
    FAKE_COMPOSE_IMAGES replaces the resolved list (any other override path).
    """
    bin_dir, log = root / "bin", root / "docker.log"
    bin_dir.mkdir()
    names = {"api_repo": API_REPO, "api_digest": API_DIGEST, "pg_repo": PG_REPO,
             "pg_digest": PG_DIGEST}
    (bin_dir / "docker").write_text(_SH_STUB.format(log=_msys(log), **names),
                                    encoding="utf-8", newline="\n")
    (bin_dir / "docker.cmd").write_text(_CMD_STUB.format(log=log, **names),
                                        encoding="utf-8", newline="\r\n")
    (bin_dir / "docker").chmod(0o755)
    if python3:
        (bin_dir / "python3").write_text(
            f"#!/bin/sh\nexec '{_msys(Path(sys.executable))}' \"$@\"\n",
            encoding="utf-8", newline="\n")
        (bin_dir / "python3").chmod(0o755)
    return bin_dir, log


IMAGE_ENV = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*_IMAGE(_REPO|_DIGEST)?$")


def _run_installer(kind: str, verifier: str, release: Release, archive: Path,
                   pub: Path | None = None, extra_env: dict[str, str] | None = None,
                   python3: bool = True) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
    bin_dir, log = _fake_bin(release.root, python3=python3)
    target = release.root / "install"
    # a developer shell may carry image variables; only the test decides which reach it
    env = {k: v for k, v in os.environ.items()
           if not IMAGE_ENV.match(k) and not k.startswith(("FAKE_", "PV_AIRGAP_"))}
    env.update(extra_env or {})
    if kind == "sh":
        assert SH
        env["PATH"] = str(bin_dir) + os.pathsep + env["PATH"]  # MSYS converts it
        env["PV_AIRGAP_VERIFIER"] = verifier
        argv = [SH, _msys(DEPLOY / "install_airgap.sh"), _msys(archive),
                _msys(pub or release.pub_pem), _msys(target), "--no-start"]
    else:
        assert PWSH
        env["PATH"] = str(bin_dir) + os.pathsep + env["PATH"]
        argv = [PWSH, "-NoProfile", "-NonInteractive", "-File",
                str(DEPLOY / "install_airgap.ps1"), "-Archive", str(archive),
                "-ReleasePublicKey", str(pub or release.pub_pem), "-InstallDir", str(target),
                "-Verifier", verifier, "-Python", sys.executable, "-NoStart"]
    result = subprocess.run(argv, check=False, capture_output=True, text=True,  # nosec B603
                            env=env,
                            timeout=300)
    return result, log, target


INSTALLERS = [
    pytest.param("sh", "python", marks=pytest.mark.skipif(not SH, reason="no POSIX sh")),
    pytest.param("sh", "openssl", marks=pytest.mark.skipif(
        not (SH and shutil.which("openssl")), reason="no sh/openssl")),
    pytest.param("ps1", "python", marks=pytest.mark.skipif(not PWSH, reason="no pwsh")),
    pytest.param("ps1", "openssl", marks=pytest.mark.skipif(
        not (PWSH and shutil.which("openssl")), reason="no pwsh/openssl")),
]


@pytest.mark.parametrize(("kind", "verifier"), INSTALLERS)
def test_installer_accepts_a_valid_bundle_without_running_archive_scripts(
        kind: str, verifier: str, tmp_path: Path) -> None:
    release = Release(tmp_path)
    result, log, target = _run_installer(kind, verifier, release, release.sealed_archive())
    assert result.returncode == 0, result.stdout + result.stderr
    assert "signature OK" in result.stdout
    assert "before extraction" in result.stdout
    assert not release.marker.exists(), "an archive-supplied script was executed"
    calls = log.read_text(encoding="utf-8").splitlines()
    assert calls[0].startswith("load -i"), calls  # first docker call: after verification
    assert any("config --images" in call for call in calls)
    assert (target / TOP / ".env").is_file()


# ------------------------------------------- CRLF bundle text files (T-20 regression)
# build_images.ps1 used to write images.lock.json with Set-Content (CRLF on Windows); the
# POSIX installer's line-anchored sed then extracted an EMPTY api image and handed
# `docker run` no reference ("invalid reference format"). Producer and consumer both fixed.

CRLF_FILES = {
    # pretty-printed exactly like ConvertTo-Json: the '"api": "...",' line is the one
    # the installer reads, and the shape that failed in the 0.5.0-t20.2 export
    "images.lock.json": json.dumps({"version": BUNDLE_VERSION,
                                    "images": list(TEST_IMAGES.values()),
                                    "services": TEST_IMAGES}, indent=2) + "\n",
    "release.env": f"# pinned\nPV_API_IMAGE_REPO={API_REPO}\nPV_API_IMAGE_DIGEST={API_DIGEST}\n",
    ".env.example": "PV_LOG_LEVEL=INFO\n#PV_API_IMAGE_DIGEST=\n",
}


def _crlf_resealed(release: Release) -> Callable[[Path], None]:
    """CRLF copies of the line-parsed files, re-signed with the trusted key.

    This bypasses `seal`'s LF gate on purpose: an installer must still handle such a
    bundle (an older exporter, or a foreign one) instead of failing open or obscurely.
    """
    def tamper(stage: Path) -> None:
        for rel, text in CRLF_FILES.items():
            (stage / rel).write_bytes(text.replace("\n", "\r\n").encode())

        def rehash(doc: dict[str, Any]) -> None:
            for entry in doc["files"]:
                if entry["path"] in CRLF_FILES:
                    data = (stage / entry["path"]).read_bytes()
                    entry["sha256"] = hashlib.sha256(data).hexdigest()
                    entry["bytes"] = len(data)
        _resign(release, rehash)(stage)
    return tamper


@pytest.mark.parametrize(("kind", "verifier"), INSTALLERS)
def test_installer_handles_crlf_lockfile_and_env_files(kind: str, verifier: str,
                                                      tmp_path: Path) -> None:
    release = Release(tmp_path)
    archive = release.sealed_archive(_crlf_resealed(release))
    sealed = (release.root / "stage" / TOP / "images.lock.json").read_bytes()
    assert b'",\r\n' in sealed  # the regression shape really is in the signed bundle
    result, log, target = _run_installer(kind, verifier, release, archive)
    assert result.returncode == 0, result.stdout + result.stderr
    runs = [c for c in log.read_text(encoding="utf-8").splitlines() if c.startswith("run ")]
    assert len(runs) == 1, runs
    # the secrets step gets exactly the signed api reference: never empty, no stray CR
    assert f"--entrypoint python {TEST_IMAGES['api']} scripts/init_secrets.py" in runs[0]
    env = (target / TOP / ".env").read_bytes()
    assert b"\r" not in env
    assert f"PV_API_IMAGE_DIGEST={API_DIGEST}\n".encode() in env
    assert f"PV_API_IMAGE_REPO={API_REPO}\n".encode() in env


@pytest.mark.skipif(not SH, reason="no POSIX sh")
def test_sh_installer_fails_closed_when_the_api_image_is_unresolvable(tmp_path: Path) -> None:
    release = Release(tmp_path)
    lock = json.dumps({"version": BUNDLE_VERSION, "images": list(TEST_IMAGES.values()),
                       "services": {k: v for k, v in TEST_IMAGES.items() if k != "api"}})
    stage = release.stage()
    (stage / "images.lock.json").write_text(lock, encoding="utf-8", newline="\n")
    release.seal(stage)  # validly signed, but no services.api to resolve
    result, log, target = _run_installer("sh", "python", release, release.archive(stage))
    assert result.returncode != 0
    assert "api image not found in images.lock.json" in result.stderr
    assert not any(c.startswith("run ") for c in log.read_text(encoding="utf-8").splitlines())
    assert not (target / TOP).exists()


def test_sh_installer_routes_every_bundle_text_reader_through_lf() -> None:
    text = (DEPLOY / "install_airgap.sh").read_text(encoding="utf-8")
    assert "lf() { tr -d '\\r' < \"$1\"; }" in text
    for name in ("images.lock.json", "release.env", ".env.example"):
        for line in text.splitlines():
            if f'"$BUNDLE/{name}"' in line and not line.lstrip().startswith("#"):
                # lock_images reads through lf itself (jq treats CR as JSON whitespace)
                assert f'lf "$BUNDLE/{name}"' in line or \
                    f'lock_images "$BUNDLE/{name}"' in line, line
    lock_images = text.split("\nlock_images() {", 1)[1].split("\n}\n", 1)[0]
    assert "else\n        lf \"$1\" | awk" in lock_images
    assert 'M=$WORK/manifest.lf' in text


@pytest.mark.parametrize("rel", ["images.lock.json", "release.env", ".env.example"])
def test_seal_refuses_crlf_line_parsed_files(rel: str, tmp_path: Path) -> None:
    release = Release(tmp_path)
    stage = release.stage()
    (stage / rel).write_bytes(CRLF_FILES[rel].replace("\n", "\r\n").encode())
    result = _helper("seal", "--bundle", stage, "--key", release.key_pem,
                     "--version", BUNDLE_VERSION, "--sbom-tool", "test")
    assert result.returncode != 0
    assert f"{rel} has CR line endings (LF required) - refusing to sign" in result.stderr
    assert not (stage / "release-manifest.json.sig").exists()


def test_export_normalizes_the_image_lock_to_lf_before_reading_or_packaging_it() -> None:
    text = (DEPLOY / "export_airgap.ps1").read_text(encoding="utf-8")
    normalize = text.index('($LockText -replace "`r`n?", "`n")')
    assert normalize < text.index("$Lock = Get-Content -Raw -LiteralPath $ImageLock")
    assert normalize < text.index('Copy-Item -LiteralPath $ImageLock -Destination')
    assert "[Text.UTF8Encoding]::new($false)" in text  # no BOM
    assert 'Out-File -FilePath "$ArchivePath.sha256"' not in text  # Out-File writes CRLF
    build = (DEPLOY / "scripts" / "build_images.ps1").read_text(encoding="utf-8")
    assert "Set-Content -LiteralPath $LockFile" not in build
    assert '-replace "`r`n", "`n"' in build


@pytest.mark.skipif(PWSH is None, reason="no pwsh")
def test_export_dry_run_reports_a_crlf_lock_without_rewriting_it(tmp_path: Path) -> None:
    release = Release(tmp_path)
    lock = tmp_path / "images.lock.json"
    original = CRLF_FILES["images.lock.json"].replace("\n", "\r\n").encode()
    lock.write_bytes(original)
    bin_dir, _ = _fake_bin(tmp_path)
    env = {**os.environ, "PATH": str(bin_dir) + os.pathsep + os.environ["PATH"]}
    result = subprocess.run(  # nosec B603 - fixed argv, no shell
        [PWSH, "-NoProfile", "-NonInteractive", "-File", str(DEPLOY / "export_airgap.ps1"),
         "-OutputPath", str(tmp_path / "out"), "-ImageLock", str(lock),
         "-ReleaseSigningKey", str(release.key_pem), "-Version", BUNDLE_VERSION,
         "-SbomTool", "docker", "-Python", sys.executable, "-DryRun"],
        check=False, capture_output=True, text=True, env=env, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "a real export normalizes it to LF" in result.stdout
    assert lock.read_bytes() == original  # -DryRun: "nothing written"


def _replace(rel: str, data: bytes) -> Callable[[Path], None]:
    return lambda stage: (stage / rel).write_bytes(data)


def _resign(release: Release, mutate: Callable[[dict[str, Any]], None]) -> Callable[[Path], None]:
    """Re-sign (with the trusted key) a manifest that breaks the release policy."""
    def tamper(stage: Path) -> None:
        manifest = stage / "release-manifest.json"
        doc = json.loads(manifest.read_bytes())
        mutate(doc)
        rows = ",\n".join("    " + json.dumps(f) for f in doc["files"])
        data = ("{\n" + "".join(f'  "{k}": {json.dumps(doc[k])},\n'
                                for k in ("product", "version", "images", "sbom"))
                + '  "files": [\n' + rows + "\n  ]\n}\n").encode()
        manifest.write_bytes(data)
        (stage / "release-manifest.json.sig").write_bytes(release.key.sign(data))
    return tamper


def _drop_sbom(doc: dict[str, Any]) -> None:
    gone = doc["sbom"]["required"].pop(0)
    doc["files"] = [f for f in doc["files"] if f["path"] != gone]


TAMPERING: dict[str, Callable[[Release], Path]] = {
    "content": lambda r: r.sealed_archive(_replace("release.env", b"PV_API_IMAGE_DIGEST=evil\n")),
    "image": lambda r: r.sealed_archive(
        _replace(f"images/{re.sub(r'[:/@]', '_', TEST_IMAGES['api'])}.tar", b"evil")),
    "archive_script": lambda r: r.sealed_archive(_replace("scripts/airgap_bundle.py", b"evil")),
    "unlisted_file": lambda r: r.sealed_archive(_replace("scripts/extra.py", b"x")),
    "missing_file": lambda r: r.sealed_archive(lambda s: (s / "release.env").unlink()),
    "missing_sbom": lambda r: r.sealed_archive(
        lambda s: (s / "sbom" / "sbom_wheelhouse.json").unlink()),
    "signed_without_sboms": lambda r: r.sealed_archive(_resign(r, _drop_sbom)),
    "manifest_edit": lambda r: r.sealed_archive(lambda s: (s / "release-manifest.json")
                                                .write_bytes((s / "release-manifest.json")
                                                             .read_bytes().replace(b"9.9.9", b"9.9.8"))),
    "foreign_key": lambda r: r.sealed_archive(lambda s: (s / "release-manifest.json.sig")
                                              .write_bytes(Ed25519PrivateKey.generate().sign(
                                                  (s / "release-manifest.json").read_bytes()))),
}


def _symlink_archive(release: Release) -> Path:
    archive = release.sealed_archive()
    with tarfile.open(archive, "a") as tar:
        link = tarfile.TarInfo(f"{TOP}/scripts/link")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        tar.addfile(link)
    return archive


TAMPERING["symlink"] = _symlink_archive


@pytest.mark.parametrize("tampering", sorted(TAMPERING))
@pytest.mark.parametrize(("kind", "verifier"), INSTALLERS)
def test_installer_fails_closed_on_tampered_bundles(kind: str, verifier: str, tampering: str,
                                                    tmp_path: Path) -> None:
    release = Release(tmp_path)
    archive = TAMPERING[tampering](release)
    result, log, target = _run_installer(kind, verifier, release, archive)
    assert result.returncode != 0, result.stdout
    assert not release.marker.exists(), "an archive-supplied script was executed"
    assert not log.exists(), "docker was invoked for an unverified bundle"
    assert not (target / TOP).exists(), "an unverified tree was left on disk"
    assert "signature OK" not in result.stdout or "before extraction" not in result.stdout \
        or tampering == "symlink"


@pytest.mark.parametrize(("kind", "verifier"), INSTALLERS)
def test_installer_rejects_an_untrusted_signer(kind: str, verifier: str, tmp_path: Path) -> None:
    release = Release(tmp_path)
    other = _pem(Ed25519PrivateKey.generate(), tmp_path / "other.pub.pem", public=True)
    result, log, target = _run_installer(kind, verifier, release, release.sealed_archive(),
                                         pub=other)
    assert result.returncode != 0
    assert "INVALID" in result.stderr + result.stdout
    assert not log.exists() and not release.marker.exists() and not (target / TOP).exists()


@pytest.mark.parametrize("installer", ["install_airgap.sh", "install_airgap.ps1"])
def test_installers_never_run_archive_supplied_code_before_verification(installer: str) -> None:
    text = (DEPLOY / installer).read_text(encoding="utf-8").split("\n#>\n", 1)[-1]  # ps1 help
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert "airgap_bundle.py" not in code, "the archive's own verifier must never be trusted"
    assert not re.search(r"\$(BUNDLE|Bundle)\W+scripts", code.split("docker run")[0]), \
        "no bundle script may be referenced before the post-verification steps"
    # every extraction step (sh: embedded Python + OpenSSL/GNU tar; ps1: .NET exclusive
    # creates) comes after a signature check and before the first use of the bundle
    extracts = [m.start() for m in re.finditer(
        r"def extract\(|tar -xf \"\$A\" -C|\[IO\.FileMode\]::CreateNew", code)]
    assert extracts, "extraction step not found"
    first_use = min(code.index(tok) for tok in ("docker load", "init_secrets.py --out")
                    if tok in code)
    for extract in extracts:
        assert "signature OK" in code[:extract]
        assert extract < first_use
    assert code.rindex("after extraction") < first_use


def _shell_part(text: str) -> tuple[str, str]:
    """(shell code without comments, embedded Python verifier) of install_airgap.sh."""
    head, rest = text.split("<<'PY'\n", 1)
    python, tail = rest.split("\nPY\n", 1)
    shell = "\n".join(line for line in (head + tail).splitlines()
                      if not line.lstrip().startswith("#"))
    return shell, python


def test_sh_installer_opens_the_archive_once_and_never_reopens_its_path() -> None:
    shell, python = _shell_part((DEPLOY / "install_airgap.sh").read_text(encoding="utf-8"))
    uses = [line.strip() for line in shell.splitlines() if "$ARCHIVE" in line]
    # usage check, the .sha256 sidecar name, and exactly one opener per verifier
    assert uses == ['[ -f "$ARCHIVE" ] || die "archive not found: $ARCHIVE"',
                    'SHAFILE=$ARCHIVE.sha256',
                    ('python3 -I "$WORK/verify.py" install "$ARCHIVE" "$PUBKEY" "$TARGET" '
                     '"$sha_arg" "$WORK" \\'),
                    'exec 3< "$ARCHIVE" || die "archive is unreadable"'], uses
    openssl = shell.split('exec 3< "$ARCHIVE"', 1)[1]
    reads = re.findall(r"\b(?:tar|sha256sum) [-<][^\n|]*", openssl.split("exec 3<&-")[0])
    assert len(reads) >= 6, reads   # checksum, list x2, manifest, sig, hashes, extract
    for tool in reads:
        assert '"$A"' in tool, tool
    assert "A=/dev/fd/3" in openssl
    # embedded verifier: one open() of the archive; every tarfile reads that file object
    assert python.count("open(archive") == 1
    assert all("fileobj=fh" in call for call in re.findall(r"tarfile\.open\([^)]*\)", python))
    install = python.split("def install(", 1)[1]
    assert install.index("pre(fh, pub)") < install.index("extract(fh, top")
    assert "fh.seek(0)" in python.split("def extract(", 1)[1]


def test_ps1_installer_verifies_and_extracts_from_one_locked_stream() -> None:
    text = (DEPLOY / "install_airgap.ps1").read_text(encoding="utf-8")
    code = "\n".join(line for line in text.split("#>", 1)[1].splitlines()
                     if not line.lstrip().startswith("#"))
    assert "ExtractToDirectory" not in code and "TarFile]::" not in code
    assert "OpenRead($Archive" not in code and "Get-FileHash" not in code
    opener = code.index("[IO.FileStream]::new((Resolve-Path -LiteralPath $Archive).Path")
    assert "[IO.FileShare]::None" in code[opener:opener + 200]
    after = code[opener:]
    assert not re.search(r"\$Archive\b", after.split("\n", 1)[1]), "the archive path is reopened"
    assert after.count("TarReader]::new($ArchiveStream, $true)") == 2   # verify, then extract
    assert after.count("$ArchiveStream.Seek(0") == 2                     # checksum, extract
    # the cleanup runs on every path out of the install (finally), not only in catch
    final = code.split("} finally {")[-1]
    assert "-not $script:Completed" in final and "Remove-Item -Recurse -Force" in final
    assert code.rindex("$script:Completed = $true") > code.rindex("docker compose")


def test_sh_installer_cleans_up_on_any_exit() -> None:
    shell, _ = _shell_part((DEPLOY / "install_airgap.sh").read_text(encoding="utf-8"))
    assert "trap cleanup EXIT" in shell
    cleanup = shell.split("cleanup() {", 1)[1].split("\n}", 1)[0]
    assert '[ "$DONE" != yes ]' in cleanup and 'rm -rf "$EXTRACTED"' in cleanup
    assert shell.rstrip().endswith("DONE=yes")
    assert "EXTRACTED=   #" not in shell   # never "kept" before the install completes


@pytest.mark.parametrize("fail_at", ["load", "config"])
@pytest.mark.parametrize(("kind", "verifier"), INSTALLERS)
def test_installer_removes_the_tree_when_a_post_verification_step_fails(
        kind: str, verifier: str, fail_at: str, tmp_path: Path) -> None:
    release = Release(tmp_path)
    result, log, target = _run_installer(kind, verifier, release, release.sealed_archive(),
                                         extra_env={"FAKE_DOCKER_FAIL": fail_at})
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "after extraction" in output          # it did get past verification
    assert log.is_file()                         # ...and on to docker
    assert not (target / TOP).exists(), "an incomplete install was left on disk"
    assert not release.marker.exists()


# ------------------------------------- signed image set vs. ambient Compose overrides

OTHER_DIGEST = "c" * 64   # valid format, not in the signed release


@pytest.mark.parametrize("override", [
    {"PV_API_IMAGE_DIGEST": OTHER_DIGEST},                     # first-party, in release.env
    {"PV_POSTGRES_IMAGE_DIGEST": OTHER_DIGEST},                # third-party default
    {"PV_API_IMAGE_REPO": "evil/api"},                         # repository swap
], ids=["api-digest", "postgres-digest", "api-repo"])
@pytest.mark.parametrize(("kind", "verifier"), INSTALLERS)
def test_installer_rejects_ambient_image_overrides(kind: str, verifier: str,
                                                   override: dict[str, str],
                                                   tmp_path: Path) -> None:
    release = Release(tmp_path)
    result, log, target = _run_installer(kind, verifier, release, release.sealed_archive(),
                                         extra_env=override)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert next(iter(override)) in output and "signed release" in output
    assert not any("up -d" in call for call in log.read_text(encoding="utf-8").splitlines())
    assert not (target / TOP).exists()


@pytest.mark.parametrize(("kind", "verifier"), INSTALLERS)
def test_installer_accepts_an_ambient_value_equal_to_the_signed_one(
        kind: str, verifier: str, tmp_path: Path) -> None:
    release = Release(tmp_path)
    result, _, target = _run_installer(kind, verifier, release, release.sealed_archive(),
                                       extra_env={"PV_API_IMAGE_DIGEST": API_DIGEST})
    assert result.returncode == 0, result.stdout + result.stderr
    assert (target / TOP / ".env").is_file()


@pytest.mark.parametrize("resolved", [
    f"{API_REPO}@sha256:{OTHER_DIGEST}",       # validly pinned, but not signed
    TEST_IMAGES["api"],                         # signed, but not the full signed set
], ids=["unsigned-digest", "subset"])
@pytest.mark.parametrize(("kind", "verifier"), INSTALLERS)
def test_installer_requires_compose_images_to_equal_the_signed_set(
        kind: str, verifier: str, resolved: str, tmp_path: Path) -> None:
    release = Release(tmp_path)
    result, _, target = _run_installer(kind, verifier, release, release.sealed_archive(),
                                       extra_env={"FAKE_COMPOSE_IMAGES": resolved})
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "signed release" in output
    assert not (target / TOP).exists()


# ------------------------------------------------------- SBOMs are a release gate


def test_seal_refuses_to_sign_without_every_required_sbom(tmp_path: Path) -> None:
    release = Release(tmp_path)
    stage = release.stage()
    (stage / "sbom" / "sbom_wheelhouse.json").unlink()
    result = _helper("seal", "--bundle", stage, "--key", release.key_pem,
                     "--version", BUNDLE_VERSION, "--sbom-tool", "test")
    assert result.returncode != 0 and "required SBOM missing" in result.stderr
    assert not (stage / "release-manifest.json").exists()
    assert not (stage / "release-manifest.json.sig").exists()


def test_seal_refuses_sboms_that_are_not_cyclonedx(tmp_path: Path) -> None:
    release = Release(tmp_path)
    stage = release.stage()
    safe = re.sub(r"[:/@]", "_", TEST_IMAGES["api"])
    (stage / "sbom" / f"sbom_{safe}.json").write_text('{"spdxVersion": "SPDX-2.3"}')
    result = _helper("seal", "--bundle", stage, "--key", release.key_pem,
                     "--version", BUNDLE_VERSION, "--sbom-tool", "test")
    assert result.returncode != 0 and "not CycloneDX" in result.stderr
    assert not (stage / "release-manifest.json.sig").exists()


def test_sealed_manifest_lists_and_hashes_every_required_sbom(tmp_path: Path) -> None:
    release = Release(tmp_path)
    stage = release.stage()
    release.seal(stage)
    manifest = json.loads((stage / "release-manifest.json").read_bytes())
    listed = {f["path"]: f["sha256"] for f in manifest["files"]}
    required = manifest["sbom"]["required"]
    assert manifest["sbom"]["format"] == "CycloneDX"
    assert len(required) == len(TEST_IMAGES) + 1 and "sbom/sbom_wheelhouse.json" in required
    for rel in required:
        assert HEX64.match(listed[rel])
    assert _helper("check", "--bundle", stage, "--pub", release.pub_pem).returncode == 0
    # a later-corrupted SBOM fails the (hash) check
    (stage / required[0]).write_bytes(b"{}")
    assert _helper("check", "--bundle", stage, "--pub", release.pub_pem).returncode != 0


def test_sign_refuses_a_manifest_without_sboms(tmp_path: Path) -> None:
    release = Release(tmp_path)
    stage = release.stage()
    release.seal(stage)
    _resign(release, _drop_sbom)(stage)
    out = tmp_path / "again.sig"
    result = _helper("sign", "--key", release.key_pem, "--in",
                     stage / "release-manifest.json", "--out", out)
    assert result.returncode != 0 and "release policy FAILED" in result.stderr
    assert not out.exists()
    check = _helper("check", "--bundle", stage, "--pub", release.pub_pem)
    assert check.returncode != 0 and "SBOM" in check.stderr


BAD_SBOMS: dict[str, Any] = {
    "unknown-specVersion": {**CYCLONEDX_DOC, "specVersion": "9.9"},
    "numeric-component": {**CYCLONEDX_DOC, "components": [123]},
    "string-component": {**CYCLONEDX_DOC, "components": ["pkg"]},
    "components-object": {**CYCLONEDX_DOC, "components": {"name": "pkg"}},
    "component-bad-type": {**CYCLONEDX_DOC, "components": [{"type": "widget", "name": "x"}]},
    "component-no-name": {**CYCLONEDX_DOC, "components": [{"type": "library", "name": ""}]},
    "version-boolean": {**CYCLONEDX_DOC, "version": True},
    "version-zero": {**CYCLONEDX_DOC, "version": 0},
    "version-float": {**CYCLONEDX_DOC, "version": 1.5},
    "metadata-missing": {k: v for k, v in CYCLONEDX_DOC.items() if k != "metadata"},
    "metadata-array": {**CYCLONEDX_DOC, "metadata": []},
    "components-missing": {k: v for k, v in CYCLONEDX_DOC.items() if k != "components"},
    "specVersion-number": {**CYCLONEDX_DOC, "specVersion": 1.6},
    "spdx": {"spdxVersion": "SPDX-2.3"},
}
API_SBOM = f"sbom/sbom_{re.sub(r'[:/@]', '_', TEST_IMAGES['api'])}.json"


@pytest.mark.parametrize("bad", sorted(BAD_SBOMS))
def test_seal_refuses_sboms_that_break_the_cyclonedx_schema(bad: str, tmp_path: Path) -> None:
    release = Release(tmp_path)
    stage = release.stage()
    (stage / API_SBOM).write_text(json.dumps(BAD_SBOMS[bad]), encoding="utf-8")
    result = _helper("seal", "--bundle", stage, "--key", release.key_pem,
                     "--version", BUNDLE_VERSION, "--sbom-tool", "test")
    assert result.returncode != 0 and "not CycloneDX" in result.stderr, result.stderr
    assert not (stage / "release-manifest.json.sig").exists()


# CycloneDX component types per specVersion (1.4 < 1.5 < 1.6 = 1.7).
CDX_TYPES_14 = ["application", "framework", "library", "container", "operating-system",
                "device", "firmware", "file"]
CDX_TYPES_15 = CDX_TYPES_14 + ["platform", "device-driver", "machine-learning-model", "data"]
CDX_TYPES_16 = CDX_TYPES_15 + ["cryptographic-asset"]
CDX_TYPES = {"1.4": CDX_TYPES_14, "1.5": CDX_TYPES_15, "1.6": CDX_TYPES_16,
             "1.7": CDX_TYPES_16}


def test_seal_accepts_every_cyclonedx_spec_version_and_its_component_types(
        tmp_path: Path) -> None:
    for spec, types in CDX_TYPES.items():
        (tmp_path / spec).mkdir()
        release = Release(tmp_path / spec)
        stage = release.stage()
        doc = {**CYCLONEDX_DOC, "specVersion": spec,
               "components": [{"type": t, "name": t} for t in types]}
        (stage / API_SBOM).write_text(json.dumps(doc), encoding="utf-8")
        release.seal(stage)


# A type introduced by a LATER specVersion than the document declares.
NEWER_TYPE_SBOMS = {
    "1.4-cryptographic-asset": ("1.4", "cryptographic-asset"),
    "1.4-platform": ("1.4", "platform"),
    "1.4-machine-learning-model": ("1.4", "machine-learning-model"),
    "1.5-cryptographic-asset": ("1.5", "cryptographic-asset"),
}


def _sbom_with(spec: str, component_type: str) -> dict[str, Any]:
    return {**CYCLONEDX_DOC, "specVersion": spec,
            "components": [{"type": component_type, "name": "x"}]}


@pytest.mark.parametrize("case", sorted(NEWER_TYPE_SBOMS))
def test_seal_rejects_a_component_type_newer_than_the_spec_version(
        case: str, tmp_path: Path) -> None:
    release = Release(tmp_path)
    stage = release.stage()
    (stage / API_SBOM).write_text(json.dumps(_sbom_with(*NEWER_TYPE_SBOMS[case])),
                                  encoding="utf-8")
    result = _helper("seal", "--bundle", stage, "--key", release.key_pem,
                     "--version", BUNDLE_VERSION, "--sbom-tool", "test")
    assert result.returncode != 0, result.stdout
    assert "invalid type for specVersion" in result.stderr, result.stderr
    assert not (stage / "release-manifest.json.sig").exists()


def _signed_with_bad_sbom(release: Release, doc: object) -> Path:
    """A bundle whose bad SBOM IS correctly listed, hashed and signed with the trusted
    key (seal would refuse it): only the installers' own schema gate can stop it."""
    return _signed_with_sbom_bytes(release, json.dumps(doc).encode())


def _signed_with_sbom_bytes(release: Release, data: bytes,
                            signer: Release | None = None) -> Path:
    """As _signed_with_bad_sbom, with raw SBOM bytes; `signer` re-signs with another key."""
    def tamper(stage: Path) -> None:
        (stage / API_SBOM).write_bytes(data)

        def relist(manifest: dict[str, Any]) -> None:
            for entry in manifest["files"]:
                if entry["path"] == API_SBOM:
                    entry["sha256"] = hashlib.sha256(data).hexdigest()
                    entry["bytes"] = len(data)
        _resign(signer or release, relist)(stage)
    return release.sealed_archive(tamper)


_NO_SH_OPENSSL = not (SH and shutil.which("openssl"))
SBOM_GATES = [  # (installer, signature verifier, JSON tool of the OpenSSL path)
    pytest.param("sh", "python", "python", marks=pytest.mark.skipif(not SH, reason="no sh")),
    pytest.param("sh", "openssl", "python",
                 marks=pytest.mark.skipif(_NO_SH_OPENSSL, reason="no sh/openssl")),
    pytest.param("sh", "openssl", "jq", marks=pytest.mark.skipif(
        _NO_SH_OPENSSL or not shutil.which("jq"), reason="no sh/openssl/jq")),
    pytest.param("ps1", "python", "python", marks=pytest.mark.skipif(not PWSH, reason="no pwsh")),
    pytest.param("ps1", "openssl", "python", marks=pytest.mark.skipif(
        not (PWSH and shutil.which("openssl")), reason="no pwsh/openssl")),
]


@pytest.mark.parametrize("bad", ["unknown-specVersion", "numeric-component",
                                 "version-boolean", "metadata-missing", "component-bad-type"])
@pytest.mark.parametrize(("kind", "verifier", "json_tool"), SBOM_GATES)
def test_installer_rejects_signed_sboms_that_break_the_cyclonedx_schema(
        kind: str, verifier: str, json_tool: str, bad: str, tmp_path: Path) -> None:
    release = Release(tmp_path)
    archive = _signed_with_bad_sbom(release, BAD_SBOMS[bad])
    result, log, target = _run_installer(kind, verifier, release, archive,
                                         extra_env={"PV_AIRGAP_JSON": json_tool})
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "signature OK" in output, output          # signed: only the schema gate stops it
    assert "not CycloneDX JSON" in output, output
    assert not log.exists(), "docker was invoked for a bundle with an invalid SBOM"
    assert not (target / TOP).exists()


@pytest.mark.skipif(not (SH and shutil.which("openssl")), reason="no sh/openssl")
@pytest.mark.skipif(bool(shutil.which("jq") or shutil.which("python3")),
                    reason="host has jq/python3 on PATH")
def test_openssl_installer_fails_closed_without_a_json_validator(tmp_path: Path) -> None:
    release = Release(tmp_path)
    result, log, target = _run_installer("sh", "openssl", release, release.sealed_archive(),
                                         python3=False)
    assert result.returncode != 0
    assert "needs jq or python3" in result.stderr
    assert not log.exists() and not (target / TOP).exists()


@pytest.mark.skipif(not (SH and shutil.which("openssl")), reason="no sh/openssl")
@pytest.mark.skipif(bool(shutil.which("jq")), reason="jq installed")
def test_openssl_installer_refuses_a_forced_but_missing_jq(tmp_path: Path) -> None:
    release = Release(tmp_path)
    result, _, target = _run_installer("sh", "openssl", release, release.sealed_archive(),
                                       extra_env={"PV_AIRGAP_JSON": "jq"})
    assert result.returncode != 0 and "jq is not installed" in result.stderr
    assert not (target / TOP).exists()


def test_cyclonedx_rules_are_identical_in_exporter_and_installers() -> None:
    sh = (DEPLOY / "install_airgap.sh").read_text(encoding="utf-8")
    ps1 = (DEPLOY / "install_airgap.ps1").read_text(encoding="utf-8")
    helper = HELPER.read_text(encoding="utf-8")
    types = ["application", "framework", "library", "container", "platform",
             "operating-system", "device", "device-driver", "firmware", "file",
             "machine-learning-model", "data", "cryptographic-asset"]
    for text in (sh, ps1, helper):
        for token in [*types, "1.4", "1.5", "1.6", "1.7"]:
            assert f'"{token}"' in text, token
    jq = sh.split("JQ_CYCLONEDX='", 1)[1].split("'\n", 1)[0]
    for clause in ('.bomFormat == "CycloneDX"', ".metadata | type == \"object\"",
                   '.components | type == "array"', "type == \"number\" and . >= 1",
                   '.name | type == "string" and length > 0'):
        assert clause in jq, clause
    assert 'grep -Eq \'"bomFormat"' not in sh, "substring-only SBOM check is back"


# ------------------------------- Codex audit of 83426a1: regression tests (T-20 r3)


def _load_module(name: str, path: Path) -> Any:
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _bundle_module() -> Any:
    return _load_module("airgap_bundle_under_test", HELPER)


def _sh_embedded_module(tmp_path: Path) -> dict[str, Any]:
    """Namespace of install_airgap.sh's embedded verifier (definitions only)."""
    _, python = _shell_part((DEPLOY / "install_airgap.sh").read_text(encoding="utf-8"))
    definitions = tmp_path / "embedded_verify.py"
    definitions.write_text(python.split('\nif sys.argv[1] == "install":', 1)[0],
                           encoding="utf-8")
    return vars(_load_module("embedded_verify_under_test", definitions))


def test_cyclonedx_type_map_is_per_spec_version_everywhere(tmp_path: Path) -> None:
    """(b) The exporter and the embedded sh verifier use the SAME per-version map."""
    helper = _bundle_module()
    assert {k: list(v) for k, v in helper.CYCLONEDX_COMPONENT_TYPES.items()} == CDX_TYPES
    embedded = _sh_embedded_module(tmp_path)
    assert {k: list(v) for k, v in embedded["COMPONENT_TYPES"].items()} == CDX_TYPES
    for case, (spec, ctype) in NEWER_TYPE_SBOMS.items():
        doc = _sbom_with(spec, ctype)
        assert "invalid type" in (helper.cyclonedx_doc_problem(doc) or ""), case
        assert "invalid type" in (embedded["cyclonedx_problem"](json.dumps(doc)) or ""), case
    assert helper.cyclonedx_doc_problem(_sbom_with("1.6", "cryptographic-asset")) is None
    assert embedded["cyclonedx_problem"](json.dumps(_sbom_with("1.7", "data"))) is None
    # .ps1 and jq carry the same table: 1.4 never lists a 1.5/1.6 type
    ps1 = (DEPLOY / "install_airgap.ps1").read_text(encoding="utf-8")
    types14 = re.search(r"\$CdxTypes14 = @\(([^)]*)\)", ps1)
    assert types14 and sorted(re.findall(r'"([a-z-]+)"', types14.group(1))) == \
        sorted(CDX_TYPES_14)
    assert '$CdxTypes16 = $CdxTypes15 + @("cryptographic-asset")' in ps1
    jq = (DEPLOY / "install_airgap.sh").read_text(encoding="utf-8") \
        .split("JQ_CYCLONEDX='", 1)[1].split("'\n", 1)[0]
    jq14 = re.search(r'"1\.4": \[([^\]]*)\]', jq)
    assert jq14 and sorted(re.findall(r'"([a-z-]+)"', jq14.group(1))) == sorted(CDX_TYPES_14)
    assert "$types[.specVersion] as $allowed" in jq


@pytest.mark.parametrize("case", ["1.4-cryptographic-asset", "1.5-cryptographic-asset"])
@pytest.mark.parametrize(("kind", "verifier", "json_tool"), SBOM_GATES)
def test_installer_rejects_a_signed_sbom_with_a_type_newer_than_its_spec_version(
        kind: str, verifier: str, json_tool: str, case: str, tmp_path: Path) -> None:
    """(b) A 1.4 BOM declaring 1.6's `cryptographic-asset` is refused by every installer
    path, before the tree reaches the install directory."""
    release = Release(tmp_path)
    archive = _signed_with_bad_sbom(release, _sbom_with(*NEWER_TYPE_SBOMS[case]))
    result, log, target = _run_installer(kind, verifier, release, archive,
                                         extra_env={"PV_AIRGAP_JSON": json_tool})
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "signature OK" in output and "not CycloneDX JSON" in output, output
    assert not log.exists(), "docker was invoked for a bundle with an invalid SBOM"
    assert not (target / TOP).exists()
    if kind == "ps1":   # in memory: the install directory was never created
        assert not target.exists(), "ps1 wrote to the install directory before the SBOM gate"


@pytest.mark.skipif(not (SH and shutil.which("openssl")), reason="no sh/openssl")
@pytest.mark.parametrize("extra", ["empty-dir", "nested-empty-dir"])
def test_openssl_installer_rejects_unlisted_paths_in_staging(extra: str,
                                                             tmp_path: Path) -> None:
    """(a) A signed bundle whose archive smuggles an extra (empty) directory - invisible
    to the file-only manifest comparison - is rejected in staging; neither the target nor
    the staging/work directory survives."""
    release = Release(tmp_path)
    archive = release.sealed_archive()
    names = {"empty-dir": [f"{TOP}/extra"],
             "nested-empty-dir": [f"{TOP}/sbom/nested", f"{TOP}/sbom/nested/deeper"]}[extra]
    with tarfile.open(archive, "a") as tar:
        for name in names:
            info = tarfile.TarInfo(name)
            info.type, info.mode = tarfile.DIRTYPE, 0o755
            tar.addfile(info)
    tmpdir = tmp_path / "tmp"
    tmpdir.mkdir()
    result, log, target = _run_installer("sh", "openssl", release, archive,
                                         extra_env={"TMPDIR": _msys(tmpdir)})
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "before extraction" in output, output     # passed every pre-extraction check
    assert "unexpected or missing paths in staging" in output, output
    assert not log.exists(), "docker was invoked for an unverified bundle"
    assert not (target / TOP).exists(), "the staged tree reached the install directory"
    assert list(tmpdir.iterdir()) == [], "staging/work directory was left behind"


@pytest.mark.skipif(not (SH and shutil.which("openssl")), reason="no sh/openssl")
def test_openssl_installer_stages_then_moves_and_leaves_no_staging(tmp_path: Path) -> None:
    release = Release(tmp_path)
    tmpdir = tmp_path / "tmp"
    tmpdir.mkdir()
    result, _, target = _run_installer("sh", "openssl", release, release.sealed_archive(),
                                       extra_env={"TMPDIR": _msys(tmpdir)})
    assert result.returncode == 0, result.stdout + result.stderr
    assert (target / TOP / ".env").is_file()
    assert sorted(p.name for p in target.iterdir()) == [TOP]
    assert list(tmpdir.iterdir()) == []


def test_openssl_installer_verifies_everything_in_staging_before_the_move() -> None:
    """(a) Static order: extract into $WORK/stage (never into $TARGET), then the tree
    allowlist, re-hash, SBOM gate and lock check on the staged tree, then mv."""
    shell, _ = _shell_part((DEPLOY / "install_airgap.sh").read_text(encoding="utf-8"))
    openssl = shell.split('exec 3< "$ARCHIVE"', 1)[1]
    assert "STAGE=$WORK/stage" in openssl
    assert '-C "$TARGET"' not in openssl, "the OpenSSL path extracts into the target"
    steps = ['tar -xf "$A" -C "$STAGE"', 'find "$STAGE" -mindepth 1 ! -type f ! -type d',
             'cmp -s "$WORK/expected-tree" "$WORK/staged-tree"',
             'sha256sum --quiet --strict -c "$WORK/listed"', 'check_sboms "$STAGED"',
             'lock_images "$STAGED/images.lock.json"', 'mv -T "$STAGED" "$DEST"']
    positions = [openssl.index(step) for step in steps]
    assert positions == sorted(positions), steps
    # $EXTRACTED (removed by cleanup) is only owned once the atomic mkdir claimed it
    move = openssl[openssl.index('mkdir "$DEST"'):]
    assert move.index("TARGET_CREATED=1 EXTRACTED=$DEST") < move.index('mv -T "$STAGED"')
    cleanup = shell.split("cleanup() {", 1)[1].split("\n}", 1)[0]
    assert 'rm -rf "$WORK"' in cleanup   # staging lives under $WORK


def _lock_with_api(api: str | None) -> Callable[[Path], None]:
    def tamper(stage: Path) -> None:
        services = {k: v for k, v in TEST_IMAGES.items() if k != "api"}
        if api is not None:
            services["api"] = api
        (stage / "images.lock.json").write_text(
            json.dumps({"version": BUNDLE_VERSION, "images": list(TEST_IMAGES.values()),
                        "services": services}), encoding="utf-8", newline="\n")
    return tamper


@pytest.mark.skipif(PWSH is None, reason="no pwsh")
@pytest.mark.parametrize("api", [f"{API_REPO}@sha256:{OTHER_DIGEST}", None, ""],
                         ids=["unsigned-digest", "missing", "empty"])
def test_ps1_installer_requires_a_signed_api_image_before_docker_run(
        api: str | None, tmp_path: Path) -> None:
    """(c) services.api is checked against the signed image set before `docker run`
    (images.lock.json `images` stays the signed set, so only this check can stop it)."""
    release = Release(tmp_path)
    stage = release.stage()
    _lock_with_api(api)(stage)
    release.seal(stage)              # validly signed, but services.api is not signed
    result, log, target = _run_installer("ps1", "python", release, release.archive(stage))
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    expected = "api image is not a signed release image" if api else \
        "api image not found in images.lock.json"
    assert expected in output, output
    calls = log.read_text(encoding="utf-8").splitlines()
    assert any(c.startswith("load ") for c in calls)            # it got past verification
    assert not any(c.startswith("run ") for c in calls), "docker run got an unsigned image"
    assert not (target / TOP).exists()


def test_ps1_installer_checks_api_membership_before_docker_run() -> None:
    """(c) Static order, matching install_airgap.sh."""
    text = (DEPLOY / "install_airgap.ps1").read_text(encoding="utf-8")
    code = "\n".join(line for line in text.split("#>", 1)[1].splitlines()
                     if not line.lstrip().startswith("#"))
    run = code.index("docker run")
    member = code.index("if ($ApiImage -cnotin $SignedImages) { throw")
    empty = code.index('throw "api image not found in images.lock.json"')
    assert empty < member < run
    assert code.index("$SignedImages = ") < member


def _wheel(directory: Path, name: str, version: str,
           members: dict[str, bytes] | None = None) -> Path:
    import zipfile
    path = directory / f"{name.replace('-', '_')}-{version}-py3-none-any.whl"
    dist = f"{name.replace('-', '_')}-{version}.dist-info"
    with zipfile.ZipFile(path, "w") as archive:
        for member, data in (members if members is not None else {
                f"{dist}/METADATA": f"Name: {name}\nVersion: {version}\n".encode(),
                f"{dist}/RECORD": b"", "pkg/__init__.py": b"x = 1\n"}).items():
            archive.writestr(member, data)
    return path


def test_wheel_metadata_extracts_only_dist_info_metadata(tmp_path: Path) -> None:
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    _wheel(wheels, "alpha-pkg", "1.0")
    _wheel(wheels, "beta", "2.1")
    out = tmp_path / "scan"
    result = _helper("wheel-metadata", "--dir", wheels, "--out", out)
    assert result.returncode == 0, result.stderr
    assert sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file()) == [
        "alpha_pkg-1.0.dist-info/METADATA", "beta-2.1.dist-info/METADATA"]


@pytest.mark.parametrize("members", [
    {"../evil.dist-info/METADATA": b"Name: evil\n"},                       # traversal
    {"pkg/__init__.py": b""},                                              # no metadata
    {"a-1.dist-info/METADATA": b"", "b-1.dist-info/METADATA": b""},        # ambiguous
], ids=["traversal", "missing", "two"])
def test_wheel_metadata_refuses_unexpected_wheels(members: dict[str, bytes],
                                                  tmp_path: Path) -> None:
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    _wheel(wheels, "odd", "1.0", members)
    result = _helper("wheel-metadata", "--dir", wheels, "--out", tmp_path / "scan")
    assert result.returncode != 0 and "dist-info/METADATA" in result.stderr
    assert not (tmp_path / "evil.dist-info").exists()


def test_wheel_sbom_check_requires_every_wheel(tmp_path: Path) -> None:
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    _wheel(wheels, "alpha-pkg", "1.0")
    _wheel(wheels, "beta", "2.1")
    sbom = tmp_path / "sbom.json"
    full = {**CYCLONEDX_DOC, "components": [
        {"type": "library", "name": "alpha_pkg", "version": "1.0"},
        {"type": "library", "name": "Beta", "version": "2.1"},
        {"type": "file", "name": "/in/beta-2.1.dist-info/METADATA"}]}
    sbom.write_text(json.dumps(full), encoding="utf-8")
    assert _helper("wheel-sbom-check", "--dir", wheels, "--sbom", sbom).returncode == 0
    for doc in ({**full, "components": full["components"][:1]},          # one wheel missing
                {**full, "components": [{**full["components"][1], "version": "2.0"},
                                        full["components"][0]]},          # wrong version
                {k: v for k, v in full.items() if k != "components"}):   # syft's empty output
        sbom.write_text(json.dumps(doc), encoding="utf-8")
        result = _helper("wheel-sbom-check", "--dir", wheels, "--sbom", sbom)
        assert result.returncode != 0, doc


def test_exporter_scans_wheel_metadata_and_checks_sbom_completeness() -> None:
    text = (DEPLOY / "export_airgap.ps1").read_text(encoding="utf-8")
    assert "$Helper wheel-metadata --dir $WheelsDir" in text
    assert 'Invoke-Sbom "dir:$WheelScanDir"' in text and 'Invoke-Sbom "dir:$WheelsDir"' not in text
    assert text.index("wheel-sbom-check") < text.index("$Helper seal ")


def test_exporter_cannot_skip_sboms_and_does_not_ship_its_own_verifier() -> None:
    text = (DEPLOY / "export_airgap.ps1").read_text(encoding="utf-8")
    validate = re.search(r'ValidateSet\(([^)]*)\)\]\s*\[string\]\$SbomTool', text)
    assert validate and '"none"' not in validate.group(1)
    # signing only through the SBOM gate
    assert "$Helper seal " in text and "$Helper sign " not in text
    assert 'Copy-Item -LiteralPath (Join-Path $DeployDir "scripts/airgap_bundle.py")' not in text


@pytest.mark.skipif(PWSH is None, reason="no pwsh")
def test_export_dry_run_leaves_no_temp_files(tmp_path: Path) -> None:
    release = Release(tmp_path)
    lock = tmp_path / "images.lock.json"
    lock.write_text(json.dumps({"images": list(TEST_IMAGES.values()),
                                "services": TEST_IMAGES}), encoding="utf-8")
    temp = tmp_path / "temp"
    temp.mkdir()
    bin_dir, _ = _fake_bin(tmp_path)  # a docker on PATH satisfies the SBOM preflight
    env = {**os.environ, "TEMP": str(temp), "TMP": str(temp), "TMPDIR": str(temp),
           "PATH": str(bin_dir) + os.pathsep + os.environ["PATH"]}
    result = subprocess.run(  # nosec B603 - fixed argv, no shell
        [PWSH, "-NoProfile", "-NonInteractive", "-File", str(DEPLOY / "export_airgap.ps1"),
         "-OutputPath", str(tmp_path / "out"), "-ImageLock", str(lock),
         "-ReleaseSigningKey", str(release.key_pem), "-Version", BUNDLE_VERSION,
         "-SbomTool", "docker", "-Python", sys.executable, "-DryRun"],
        check=False, capture_output=True, text=True, env=env, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Inputs valid." in result.stdout
    assert list(temp.iterdir()) == []
    assert not (tmp_path / "out").exists()


# --------------------------------------------------- Helm bootstrap ordering (6.2)

HELM_TEMPLATES = DEPLOY / "helm" / "petrovault-qa" / "templates"


def _hook_annotations(job: str) -> dict[str, str]:
    text = (HELM_TEMPLATES / "jobs.yaml").read_text(encoding="utf-8")
    block = text.split(f'include "pv.fullname" . }}}}-{job}\n', 1)[1].split("spec:", 1)[0]
    return dict(re.findall(r"(helm\.sh/hook[a-z-]*): \"?([^\"\n]+)\"?", block))


def test_bootstrap_jobs_are_helm_hooks_in_order() -> None:
    migrate, minio = _hook_annotations("migrate"), _hook_annotations("minio-bootstrap")
    for hooks in (migrate, minio):
        assert set(hooks["helm.sh/hook"].split(",")) == {"post-install", "pre-upgrade"}
        assert hooks["helm.sh/hook-delete-policy"] == "before-hook-creation"
    assert int(migrate["helm.sh/hook-weight"]) < int(minio["helm.sh/hook-weight"])


@pytest.mark.parametrize(("template", "count"), [("api.yaml", 1), ("worker.yaml", 2)])
def test_app_pods_are_gated_on_schema_head_and_minio_bootstrap(template: str,
                                                               count: int) -> None:
    text = (HELM_TEMPLATES / template).read_text(encoding="utf-8")
    assert text.count("initContainers:") == count  # worker.yaml: worker + scheduler
    assert text.count('include "pv.bootstrapGate"') == count
    helpers = (HELM_TEMPLATES / "_helpers.tpl").read_text(encoding="utf-8")
    gate = helpers.split('define "pv.bootstrapGate"', 1)[1].split("{{- end -}}", 1)[0]
    assert "backend.app.db.bootstrap_gate" in gate and "pv.appVolumeMounts" in gate
    assert "pv.containerSecurityContext" in gate


def test_t20_decisions_are_recorded_in_spec_and_readme() -> None:
    spec = (ROOT / "docs" / "SPEC.md").read_text(encoding="utf-8")
    readme = (DEPLOY / "README.md").read_text(encoding="utf-8")
    for text in (spec, readme):
        assert "A-T20" in text
        for needle in ("deploy/docker-compose.build.yml", "Chart.lock", "post-install",
                       "pre-upgrade", "bootstrap_gate", "pre-rollback", "pg_dump",
                       "pg_restore", "migrations.rollbackHook.enabled", "wait-for-bootstrap",
                       "--downgrade-to-head-of", "FileShare.None", "config --images"):
            assert needle in text, needle


# ------------------------------------------- Helm schema rollback hook (SPEC 6.5)

CHART = DEPLOY / "helm" / "petrovault-qa"
HELM_IMAGE = "alpine/helm:3.17.3"
FAKE_DIGEST = "sha256:" + "5" * 64


def test_rollback_hook_is_opt_in_and_static_shape() -> None:
    values = yaml.safe_load((CHART / "values.yaml").read_text(encoding="utf-8"))
    hook = values["migrations"]["rollbackHook"]
    assert hook["enabled"] is False and hook["backoffLimit"] == 0
    assert hook["image"]["digest"] == ""          # must be supplied explicitly
    text = (HELM_TEMPLATES / "jobs.yaml").read_text(encoding="utf-8")
    block = text.split("{{- with .Values.migrations.rollbackHook }}", 1)[1]
    assert block.lstrip().startswith("{{- if .enabled }}")
    assert "helm.sh/hook: pre-rollback\n" in block
    assert len(re.findall(r"(?m)^\s+helm\.sh/hook:", block)) == 1   # never install/upgrade
    assert "--downgrade-to-head-of" in block and "head_revision" in block
    schema = json.loads((CHART / "values.schema.json").read_text(encoding="utf-8"))
    assert schema["properties"]["migrations"]["properties"]["rollbackHook"][
        "additionalProperties"] is False
    assert schema["properties"]["migration"]["not"] == {}   # typo guard


def _helm_argv() -> list[str] | None:
    helm = shutil.which("helm")
    if helm:
        return [helm]
    if DOCKER and subprocess.run(  # nosec B603 - fixed argv, no shell
            [DOCKER, "image", "inspect", HELM_IMAGE], check=False,
            capture_output=True).returncode == 0:
        return [DOCKER, "run", "--rm", "-v", f"{CHART.parent}:/charts", "-w", "/charts",
                HELM_IMAGE]
    return None


HELM = _helm_argv()
needs_helm = pytest.mark.skipif(HELM is None, reason=f"no helm CLI and no {HELM_IMAGE}")


def _helm(*args: str) -> subprocess.CompletedProcess[str]:
    assert HELM
    chart = str(CHART) if len(HELM) == 1 else "petrovault-qa"
    ci = str(CHART / "ci" / "test-values.yaml") if len(HELM) == 1 else \
        "petrovault-qa/ci/test-values.yaml"
    argv = [a.replace("{chart}", chart).replace("{ci}", ci) for a in args]
    env = {**os.environ, "MSYS_NO_PATHCONV": "1"}
    return subprocess.run([*HELM, *argv], check=False, capture_output=True,  # nosec B603
                          text=True, env=env, timeout=300)


ENABLED = ["--set", "migrations.rollbackHook.enabled=true",
           "--set", f"migrations.rollbackHook.image.digest={FAKE_DIGEST}"]


def _rendered(*extra: str) -> list[dict[str, Any]]:
    result = _helm("template", "pv", "{chart}", "-f", "{ci}", *extra)
    assert result.returncode == 0, result.stderr
    return [d for d in yaml.safe_load_all(result.stdout) if d]


def _rollback_jobs(docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [d for d in docs if d["kind"] == "Job" and "pre-rollback" in
            d["metadata"].get("annotations", {}).get("helm.sh/hook", "")]


@needs_helm
@pytest.mark.parametrize("extra", [[], ENABLED], ids=["default", "rollbackHook-enabled"])
def test_helm_lint_strict(extra: list[str]) -> None:
    result = _helm("lint", "{chart}", "-f", "{ci}", "--strict", *extra)
    assert result.returncode == 0, result.stdout + result.stderr


@needs_helm
def test_helm_default_render_has_no_rollback_hook() -> None:
    docs = _rendered()
    assert _rollback_jobs(docs) == []
    # the network path is always present: hooks run under the live revision's policies
    assert any(d["kind"] == "NetworkPolicy" and d["metadata"]["name"].endswith(
        "-migrate-rollback") for d in docs)


@needs_helm
def test_helm_enabled_render_has_one_pre_rollback_downgrade_job() -> None:
    docs = _rendered(*ENABLED)
    jobs = _rollback_jobs(docs)
    assert len(jobs) == 1
    job = jobs[0]
    assert job["metadata"]["annotations"]["helm.sh/hook"] == "pre-rollback"
    assert job["metadata"]["annotations"]["helm.sh/hook-delete-policy"] == "before-hook-creation"
    assert job["spec"]["backoffLimit"] == 0
    pod = job["spec"]["template"]["spec"]
    assert pod["restartPolicy"] == "Never" and pod["automountServiceAccountToken"] is False
    (init,), (main,) = pod["initContainers"], pod["containers"]
    ci = yaml.safe_load((CHART / "ci" / "test-values.yaml").read_text(encoding="utf-8"))
    assert init["image"].endswith("@" + ci["migrations"]["image"]["digest"])  # target image
    assert main["image"].endswith("@" + FAKE_DIGEST)                          # newer image
    assert main["command"][-2:] == ["--downgrade-to-head-of", "/shared/target-head"]
    assert init["command"][-1] == "/shared/target-head"
    assert {"name": "DATABASE_URL_FILE", "value": "/run/secrets/owner/dsn"} in main["env"]
    for container in (init, main):
        assert container["securityContext"]["readOnlyRootFilesystem"] is True
        assert container["securityContext"]["allowPrivilegeEscalation"] is False
    # the rollback pod may reach PostgreSQL, and PostgreSQL admits it
    postgres = next(d for d in docs if d["kind"] == "NetworkPolicy"
                    and d["metadata"]["name"].endswith("-postgres"))
    peers = [p["podSelector"]["matchLabels"]["app.kubernetes.io/component"]
             for p in postgres["spec"]["ingress"][0]["from"]]
    assert "migrate-rollback" in peers


@needs_helm
@pytest.mark.parametrize(("extra", "message"), [
    (["--set", "migrations.rollbackHook.enabled=true"], "rollbackHook.image.digest"),
    (["--set", "migrations.rollbackHook.enabled=true",
      "--set", "migrations.rollbackHook.image.digest=latest"], "rollbackHook.image.digest"),
    (["--set", "migration.rollbackHook.enabled=true"], "migration"),
    (["--set", "migrations.rollbackHook.enabeld=true"], "enabeld"),
], ids=["no-digest", "tag-digest", "singular-key-typo", "field-typo"])
def test_helm_rollback_hook_misconfiguration_fails_closed(extra: list[str],
                                                          message: str) -> None:
    result = _helm("template", "pv", "{chart}", "-f", "{ci}", *extra)
    assert result.returncode != 0
    assert message in result.stderr, result.stderr


# ---------------------------------------------------------------------------
# Codex audit of 364b420: lockfile scope, atomic target ownership and resilient cleanup,
# single-document jq SBOM gate, post-signature (non-buffered) SBOM gate in install_airgap.ps1.

SH_TEXT = (DEPLOY / "install_airgap.sh").read_text(encoding="utf-8")
PS1_TEXT = (DEPLOY / "install_airgap.ps1").read_text(encoding="utf-8")
DIGEST_A = TEST_IMAGES["api"]
DIGEST_B = TEST_IMAGES["postgres"]


def _sh_function(name: str) -> str:
    """The source of one shell function of install_airgap.sh (up to its closing brace)."""
    start = SH_TEXT.index(f"\n{name}() {{") + 1
    return SH_TEXT[start:SH_TEXT.index("\n}\n", start) + 3]


def _lock_with_images_outside_the_array(release: Release) -> Path:
    """Signed bundle whose lock pins only the api image in `images`; the other signed
    digest appears only in `services` and an unrelated key. A substring scan of the
    whole file sees the full signed set - only a check scoped to `images` refuses it."""
    def tamper(stage: Path) -> None:
        data = json.dumps({"version": BUNDLE_VERSION, "images": [DIGEST_A],
                           "services": TEST_IMAGES, "decoy": [DIGEST_B]},
                          indent=2).encode()
        (stage / "images.lock.json").write_bytes(data)

        def relist(manifest: dict[str, Any]) -> None:
            for entry in manifest["files"]:
                if entry["path"] == "images.lock.json":
                    entry["sha256"] = hashlib.sha256(data).hexdigest()
                    entry["bytes"] = len(data)
        _resign(release, relist)(stage)
    return release.sealed_archive(tamper)


@pytest.mark.parametrize(("kind", "verifier"), INSTALLERS)
def test_installer_lock_check_ignores_digests_outside_the_images_array(
        kind: str, verifier: str, tmp_path: Path) -> None:
    """(a) Finding 1: digest strings elsewhere in images.lock.json cannot satisfy it."""
    release = Release(tmp_path)
    result, log, target = _run_installer(kind, verifier, release,
                                         _lock_with_images_outside_the_array(release))
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "signature OK" in output, output          # signed: only the lock check stops it
    assert "images.lock.json does not pin exactly the signed images" in output, output
    assert not log.exists(), "docker was invoked for a bundle with a mismatched lock"
    assert not (target / TOP).exists()


_LOCKS: dict[str, tuple[str, list[str] | None]] = {   # text -> accepted entries (None: refused)
    "pretty": (json.dumps({"images": [DIGEST_A, DIGEST_B], "services": TEST_IMAGES},
                          indent=2), [DIGEST_A, DIGEST_B]),
    "single-line": (json.dumps({"version": "1", "images": [DIGEST_A, DIGEST_B]}),
                    [DIGEST_A, DIGEST_B]),
    "crlf": (json.dumps({"images": [DIGEST_A]}, indent=2).replace("\n", "\r\n"),
             [DIGEST_A]),
    "only-in-services": (json.dumps({"images": [DIGEST_A], "services": {"pg": DIGEST_B}}),
                         [DIGEST_A]),
    "no-images-key": (json.dumps({"services": TEST_IMAGES}), None),
    "empty-images": (json.dumps({"images": [], "services": TEST_IMAGES}), None),
    "images-not-array": (json.dumps({"images": DIGEST_A}), None),
    "two-images-keys": (json.dumps({"x": {"images": [DIGEST_B]}, "images": [DIGEST_A]}), None),
    "non-string-entry": (json.dumps({"images": [DIGEST_A, 5]}), None),
    "nested-array": (json.dumps({"images": [[DIGEST_A]]}), None),
}


@pytest.mark.skipif(not SH, reason="no POSIX sh")
@pytest.mark.parametrize("case", sorted(_LOCKS))
def test_sh_lock_images_reads_only_the_images_array(case: str, tmp_path: Path) -> None:
    """(a) lock_images (jq when installed, else the bounded parser) yields exactly the
    `images` entries, or fails / yields a non-digest entry the caller then refuses."""
    assert SH
    text, accepted = _LOCKS[case]
    (tmp_path / "lock.json").write_bytes(text.encode())
    script = SH_TEXT[SH_TEXT.index("\nlf() ") + 1:].split("\n", 1)[0] + "\n"   # one line
    script += _sh_function("lock_images") + 'lock_images "$1"\n'
    (tmp_path / "t.sh").write_text(script, encoding="utf-8", newline="\n")
    result = subprocess.run([SH, _msys(tmp_path / "t.sh"),  # nosec B603 - fixed argv
                             _msys(tmp_path / "lock.json")],
                            check=False, capture_output=True, text=True, timeout=60)
    lines = result.stdout.splitlines()
    ok = result.returncode == 0 and bool(lines) and all(DIGEST_REF.match(x) for x in lines)
    assert (lines if ok else None) == accepted, (result.returncode, lines, result.stderr)


def test_sh_lock_checks_are_scoped_to_the_images_array() -> None:
    """(a) Static: no whole-file digest scan of the lock remains."""
    shell, _ = _shell_part(SH_TEXT)
    assert 'grep -oE "\\"[^\\"]*@sha256' not in shell
    assert shell.count('lock_images "$') == 2      # staged check (OpenSSL) and step 5
    body = _sh_function("lock_images")
    assert "'if length == 1 and (.[0] | type) == \"object\" and (.[0].images | type) == \"array\"" \
        in body and "jq -e -r -s" in body
    assert 'gsub(/"images"[ \\t\\n]*:/, "&") != 1' in body


_RACE_SHIM = """#!/bin/sh
# Another process creates $PV_TEST_RACE the instant before this tool touches it.
for a in "$@"; do last=$a; done
if [ "${{last:-}}" = "$PV_TEST_RACE" ]; then
    '{mkdir}' -p "$PV_TEST_RACE" && : > "$PV_TEST_RACE/theirs"
fi
exec '{real}' "$@"
"""


@pytest.mark.skipif(not (SH and shutil.which("openssl") and shutil.which("mkdir")
                         and shutil.which("mv")), reason="no sh/openssl/mkdir/mv")
def test_openssl_installer_never_nests_into_or_deletes_a_concurrently_created_target(
        tmp_path: Path) -> None:
    """(b) Finding 2: $TARGET/$TOP is created by another process at the last moment -
    right before the installer's mkdir claim or its mv (the old check-then-move window).
    The atomic claim fails: nothing is moved into it, the other process's tree is left
    intact, and staging/work is still removed."""
    race_bin = tmp_path / "race-bin"
    race_bin.mkdir()
    mkdir = shutil.which("mkdir")
    assert mkdir
    for tool in ("mkdir", "mv"):
        real = shutil.which(tool)
        assert real
        (race_bin / tool).write_text(_RACE_SHIM.format(mkdir=_msys(Path(mkdir)),
                                                       real=_msys(Path(real))),
                                     encoding="utf-8", newline="\n")
        (race_bin / tool).chmod(0o755)
    release = Release(tmp_path)
    target = release.root / "install"
    tmpdir = tmp_path / "tmp"
    tmpdir.mkdir()
    result, log, _ = _run_installer(
        "sh", "openssl", release, release.sealed_archive(),
        extra_env={"TMPDIR": _msys(tmpdir), "PV_TEST_RACE": _msys(target / TOP),
                   "PATH": str(race_bin) + os.pathsep + os.environ["PATH"]})
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert (target / TOP / "theirs").is_file(), "a directory this run did not create was deleted"
    assert sorted(p.name for p in (target / TOP).iterdir()) == ["theirs"], "bundle was nested"
    assert "install directory changed during verification" in output, output
    assert not log.exists()
    assert list(tmpdir.iterdir()) == [], "staging/work directory was left behind"


def test_sh_installer_claims_the_target_atomically_before_owning_it() -> None:
    """(b) Static: mkdir claim -> TARGET_CREATED=1 -> mv -T; no check-then-move."""
    shell, python = _shell_part(SH_TEXT)
    openssl = shell.split('exec 3< "$ARCHIVE"', 1)[1]
    assert '[ ! -e "$TARGET/$TOP" ]' not in openssl
    claim = openssl.index('mkdir "$DEST" 2>/dev/null || die')
    owned = openssl.index("TARGET_CREATED=1 EXTRACTED=$DEST")
    move = openssl.index('mv -T "$STAGED" "$DEST" || die')
    assert claim < owned < move
    assert 'mv "$STAGED"' not in openssl
    # Python verifier: ownership only via the marker its own atomic os.mkdir writes
    assert '[ -f "$WORK/created" ] && TARGET_CREATED=1' in shell
    extract = python.split("def extract(", 1)[1]
    assert extract.index("os.mkdir(dest") < extract.index('os.path.join(work, "created")')
    assert shell.count("TARGET_CREATED=1") == 3


@pytest.mark.skipif(not SH, reason="no POSIX sh")
@pytest.mark.parametrize("owned", [True, False], ids=["owned", "not-owned"])
def test_sh_cleanup_removes_work_even_when_removing_the_tree_fails(owned: bool,
                                                                   tmp_path: Path) -> None:
    """(b) Under `set -e`, a failing `rm -rf "$EXTRACTED"` must not abort cleanup before
    $WORK is deleted; a tree this run does not own is never touched."""
    assert SH
    extracted, work = tmp_path / "install" / TOP, tmp_path / "work"
    (extracted / "f").parent.mkdir(parents=True)
    (extracted / "f").write_text("x")
    (work / "stage").mkdir(parents=True)
    script = (
        "set -eu\n"
        + SH_TEXT[SH_TEXT.index("EXTRACTED= TARGET_CREATED="):].split("\n", 1)[0] + "\n"
        + _sh_function("cleanup")
        # rm of the tree fails (e.g. EBUSY/EPERM); every other rm works
        + 'rm() { case "$*" in *"$EXTRACTED"*) echo "rm failed" >&2; return 1 ;; esac; command rm "$@"; }\n'
        + f"EXTRACTED='{_msys(extracted)}' WORK='{_msys(work)}'\n"
        + ("TARGET_CREATED=1\n" if owned else "")
        + "trap cleanup EXIT\nexit 3\n")
    (tmp_path / "t.sh").write_text(script, encoding="utf-8", newline="\n")
    result = subprocess.run([SH, _msys(tmp_path / "t.sh")],  # nosec B603 - fixed argv
                            check=False, capture_output=True, text=True, timeout=60)
    assert result.returncode == 3, result.stderr
    assert not work.exists(), "cleanup aborted before removing $WORK"
    assert (extracted / "f").exists()          # rm failed (owned) / never attempted
    assert ("rm failed" in result.stderr) == owned
    assert "FAILED (nothing installed)" in result.stderr


def test_sh_cleanup_never_lets_a_failed_rm_abort_it() -> None:
    cleanup = _sh_function("cleanup")
    removals = [line.strip() for line in cleanup.splitlines() if "rm -rf" in line]
    assert removals and all(line.endswith(("|| true", "|| true; fi"))
                            for line in removals), removals
    assert '[ "$TARGET_CREATED" = 1 ]' in cleanup


MULTI_DOC_SBOMS = {
    "two-documents": CYCLONEDX + b"\n" + CYCLONEDX,
    "trailing-garbage": CYCLONEDX + b"\n{",
    "trailing-bracket": CYCLONEDX + b" ]",
}


@pytest.mark.parametrize("case", sorted(MULTI_DOC_SBOMS))
@pytest.mark.parametrize(("kind", "verifier", "json_tool"), SBOM_GATES)
def test_installer_rejects_concatenated_or_trailing_json_in_a_signed_sbom(
        kind: str, verifier: str, json_tool: str, case: str, tmp_path: Path) -> None:
    """(c) Finding 3: a valid first document followed by more JSON (or garbage) fails."""
    release = Release(tmp_path)
    archive = _signed_with_sbom_bytes(release, MULTI_DOC_SBOMS[case])
    result, log, target = _run_installer(kind, verifier, release, archive,
                                         extra_env={"PV_AIRGAP_JSON": json_tool})
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "signature OK" in output and "not CycloneDX JSON" in output, output
    assert not log.exists()
    assert not (target / TOP).exists()


def test_sh_jq_sbom_gate_slurps_and_checks_exit_status_and_output() -> None:
    """(c) Static: slurp mode, single-document filter, exit status AND output."""
    body = _sh_function("check_sboms")
    assert '"length == 1 and (.[0] | ($JQ_CYCLONEDX))" > "$WORK/cdx.jq"' in body
    assert ('jq_out=$(jq -e -s -f "$WORK/cdx.jq" "$1/$rel" 2>/dev/null) '
            '&& [ "$jq_out" = true ]') in body
    assert 'jq -e "$JQ_CYCLONEDX"' not in body


@pytest.mark.skipif(not shutil.which("jq"), reason="jq not installed")
@pytest.mark.parametrize(("data", "ok"), [
    (CYCLONEDX, True), *[(v, False) for v in MULTI_DOC_SBOMS.values()]])
def test_jq_cyclonedx_filter_accepts_exactly_one_valid_document(data: bytes, ok: bool,
                                                                tmp_path: Path) -> None:
    jq = shutil.which("jq")
    assert jq
    flt = SH_TEXT.split("JQ_CYCLONEDX='", 1)[1].split("'\n", 1)[0]
    (tmp_path / "cdx.jq").write_text(f"length == 1 and (.[0] | ({flt}))\n", encoding="utf-8")
    (tmp_path / "sbom.json").write_bytes(data)
    result = subprocess.run([jq, "-e", "-s", "-f", str(tmp_path / "cdx.jq"),  # nosec B603
                             str(tmp_path / "sbom.json")],
                            check=False, capture_output=True, text=True, timeout=60)
    assert (result.returncode == 0 and result.stdout.strip() == "true") == ok


def test_ps1_installer_streams_before_the_signature_and_gates_sboms_after_it() -> None:
    """(d) Finding 4: no pre-signature SBOM buffering or size cap; every required SBOM
    is hash-checked and parsed after the signature and extraction, before first use."""
    code = "\n".join(line for line in PS1_TEXT.split("#>", 1)[1].splitlines()
                     if not line.lstrip().startswith("#"))
    for gone in ("$SbomBytes", "SbomMaxBytes", "$SbomMember"):
        assert gone not in code, gone
    # the only in-memory member buffer is the manifest/signature (needed to verify it)
    first_pass = code.split("TarReader]::new($ArchiveStream, $true)")[1]
    assert first_pass.count("[IO.MemoryStream]::new(); $data.CopyTo($buffer)") == 1
    assert "$rel -in @($ManifestName, $SigName)" in first_pass.split("CopyTo($buffer)")[0]
    signature = code.index("Confirm-Signature $VerifiedManifest $VerifiedSig")
    extract = code.index("[IO.FileMode]::CreateNew")
    gate = code.index("$problem = Get-CycloneDxProblem $sbomBytes")
    rehash = code.index("if ($sbomHash -cne $Policy.Listed[$rel].Hash)")
    first_use = code.index("docker load")
    assert signature < extract < rehash < gate < first_use
    assert "foreach ($rel in $Policy.Sboms)" in code[extract:gate]
    final = code.split("} finally {")[-1]
    assert "$script:CreatedInstallDir" in final and "-not $script:Completed" in final


@pytest.mark.skipif(PWSH is None, reason="no pwsh")
def test_ps1_installer_never_parses_an_sbom_before_the_signature_holds(tmp_path: Path) -> None:
    """(d) An invalid SBOM in a bundle signed by an UNTRUSTED key is refused for its
    signature - it is never parsed - and nothing (not even InstallDir) is left behind."""
    release = Release(tmp_path)
    other_root = tmp_path / "other"
    other_root.mkdir()
    archive = _signed_with_sbom_bytes(release, b"\xff not json", signer=Release(other_root))
    result, log, target = _run_installer("ps1", "python", release, archive)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "INVALID" in output and "CycloneDX" not in output, output
    assert not log.exists() and not target.exists()


@pytest.mark.skipif(PWSH is None, reason="no pwsh")
def test_ps1_installer_post_signature_sbom_failure_removes_the_created_install_dir(
        tmp_path: Path) -> None:
    """(d) A signed bundle with an invalid SBOM fails after extraction; the tree and
    the install directory this run created are both removed (finally)."""
    release = Release(tmp_path)
    archive = _signed_with_sbom_bytes(release, CYCLONEDX + b"\n" + CYCLONEDX)
    result, log, target = _run_installer("ps1", "python", release, archive)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "signature OK" in output and "not CycloneDX JSON" in output, output
    assert not log.exists() and not target.exists()
