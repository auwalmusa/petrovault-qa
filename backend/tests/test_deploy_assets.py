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
# marker file. Both installers run the same six phases (SPEC 6.5 A-T20 #6): verify the
# signature and every hash with the trusted key before extracting anything, extract only
# into INSTALL_DIR/.pv-stage-<random>, verify the staged tree, promote it atomically, and
# only then touch Docker. Every failure leaves nothing behind except what existed before.
#
# install_airgap.sh needs a Linux kernel (renameat2): it runs natively on Linux, and on a
# Windows host inside WSL (Ubuntu-22.04) with its work directory on the distro's ext4.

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
PWSH = shutil.which("pwsh")
OPENSSL = shutil.which("openssl")
WSL_DISTRO = "Ubuntu-22.04"
SH_TEXT = (DEPLOY / "install_airgap.sh").read_text(encoding="utf-8")
PS1_TEXT = (DEPLOY / "install_airgap.ps1").read_text(encoding="utf-8")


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


def _lx(path: Path) -> str:
    """The path as the Linux side sees it (WSL mounts drive C: at /mnt/c)."""
    if os.name != "nt":
        return str(path)
    posix = path.resolve().as_posix()
    return f"/mnt/{posix[0].lower()}{posix[2:]}"


_PROBE = """import shutil, sys
assert sys.platform.startswith("linux")
try:
    import cryptography.hazmat.primitives.asymmetric.ed25519  # noqa: F401
    print("cryptography")
except ImportError:
    pass
if shutil.which("openssl") and shutil.which("sh"):
    print("openssl")
print("ok")
"""


def _posix_probe() -> tuple[list[str] | None, set[str]]:
    """argv prefix that runs a Linux program (natively, or in WSL without a shell) and
    which signature tools that Linux python3 has."""
    if sys.platform.startswith("linux"):
        prefix = [] if shutil.which("python3") and shutil.which("sh") else None
    elif os.name == "nt" and shutil.which("wsl"):
        prefix = [str(shutil.which("wsl")), "-d", WSL_DISTRO, "--exec"]
    else:
        prefix = None
    if prefix is None:
        return None, set()
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        probe = Path(tmp) / "probe.py"
        probe.write_text(_PROBE, encoding="utf-8", newline="\n")
        try:
            result = subprocess.run([*prefix, "python3", "-I", _lx(probe)],  # nosec B603
                                    check=False, capture_output=True, text=True, timeout=180)
        except (OSError, subprocess.TimeoutExpired):
            return None, set()
    tools = set(result.stdout.split())
    return (prefix, tools) if result.returncode == 0 and "ok" in tools else (None, set())


POSIX, POSIX_TOOLS = _posix_probe()
needs_linux = pytest.mark.skipif(POSIX is None,
                                 reason=f"no Linux python3 (native or WSL {WSL_DISTRO})")
# install_airgap.ps1 / export_airgap.ps1 are Windows-host scripts (Windows ACLs,
# WindowsIdentity, same-volume Directory.Move): pwsh on Linux cannot run them. CI covers
# them on windows-latest and install_airgap.sh natively on ubuntu-latest.
needs_pwsh = pytest.mark.skipif(PWSH is None or os.name != "nt",
                                reason="no pwsh on a Windows host")

API_REPO, API_DIGEST = TEST_IMAGES["api"].split("@sha256:")
PG_REPO, PG_DIGEST = TEST_IMAGES["postgres"].split("@sha256:")
_SH_STUB = """#!/bin/sh
printf '%s\\n' "$*" >> "${{PV_TEST_LOG:-{log}}}"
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
_STUB_NAMES = {"api_repo": API_REPO, "api_digest": API_DIGEST, "pg_repo": PG_REPO,
               "pg_digest": PG_DIGEST}


def _fake_bin(root: Path) -> tuple[Path, Path]:
    """docker stub (logs every call) on PATH, for pwsh scripts.

    `compose config --images` behaves like Compose: shell variables win over the env
    file, so an ambient PV_API_IMAGE_DIGEST/_REPO that reached it would appear in the
    resolved images. FAKE_DOCKER_FAIL=load|config makes that step fail;
    FAKE_COMPOSE_IMAGES replaces the resolved list (any other override path).
    """
    bin_dir, log = root / "bin", root / "docker.log"
    bin_dir.mkdir()
    (bin_dir / "docker").write_text(_SH_STUB.format(log=log.as_posix(), **_STUB_NAMES),
                                    encoding="utf-8", newline="\n")
    (bin_dir / "docker.cmd").write_text(_CMD_STUB.format(log=log, **_STUB_NAMES),
                                        encoding="utf-8", newline="\r\n")
    (bin_dir / "docker").chmod(0o755)
    return bin_dir, log


# Runs install_airgap.sh on Linux with its INSTALL_DIR on a private directory of the Linux
# filesystem ($R: ext4 under WSL), a logging docker stub and a logging openssl wrapper
# first on PATH; copies the logs and the resulting install tree back to the test's $W.
_POSIX_DRIVER = """set -u
W=$1 INSTALLER=$2 ARCHIVE=$3 PUB=$4
R=$(mktemp -d /tmp/pv-airgap-test.XXXXXX) || exit 99
trap 'rm -rf "$R"' EXIT
mkdir "$R/bin"
cp "$W/docker-stub" "$R/bin/docker" && chmod 755 "$R/bin/docker"
real_openssl=$(command -v openssl || true)
if [ -n "$real_openssl" ]; then
    printf '#!/bin/sh\\nprintf "%%s\\\\n" "$*" >> "%s"\\nexec "%s" "$@"\\n' \\
        "$R/openssl.log" "$real_openssl" > "$R/bin/openssl"
    chmod 755 "$R/bin/openssl"
fi
if [ -f "$W/pre.sh" ]; then . "$W/pre.sh"; fi
. "$W/env.sh"
export PATH="$R/bin:$PATH" PV_TEST_LOG="$R/docker.log"
sh "$INSTALLER" "$ARCHIVE" "$PUB" "$R/install" --no-start > "$W/out" 2> "$W/err"
rc=$?
if [ -f "$R/docker.log" ]; then cp "$R/docker.log" "$W/docker.log"; fi
if [ -f "$R/openssl.log" ]; then cp "$R/openssl.log" "$W/openssl.log"; fi
if [ -e "$R/install" ]; then cp -a "$R/install" "$W/install"; fi
exit $rc
"""
_PRE_TARGET = {
    "empty": 'mkdir "$R/install"\n',
    "nonempty": 'mkdir "$R/install" && printf keep > "$R/install/keep"\n',
    "group-writable": 'mkdir "$R/install" && chmod 0775 "$R/install"\n',
    "world-writable": 'mkdir "$R/install" && chmod 0757 "$R/install"\n',
    "symlink": 'mkdir "$R/real" && ln -s "$R/real" "$R/install"\n',
}
IMAGE_ENV = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*_IMAGE(_REPO|_DIGEST)?$")


def _run_installer(kind: str, verifier: str, release: Release, archive: Path,
                   pub: Path | None = None, extra_env: dict[str, str] | None = None,
                   pre_target: str | None = None,
                   ) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
    """Run one installer with --no-start / -NoStart; returns (result, docker log, target)."""
    import shlex
    root = release.root
    log, target = root / "docker.log", root / "install"
    if kind == "sh":
        assert POSIX is not None
        (root / "docker-stub").write_text(_SH_STUB.format(log="/dev/null", **_STUB_NAMES),
                                          encoding="utf-8", newline="\n")
        exports = {"PV_AIRGAP_VERIFIER": verifier, **(extra_env or {})}
        (root / "env.sh").write_text(
            "".join(f"export {k}={shlex.quote(v)}\n" for k, v in exports.items()),
            encoding="utf-8", newline="\n")
        if pre_target:
            (root / "pre.sh").write_text(_PRE_TARGET[pre_target], encoding="utf-8",
                                         newline="\n")
        (root / "posix-run.sh").write_text(_POSIX_DRIVER, encoding="utf-8", newline="\n")
        argv = [*POSIX, "sh", _lx(root / "posix-run.sh"), _lx(root),
                _lx(DEPLOY / "install_airgap.sh"), _lx(archive), _lx(pub or release.pub_pem)]
        done = subprocess.run(argv, check=False, capture_output=True, text=True,  # nosec B603
                              timeout=600)
        out = (root / "out").read_text(encoding="utf-8") if (root / "out").exists() else ""
        err = (root / "err").read_text(encoding="utf-8") if (root / "err").exists() else ""
        return subprocess.CompletedProcess(argv, done.returncode, out, err + done.stderr), \
            log, target
    assert PWSH
    bin_dir, log = _fake_bin(root)
    if pre_target:
        target.mkdir()
        if pre_target == "nonempty":
            (target / "keep").write_text("keep")
    # a developer shell may carry image variables; only the test decides which reach it
    env = {k: v for k, v in os.environ.items()
           if not IMAGE_ENV.match(k) and not k.startswith(("FAKE_", "PV_AIRGAP_"))}
    env.update(extra_env or {})
    env["PATH"] = str(bin_dir) + os.pathsep + env["PATH"]
    argv = [PWSH, "-NoProfile", "-NonInteractive", "-File",
            str(DEPLOY / "install_airgap.ps1"), "-Archive", str(archive),
            "-ReleasePublicKey", str(pub or release.pub_pem), "-InstallDir", str(target),
            "-Verifier", verifier, "-Python", sys.executable, "-NoStart"]
    result = subprocess.run(argv, check=False, capture_output=True, text=True,  # nosec B603
                            env=env, timeout=300)
    return result, log, target


# Every installer x every signature mode; none is optional on a host with WSL + pwsh.
INSTALLERS = [
    pytest.param("sh", "cryptography", id="sh-cryptography", marks=pytest.mark.skipif(
        "cryptography" not in POSIX_TOOLS, reason="no Linux python3 with cryptography")),
    pytest.param("sh", "openssl", id="sh-openssl", marks=pytest.mark.skipif(
        "openssl" not in POSIX_TOOLS, reason="no Linux openssl")),
    pytest.param("ps1", "python", id="ps1-python", marks=needs_pwsh),
    pytest.param("ps1", "openssl", id="ps1-openssl", marks=pytest.mark.skipif(
        not (PWSH and OPENSSL) or os.name != "nt", reason="no pwsh/openssl on Windows")),
]
SIGNATURE_BANNER = {("sh", "cryptography"): "signature OK (cryptography)",
                    ("sh", "openssl"): "signature OK (openssl pkeyutl)",
                    ("ps1", "python"): "signature OK (python)",
                    ("ps1", "openssl"): "signature OK (openssl)"}


def _assert_untouched(kind: str, target: Path, pre_target: str | None = None) -> None:
    """Nothing of this run survives: no tree, no staging, no install dir it created."""
    if pre_target is None:
        assert not target.exists(), sorted(p.name for p in target.iterdir())
    elif pre_target == "empty":
        assert target.is_dir() and list(target.iterdir()) == []
    else:
        assert sorted(p.name for p in target.iterdir()) == ["keep"]
        assert (target / "keep").read_text() == "keep"


@pytest.mark.parametrize(("kind", "verifier"), INSTALLERS)
def test_installer_accepts_a_valid_bundle_without_running_archive_scripts(
        kind: str, verifier: str, tmp_path: Path) -> None:
    release = Release(tmp_path)
    result, log, target = _run_installer(kind, verifier, release, release.sealed_archive())
    assert result.returncode == 0, result.stdout + result.stderr
    assert SIGNATURE_BANNER[(kind, verifier)] in result.stdout, result.stdout
    for phase in ("before extraction", "after extraction", "promoted the verified bundle"):
        assert phase in result.stdout, phase
    assert result.stdout.index("after extraction") < result.stdout.index("promoted")
    assert not release.marker.exists(), "an archive-supplied script was executed"
    calls = log.read_text(encoding="utf-8").splitlines()
    assert calls[0].startswith("load -i"), calls  # first docker call: after promotion
    assert any("config --images" in call for call in calls)
    assert sorted(p.name for p in target.iterdir()) == [TOP], "staging was left behind"
    assert (target / TOP / ".env").is_file()
    if kind == "sh":   # the Linux signature mode that was asked for is the one that ran
        openssl_log = release.root / "openssl.log"
        if verifier == "openssl":
            calls = openssl_log.read_text(encoding="utf-8").splitlines()
            assert len(calls) == 1 and calls[0].startswith("pkeyutl -verify -pubin -inkey ")
            assert " -rawin -in " in calls[0] and " -sigfile " in calls[0]
        else:
            assert not openssl_log.exists(), "openssl ran although cryptography was chosen"


@pytest.mark.parametrize(("kind", "verifier"), INSTALLERS)
def test_installer_accepts_an_empty_existing_install_dir(kind: str, verifier: str,
                                                         tmp_path: Path) -> None:
    release = Release(tmp_path)
    result, _, target = _run_installer(kind, verifier, release, release.sealed_archive(),
                                       pre_target="empty")
    assert result.returncode == 0, result.stdout + result.stderr
    assert sorted(p.name for p in target.iterdir()) == [TOP]


@pytest.mark.parametrize(("kind", "verifier"), INSTALLERS)
def test_installer_refuses_a_non_empty_install_dir_and_leaves_it_alone(
        kind: str, verifier: str, tmp_path: Path) -> None:
    release = Release(tmp_path)
    result, log, target = _run_installer(kind, verifier, release, release.sealed_archive(),
                                         pre_target="nonempty")
    output = result.stdout + result.stderr
    assert result.returncode != 0 and "not empty" in output.lower(), output
    assert not log.exists()
    _assert_untouched(kind, target, "nonempty")


@needs_linux
@pytest.mark.parametrize(("pre", "problem"), [
    ("group-writable", "is group- or world-writable (mode 0o775)"),
    ("world-writable", "is group- or world-writable (mode 0o757)"),
    ("symlink", "is not a directory (or is a symlink)"),
])
def test_sh_refuses_an_unsafe_existing_install_dir(pre: str, problem: str,
                                                   tmp_path: Path) -> None:
    """A pre-existing INSTALL_DIR that is a symlink (O_NOFOLLOW) or group/world-writable
    is refused before any staging directory is created inside it."""
    release = Release(tmp_path)
    result, log, target = _run_installer("sh", "auto", release, release.sealed_archive(),
                                         pre_target=pre)
    output = result.stdout + result.stderr
    assert result.returncode == 1, output
    assert "install directory " + problem in output, output
    assert "FAILED (nothing installed)" in output and "promoted" not in result.stdout
    assert not log.exists()
    if pre != "symlink":   # left exactly as it was: empty, no .pv-stage-*
        assert target.is_dir() and list(target.iterdir()) == []


@pytest.mark.parametrize("kind", [pytest.param("sh", marks=needs_linux),
                                  pytest.param("ps1", marks=needs_pwsh)])
@pytest.mark.parametrize(("size", "accepted"), [(4096, True), (4097, False)],
                         ids=["4096-accepted", "4097-refused"])
def test_installer_bounds_the_checksum_sidecar_to_4_kib(kind: str, size: int, accepted: bool,
                                                        tmp_path: Path) -> None:
    """The optional ARCHIVE.sha256 is read with a hard 4 KiB cap before anything is held
    in memory: a correct sidecar of 4096 bytes passes, one byte more is refused."""
    release = Release(tmp_path)
    archive = release.sealed_archive()
    line = f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n".encode()
    Path(f"{archive}.sha256").write_bytes(line + b" " * (size - len(line)))
    result, log, target = _run_installer(kind, "auto", release, archive)
    output = result.stdout + result.stderr
    if accepted:
        assert result.returncode == 0, output
        assert "archive checksum OK" in result.stdout
    else:
        assert result.returncode == 1, output
        assert "archive checksum file is larger than 4 KiB" in output, output
        assert "archive checksum OK" not in output
        assert not log.exists() and not target.exists()


# ------------------------------------------- CRLF bundle text files (T-20 regression)
# build_images.ps1 used to write images.lock.json with Set-Content (CRLF on Windows); the
# old line-oriented POSIX parser then extracted an EMPTY api image. Producer and consumer
# are both fixed; the installers parse JSON with real parsers and normalize .env text.

CRLF_FILES = {
    # pretty-printed exactly like ConvertTo-Json: the shape that failed in 0.5.0-t20.2
    "images.lock.json": json.dumps({"version": BUNDLE_VERSION,
                                    "images": list(TEST_IMAGES.values()),
                                    "services": TEST_IMAGES}, indent=2) + "\n",
    "release.env": f"# pinned\nPV_API_IMAGE_REPO={API_REPO}\nPV_API_IMAGE_DIGEST={API_DIGEST}\n",
    ".env.example": "PV_LOG_LEVEL=INFO\n#PV_API_IMAGE_DIGEST=\n",
}


def _crlf_resealed(release: Release) -> Callable[[Path], None]:
    """CRLF copies of the text files, re-signed with the trusted key.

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


@needs_pwsh
def test_export_dry_run_reports_a_crlf_lock_without_rewriting_it(tmp_path: Path) -> None:
    assert PWSH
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


def _relisted(release: Release, rel: str, data: bytes) -> Callable[[Path], None]:
    """Replace one bundle file and re-sign a manifest that lists its new hash: a release
    the trusted key really signed, so only the installer's own content gates can stop it."""
    def tamper(stage: Path) -> None:
        (stage / rel).write_bytes(data)

        def relist(manifest: dict[str, Any]) -> None:
            for entry in manifest["files"]:
                if entry["path"] == rel:
                    entry["sha256"] = hashlib.sha256(data).hexdigest()
                    entry["bytes"] = len(data)
        _resign(release, relist)(stage)
    return tamper


def _drop_sbom(doc: dict[str, Any]) -> None:
    gone = doc["sbom"]["required"].pop(0)
    doc["files"] = [f for f in doc["files"] if f["path"] != gone]


def _appended(release: Release, *infos: tarfile.TarInfo) -> Path:
    archive = release.sealed_archive()
    with tarfile.open(archive, "a") as tar:
        for info in infos:
            tar.addfile(info)
    return archive


def _tarinfo(name: str, kind: bytes, linkname: str = "") -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type, info.linkname, info.mode = kind, linkname, 0o755
    return info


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
    "symlink": lambda r: _appended(r, _tarinfo(f"{TOP}/scripts/link", tarfile.SYMTYPE,
                                               "/etc/passwd")),
    "hardlink": lambda r: _appended(r, _tarinfo(f"{TOP}/scripts/hard", tarfile.LNKTYPE,
                                                f"{TOP}/release.env")),
    "unlisted_empty_dir": lambda r: _appended(r, _tarinfo(f"{TOP}/extra", tarfile.DIRTYPE)),
    "unlisted_nested_dir": lambda r: _appended(
        r, _tarinfo(f"{TOP}/sbom/nested", tarfile.DIRTYPE),
        _tarinfo(f"{TOP}/sbom/nested/deeper", tarfile.DIRTYPE)),
    "traversal": lambda r: _appended(r, _tarinfo(f"{TOP}/../escape", tarfile.DIRTYPE)),
}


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
    assert "promoted" not in result.stdout
    _assert_untouched(kind, target)


@pytest.mark.parametrize(("kind", "verifier"), INSTALLERS)
def test_installer_rejects_an_untrusted_signer(kind: str, verifier: str, tmp_path: Path) -> None:
    release = Release(tmp_path)
    other = _pem(Ed25519PrivateKey.generate(), tmp_path / "other.pub.pem", public=True)
    result, log, target = _run_installer(kind, verifier, release, release.sealed_archive(),
                                         pub=other)
    assert result.returncode != 0
    assert "INVALID" in result.stderr + result.stdout
    assert not log.exists() and not release.marker.exists()
    _assert_untouched(kind, target)


@pytest.mark.parametrize(("kind", "verifier"), INSTALLERS)
def test_installer_refuses_a_trusted_key_that_is_not_ed25519(kind: str, verifier: str,
                                                            tmp_path: Path) -> None:
    from cryptography.hazmat.primitives.asymmetric import ec
    release = Release(tmp_path)
    ec_pub = tmp_path / "ec.pub.pem"
    ec_pub.write_bytes(ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    result, log, target = _run_installer(kind, verifier, release, release.sealed_archive(),
                                         pub=ec_pub)
    assert result.returncode != 0
    assert "not Ed25519" in result.stdout + result.stderr
    assert not log.exists()
    _assert_untouched(kind, target)


@pytest.mark.parametrize("installer", ["install_airgap.sh", "install_airgap.ps1"])
def test_installers_never_run_archive_supplied_code_before_verification(installer: str) -> None:
    text = (DEPLOY / installer).read_text(encoding="utf-8").split("\n#>\n", 1)[-1]  # ps1 help
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert "airgap_bundle.py" not in code, "the archive's own verifier must never be trusted"
    # every extraction step comes after the signature check and before the first use
    extracts = [m.start() for m in re.finditer(
        r"def phase2_extract\(|\[IO\.FileMode\]::CreateNew", code)]
    assert len(extracts) == 1, "extraction step not found"
    first_use = min(code.index(tok) for tok in ("docker\", \"load", "docker load",
                                               "init_secrets.py") if tok in code)
    assert "signature OK" in code[:extracts[0]]
    assert extracts[0] < code.rindex("after extraction") < first_use


# ------------------------------------------- install_airgap.sh: one verifier, one owner


def _sh_parts() -> tuple[str, str]:
    """(shell shim, embedded Python verifier) of install_airgap.sh."""
    head, rest = SH_TEXT.split("exec python3 -I -c '\n", 1)
    python, tail = rest.rsplit("\n' \"$@\"\n", 1)
    return head + tail, python


def _sh_namespace() -> dict[str, Any]:
    """Definitions of the embedded verifier (main is not run: __name__ is not __main__)."""
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp) / "pv_install_airgap_embedded.py"
        source.write_text(_sh_parts()[1], encoding="utf-8")
        return vars(_load_module("pv_install_airgap_under_test", source))


def test_sh_installer_is_a_thin_shim_over_one_embedded_verifier() -> None:
    shim, python = _sh_parts()
    shell = "\n".join(line for line in shim.splitlines() if not line.lstrip().startswith("#"))
    # the shim: python3 present -> exec; nothing else
    assert shell.count("exec python3 -I -c") == 0 and SH_TEXT.count("exec python3 -I -c '") == 1
    for gone in ("trap", "jq", "awk", "sed ", "tar ", "openssl", "sha256sum", "mktemp",
                 "/dev/fd", "rm -rf", "mv ", "mkdir"):
        assert gone not in shell, gone
    assert "command -v python3" in shell
    # a single-quoted shell word: one quote would end it
    assert "'" not in python
    # no hand-rolled JSON: no jq, no line/regex parsing of JSON files
    for gone in ("jq", "awk", "lock_images", "JQ_CYCLONEDX", '.split(",")'):
        assert gone not in python, gone
    assert python.count("json.loads(") == 1 and "object_pairs_hook=_no_duplicate_keys" in python
    # OpenSSL only verifies the signature, in one pkeyutl subprocess
    assert python.count('"pkeyutl", "-verify", "-pubin"') == 1
    assert python.count("subprocess.run(") == 3   # pkeyutl, docker run helper, image inspect
    assert '"-rawin"' in python and '"-sigfile"' in python


def test_sh_verifier_opens_the_archive_once_and_streams_it() -> None:
    _, python = _sh_parts()
    assert python.count("open(archive") == 1 and 'open(archive, "rb")' in python
    calls = re.findall(r"tarfile\.open\([^)]*\)", python)
    assert calls == ['tarfile.open(fileobj=fh, mode="r|", tarinfo=BoundedTarInfo)'], calls
    assert python.count("tar = open_tar_stream(fh)") == 2   # verify pass, extract pass
    assert "getmembers" not in python
    assert "fh.seek(0)" in python.split("def phase2_extract(", 1)[1].split("\ndef ", 1)[0]
    phase1 = python.split("def phase1(", 1)[1].split("\ndef ", 1)[0]
    assert "MANIFEST_MAX" in phase1 and "SIG_BYTES" in phase1
    assert "MANIFEST_MAX = 16 << 20" in python and "SIG_BYTES = 64" in python
    assert "SIDECAR_MAX = 4096" in python and "EXT_HEADER_MAX = 64 << 10" in python
    assert "MAX_ARCHIVE_MEMBERS = 10000" in python


def test_sh_verifier_runs_the_six_phases_in_order_with_one_cleanup_owner() -> None:
    _, python = _sh_parts()
    main = python.split("\ndef main(", 1)[1]
    steps = ['open(archive, "rb")', "phase1(fh", "phase2_prepare(state)",
             "phase2_extract(fh", "phase3(state", "phase4(state", "phase5(bundle",
             'state["completed"] = True', "finally:", "cleanup(state)"]
    positions = [main.index(step) for step in steps]
    assert positions == sorted(positions), steps
    assert len(re.findall(r"^\s+cleanup\(state\)$", python, re.MULTILINE)) == 1   # main's finally
    assert python.count("shutil.rmtree(") == 2           # both inside cleanup()
    cleanup = python.split("def cleanup(", 1)[1].split("\ndef ", 1)[0]
    assert 'if state["promoted"]:\n        shutil.rmtree(state["final"]' in cleanup
    assert 'elif state["stage"] is not None:\n        shutil.rmtree(state["stage"]' in cleanup
    assert 'os.rmdir(state["target"])' in cleanup and 'if state["created_target"]:' in cleanup
    # phase 2 writes only below the private staging directory inside the target
    prepare = python.split("def phase2_prepare(", 1)[1].split("\ndef ", 1)[0]
    assert '".pv-stage-" + secrets.token_hex(8)' in prepare and "0o700" in prepare
    # phase 4: renameat2(RENAME_NOREPLACE), "promoted" set before the staging rmdir
    phase4 = python.split("def phase4(", 1)[1].split("\ndef ", 1)[0]
    assert phase4.index('state["promoted"] = True') < phase4.index('os.rmdir(state["stage"])')
    assert "RENAME_NOREPLACE) == 0" in python and "AT_FDCWD, RENAME_NOREPLACE = -100, 1" in python
    for code in ("EEXIST", "EINVAL", "ENOSYS"):
        assert f"errno.{code}" in phase4
    # signals end through SystemExit(128 + n), so finally still runs; every state
    # transition and the whole cleanup run with SIGHUP/SIGINT/SIGTERM blocked
    assert "raise SystemExit(128 + signum)" in python
    assert "signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)" in python
    assert "signal.pthread_sigmask(signal.SIG_SETMASK, previous)" in python
    assert prepare.count("with block_signals():") == 2   # created_target, stage
    assert phase4.index("with block_signals():") < phase4.index("renameat2_noreplace(") \
        < phase4.index('state["promoted"] = True') < phase4.index('state["stage"] = None')
    assert ("with block_signals():   # a signal can never interrupt the rollback itself\n"
            "            cleanup(state)") in main
    assert '("SIGHUP", "SIGINT", "SIGTERM")' in python


_ADVERSARIAL_JSON: dict[str, tuple[bytes, bool]] = {   # raw -> accepted by strict_json
    "plain": (b'{"a": [1, "x"]}', True),
    "duplicate-key": (b'{"images": ["a"], "images": ["b"]}', False),
    "nested-duplicate-key": (b'{"x": {"k": 1, "k": 2}}', False),
    "trailing-garbage": (b'{"a": 1}\n{', False),
    "second-document": (b'{"a": 1} {"a": 1}', False),
    "trailing-bracket": (b'{"a": 1} ]', False),
    "nan": (b'{"a": NaN}', False),
    "bom": (b'\xef\xbb\xbf{"a": 1}', False),
    "utf16-le-bom": (b"\xff\xfe" + '{"a": 1}'.encode("utf-16-le"), False),
    "utf16-be-bom": (b"\xfe\xff" + '{"a": 1}'.encode("utf-16-be"), False),
    "infinity": (b'{"a": -Infinity}', False),
    "not-utf8": (b'{"a": "\xff"}', False),
}


@pytest.mark.parametrize("case", sorted(_ADVERSARIAL_JSON))
def test_sh_strict_json_accepts_exactly_one_strict_document(case: str) -> None:
    raw, ok = _ADVERSARIAL_JSON[case]
    strict_json = _sh_namespace()["strict_json"]
    try:
        strict_json(raw)
        accepted = True
    except ValueError:
        accepted = False
    assert accepted is ok


DIGEST_A = TEST_IMAGES["api"]
DIGEST_B = TEST_IMAGES["postgres"]
SIGNED = [DIGEST_A, DIGEST_B]
OTHER_DIGEST = "c" * 64   # valid format, not in the signed release
# images.lock.json variants -> the installers' refusal (None: accepted). All are signed.
_LOCKS: dict[str, tuple[bytes, str | None]] = {
    "pretty": (json.dumps({"images": SIGNED, "services": TEST_IMAGES}, indent=2).encode(),
               None),
    "crlf": (json.dumps({"images": SIGNED, "services": TEST_IMAGES}, indent=2)
             .replace("\n", "\r\n").encode(), None),
    "only-in-services": (json.dumps({"images": [DIGEST_A], "services": TEST_IMAGES,
                                     "decoy": [DIGEST_B]}).encode(),
                         "images.lock.json does not pin exactly the signed images"),
    "nested-images": (json.dumps({"x": {"images": SIGNED}, "images": [DIGEST_A],
                                  "services": TEST_IMAGES}).encode(),
                      "images.lock.json does not pin exactly the signed images"),
    "duplicate-images-key": ((f'{{"images": ["{DIGEST_A}"], "images": ["{DIGEST_A}", '
                              f'"{DIGEST_B}"], "services": {json.dumps(TEST_IMAGES)}}}')
                             .encode(), "images.lock.json is not strict JSON"),
    "embedded-newline": (json.dumps({"images": [DIGEST_A, DIGEST_B + "\n"],
                                     "services": TEST_IMAGES}).encode(),
                         "images.lock.json does not pin exactly the signed images"),
    "trailing-garbage": (json.dumps({"images": SIGNED, "services": TEST_IMAGES}).encode()
                         + b"\n{", "images.lock.json is not strict JSON"),
    "duplicate-entry": (json.dumps({"images": [*SIGNED, DIGEST_A],
                                    "services": TEST_IMAGES}).encode(),
                        "images.lock.json does not pin exactly the signed images"),
    "no-images-key": (json.dumps({"services": TEST_IMAGES}).encode(),
                      "images.lock.json does not pin exactly the signed images"),
    "images-not-array": (json.dumps({"images": DIGEST_A, "services": TEST_IMAGES}).encode(),
                         "images.lock.json does not pin exactly the signed images"),
    "nested-array": (json.dumps({"images": [SIGNED], "services": TEST_IMAGES}).encode(),
                     "images.lock.json does not pin exactly the signed images"),
    "not-an-object": (json.dumps(SIGNED).encode(), "images.lock.json is not a JSON object"),
    "api-unsigned": (json.dumps({"images": SIGNED, "services": {
        **TEST_IMAGES, "api": f"{API_REPO}@sha256:{OTHER_DIGEST}"}}).encode(),
        "api image is not a signed release image"),
    "api-missing": (json.dumps({"images": SIGNED, "services": {"postgres": DIGEST_B}})
                    .encode(), "api image not found in images.lock.json"),
    "api-empty": (json.dumps({"images": SIGNED, "services": {**TEST_IMAGES, "api": ""}})
                  .encode(), "api image not found in images.lock.json"),
    "api-not-string": (json.dumps({"images": SIGNED, "services": {**TEST_IMAGES, "api": 5}})
                       .encode(), "api image not found in images.lock.json"),
}


@pytest.mark.parametrize("case", sorted(_LOCKS))
def test_sh_lock_check_is_scoped_to_the_top_level_images_and_api(case: str) -> None:
    raw, refusal = _LOCKS[case]
    problem, api = _sh_namespace()["lock_problem"](raw, SIGNED)
    if refusal is None:
        assert problem is None and api == DIGEST_A
    else:
        assert problem is not None and problem.startswith(refusal), problem
        assert api is None


@pytest.mark.parametrize("case", sorted(c for c, (_, r) in _LOCKS.items() if r))
@pytest.mark.parametrize(("kind", "verifier"), INSTALLERS)
def test_installer_refuses_a_signed_lock_that_is_not_exactly_the_signed_set(
        kind: str, verifier: str, case: str, tmp_path: Path) -> None:
    """Signed adversarial images.lock.json: refused in staging, before promotion and
    before any docker call (also `docker run` never sees an unsigned api image)."""
    raw, refusal = _LOCKS[case]
    assert refusal
    release = Release(tmp_path)
    archive = release.sealed_archive(_relisted(release, "images.lock.json", raw))
    result, log, target = _run_installer(kind, verifier, release, archive)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "before extraction" in output and refusal in output, output
    assert "promoted" not in output and not log.exists()
    _assert_untouched(kind, target)


# ------------------------------------- signed image set vs. ambient Compose overrides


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
    _assert_untouched(kind, target)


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
    _assert_untouched(kind, target)


@pytest.mark.parametrize("fail_at", ["load", "config"])
@pytest.mark.parametrize(("kind", "verifier"), INSTALLERS)
def test_installer_removes_only_the_promoted_tree_when_a_docker_step_fails(
        kind: str, verifier: str, fail_at: str, tmp_path: Path) -> None:
    """After promotion the one cleanup owner deletes INSTALL_DIR/<top> - and an
    INSTALL_DIR this run created - nothing else."""
    release = Release(tmp_path)
    result, log, target = _run_installer(kind, verifier, release, release.sealed_archive(),
                                         extra_env={"FAKE_DOCKER_FAIL": fail_at},
                                         pre_target="empty")
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "promoted the verified bundle" in output   # it got past promotion
    assert log.is_file()                              # ...and on to docker
    assert "promoted tree removed" in output
    _assert_untouched(kind, target, "empty")         # the pre-existing dir is kept, empty
    assert not release.marker.exists()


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


def _signed_with_sbom_bytes(release: Release, data: bytes,
                            signer: Release | None = None) -> Path:
    """A bundle whose (bad) API SBOM IS listed, hashed and signed - by the trusted key, or
    by `signer`: seal would refuse it, so only the installers' own gate can stop it."""
    return release.sealed_archive(_relisted(signer or release, API_SBOM, data))


# Signed SBOMs every installer must refuse inside staging (before promotion).
INSTALLER_BAD_SBOMS: dict[str, bytes] = {
    **{name: json.dumps(BAD_SBOMS[name]).encode()
       for name in ("unknown-specVersion", "numeric-component", "version-boolean",
                    "metadata-missing", "component-bad-type")},
    **{name: json.dumps(_sbom_with(*NEWER_TYPE_SBOMS[name])).encode()
       for name in ("1.4-cryptographic-asset", "1.5-cryptographic-asset")},
    "two-documents": CYCLONEDX + b"\n" + CYCLONEDX,
    "trailing-garbage": CYCLONEDX + b"\n{",
    "trailing-bracket": CYCLONEDX + b" ]",
    "duplicate-key": b'{"bomFormat": "SPDX", ' + CYCLONEDX[1:],
}


@pytest.mark.parametrize("bad", sorted(INSTALLER_BAD_SBOMS))
@pytest.mark.parametrize(("kind", "verifier"), INSTALLERS)
def test_installer_rejects_signed_sboms_in_staging_before_promotion(
        kind: str, verifier: str, bad: str, tmp_path: Path) -> None:
    release = Release(tmp_path)
    archive = _signed_with_sbom_bytes(release, INSTALLER_BAD_SBOMS[bad])
    result, log, target = _run_installer(kind, verifier, release, archive)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "signature OK" in output and "before extraction" in output, output
    assert "not CycloneDX JSON" in output, output    # Phase 3, inside staging...
    assert "promoted" not in output                  # ...never promoted
    assert not log.exists(), "docker was invoked for a bundle with an invalid SBOM"
    _assert_untouched(kind, target)


@pytest.mark.parametrize("spec", sorted(CDX_TYPES))
@pytest.mark.parametrize(("kind", "verifier"), INSTALLERS)
def test_installer_accepts_every_cyclonedx_spec_version_with_its_types(
        kind: str, verifier: str, spec: str, tmp_path: Path) -> None:
    release = Release(tmp_path)
    doc = {**CYCLONEDX_DOC, "specVersion": spec,
           "components": [{"type": t, "name": t} for t in CDX_TYPES[spec]]}
    result, _, target = _run_installer(kind, verifier, release,
                                       _signed_with_sbom_bytes(release, json.dumps(doc).encode()))
    assert result.returncode == 0, result.stdout + result.stderr
    assert (target / TOP / API_SBOM).read_bytes() == json.dumps(doc).encode()


@needs_pwsh
def test_ps1_installer_never_parses_an_sbom_before_the_signature_holds(tmp_path: Path) -> None:
    """An invalid SBOM in a bundle signed by an UNTRUSTED key is refused for its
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


def test_cyclonedx_rules_are_identical_in_exporter_and_installers() -> None:
    helper = HELPER.read_text(encoding="utf-8")
    types = ["application", "framework", "library", "container", "platform",
             "operating-system", "device", "device-driver", "firmware", "file",
             "machine-learning-model", "data", "cryptographic-asset"]
    for text in (SH_TEXT, PS1_TEXT, helper):
        for token in [*types, "1.4", "1.5", "1.6", "1.7"]:
            assert f'"{token}"' in text, token
    helper_ns = _load_module("airgap_bundle_rules_under_test", HELPER)
    embedded = _sh_namespace()
    assert {k: list(v) for k, v in helper_ns.CYCLONEDX_COMPONENT_TYPES.items()} == CDX_TYPES
    assert {k: list(v) for k, v in embedded["COMPONENT_TYPES"].items()} == CDX_TYPES
    for name, doc in BAD_SBOMS.items():
        assert embedded["cyclonedx_problem"](json.dumps(doc).encode()), name
        assert helper_ns.cyclonedx_doc_problem(doc), name
    for case, (spec, ctype) in NEWER_TYPE_SBOMS.items():
        doc = _sbom_with(spec, ctype)
        assert "invalid type" in (helper_ns.cyclonedx_doc_problem(doc) or ""), case
        assert "invalid type" in (embedded["cyclonedx_problem"](json.dumps(doc)) or ""), case
    assert embedded["cyclonedx_problem"](json.dumps(_sbom_with("1.7", "data"))) is None
    # .ps1 carries the same table: 1.4 never lists a 1.5/1.6 type
    types14 = re.search(r"\$CdxTypes14 = @\(([^)]*)\)", PS1_TEXT)
    assert types14 and sorted(re.findall(r'"([a-z-]+)"', types14.group(1))) == \
        sorted(CDX_TYPES_14)
    assert '$CdxTypes16 = $CdxTypes15 + @("cryptographic-asset")' in PS1_TEXT


def _cdx_text(version: str = "1", metadata: str = "{}") -> str:
    return (f'{{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": {version}, '
            f'"metadata": {metadata}, "components": [{{"type": "library", "name": "pkg"}}]}}')


# raw SBOM bytes -> accepted by every CycloneDX validator (RFC 8259 + Int64 version)
_CDX_ENCODINGS: dict[str, tuple[bytes, bool]] = {
    "valid": (_cdx_text().encode(), True),
    "version-int64-max": (_cdx_text("9223372036854775807").encode(), True),
    "version-2pow63": (_cdx_text(str(2**63)).encode(), False),
    "version-float": (_cdx_text("1.0").encode(), False),
    "version-exponent": (_cdx_text("1e0").encode(), False),
    "version-true": (_cdx_text("true").encode(), False),
    "nan": (_cdx_text(metadata='{"score": NaN}').encode(), False),
    "infinity": (_cdx_text(metadata='{"score": Infinity}').encode(), False),
    "minus-infinity": (_cdx_text(metadata='{"score": -Infinity}').encode(), False),
    "utf8-bom": (b"\xef\xbb\xbf" + _cdx_text().encode(), False),
    "utf16-le-bom": (b"\xff\xfe" + _cdx_text().encode("utf-16-le"), False),
    "utf16-be-bom": (b"\xfe\xff" + _cdx_text().encode("utf-16-be"), False),
    "utf16-le-no-bom": (_cdx_text().encode("utf-16-le"), False),
}


@needs_pwsh
def test_cyclonedx_validators_agree_on_rfc8259_edge_cases(tmp_path: Path) -> None:
    """airgap_bundle.py (exporter), install_airgap.sh and install_airgap.ps1 accept and
    reject exactly the same bytes: no BOM, UTF-8 only, no NaN/Infinity, and an integer
    version in 1..Int64.MaxValue."""
    helper_ns = _load_module("airgap_bundle_rfc8259_under_test", HELPER)
    embedded = _sh_namespace()
    files = []
    for case, (raw, _) in sorted(_CDX_ENCODINGS.items()):
        path = tmp_path / f"{case}.json"
        path.write_bytes(raw)
        files.append(str(path))
    body = _ps1_functions("Assert-NoDuplicateKey", "Read-StrictJson", "Get-JsonProperty",
                          "Get-CycloneDxProblem") + r"""
foreach ($f in $args) {
    $problem = Get-CycloneDxProblem ([IO.File]::ReadAllBytes($f))
    "$([IO.Path]::GetFileNameWithoutExtension($f))=$(if ($problem) { 'REJECTED' } else { 'ACCEPTED' })"
}
"""
    result = _pwsh_script(tmp_path, body, *files)
    ps1 = dict(line.split("=", 1) for line in result.stdout.split() if "=" in line)
    for case, (raw, ok) in sorted(_CDX_ENCODINGS.items()):
        verdicts = {
            "airgap_bundle.py": helper_ns.cyclonedx_problem(tmp_path / f"{case}.json") is None,
            "install_airgap.sh": embedded["cyclonedx_problem"](raw) is None,
            "install_airgap.ps1": ps1.get(case) == "ACCEPTED",
        }
        assert case in ps1, result.stdout + result.stderr
        assert verdicts == dict.fromkeys(verdicts, ok), (case, verdicts)


def _load_module(name: str, path: Path) -> Any:
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ------------------------------- install_airgap.sh phases driven in-process on Linux
# The embedded verifier is loaded from install_airgap.sh and its real main() is run on a
# real bundle; one phase is wrapped to observe it or to inject the concurrent event.

_INPROC = """import errno, json, os, shutil, signal, sys, tempfile
installer, archive, pub, mode, alt = sys.argv[1:6]
text = open(installer, encoding="utf-8").read()
quote = chr(39)
code = text.split("exec python3 -I -c " + quote + "\\n", 1)[1]
code = code.rsplit("\\n" + quote + " \\"$@\\"\\n", 1)[0]
ns = {"__name__": "pv_install_airgap_under_test"}
exec(compile(code, installer, "exec"), ns)
work = tempfile.mkdtemp(prefix="pv-inproc-", dir="/tmp" if mode != "drvfs" else alt)
target = os.path.join(work, "install")
seen = {}
real_phase3 = ns["phase3"]

def phase3(state, top, *args):
    st = os.stat(state["stage"])
    seen["stage_mode"] = oct(st.st_mode & 0o777)
    seen["stage_parent_is_target"] = os.path.dirname(state["stage"]) == state["target"]
    seen["stage_name"] = os.path.basename(state["stage"])
    seen["same_device"] = st.st_dev == os.stat(state["target"]).st_dev
    seen["target_during_phase3"] = sorted(os.listdir(state["target"]))
    api = real_phase3(state, top, *args)
    if mode == "race":
        os.mkdir(os.path.join(state["target"], top))
        with open(os.path.join(state["target"], top, "theirs"), "w") as out:
            out.write("theirs")
    if mode == "sigterm":
        os.kill(os.getpid(), signal.SIGTERM)
    return api

ns["phase3"] = phase3
if mode == "einval":
    ns["renameat2_noreplace"] = lambda src, dst: errno.EINVAL
if mode == "sigrename":
    real_rename, real_phase4, real_on_signal = (
        ns["renameat2_noreplace"], ns["phase4"], ns["_on_signal"])
    states = []

    def phase4(state, top):
        states.append(state)
        return real_phase4(state, top)

    def renameat2_noreplace(src, dst):
        err = real_rename(src, dst)
        seen["renamed"] = err
        os.kill(os.getpid(), signal.SIGTERM)   # lands right after the real rename
        return err

    def on_signal(signum, frame):   # what cleanup will see when the signal is handled
        st = states[0]
        seen["at_signal"] = {"promoted": st["promoted"], "stage": st["stage"],
                             "final_exists": bool(st["final"]) and os.path.isdir(st["final"])}
        return real_on_signal(signum, frame)

    ns["phase4"], ns["renameat2_noreplace"], ns["_on_signal"] = (
        phase4, renameat2_noreplace, on_signal)
if mode == "ok":
    ns["phase5"] = lambda bundle, *a: seen.__setitem__(
        "target_in_phase5", sorted(os.listdir(os.path.dirname(bundle))))
try:
    rc = ns["main"]([archive, pub, target, "--no-start"])
except SystemExit as exc:
    rc = exc.code
report = {"rc": rc, "seen": seen, "target": None, "theirs": None}
if os.path.isdir(target):
    report["target"] = sorted(os.listdir(target))
    top_dir = os.path.join(target, "petrovault-airgap-9.9.9-test")
    if os.path.isdir(top_dir):
        report["top"] = sorted(os.listdir(top_dir))
        theirs = os.path.join(top_dir, "theirs")
        if os.path.isfile(theirs):
            report["theirs"] = open(theirs).read()
print("REPORT " + json.dumps(report), flush=True)
shutil.rmtree(work, ignore_errors=True)
"""


def _inproc(tmp_path: Path, mode: str) -> tuple[dict[str, Any], str]:
    assert POSIX is not None
    release = Release(tmp_path)
    archive = release.sealed_archive()
    script = tmp_path / "inproc.py"
    script.write_text(_INPROC, encoding="utf-8", newline="\n")
    alt = tmp_path / "drvfs"
    alt.mkdir()
    result = subprocess.run(  # nosec B603 - fixed argv, no shell
        [*POSIX, "python3", "-I", _lx(script), _lx(DEPLOY / "install_airgap.sh"),
         _lx(archive), _lx(release.pub_pem), mode, _lx(alt)],
        check=False, capture_output=True, text=True, timeout=300)
    lines = [x for x in result.stdout.splitlines() if x.startswith("REPORT ")]
    assert result.returncode == 0 and lines, result.stdout + result.stderr
    return json.loads(lines[-1][len("REPORT "):]), result.stdout + result.stderr


@needs_linux
def test_sh_stages_privately_inside_the_target_and_promotes_atomically(tmp_path: Path) -> None:
    report, output = _inproc(tmp_path, "ok")
    assert report["rc"] == 0, output
    seen = report["seen"]
    assert seen["stage_mode"] == "0o700"
    assert seen["stage_parent_is_target"] and seen["same_device"]
    assert re.fullmatch(r"\.pv-stage-[0-9a-f]{16}", seen["stage_name"])
    assert seen["target_during_phase3"] == [seen["stage_name"]]   # nothing else in TARGET
    assert seen["target_in_phase5"] == [TOP]                      # staging already removed
    assert report["target"] == [TOP]


@needs_linux
def test_sh_promotion_never_replaces_or_nests_into_a_concurrently_created_top(
        tmp_path: Path) -> None:
    """Another process creates INSTALL_DIR/<top> between verification and promotion:
    renameat2(RENAME_NOREPLACE) fails with EEXIST; its tree is left exactly as it was and
    only this run's staging directory is removed."""
    report, output = _inproc(tmp_path, "race")
    assert report["rc"] == 1, output
    assert "already exists" in output and "left untouched" in output, output
    assert report["target"] == [TOP], "staging was left behind"
    assert report["top"] == ["theirs"] and report["theirs"] == "theirs", "bundle was nested"


@needs_linux
def test_sh_promotion_fails_closed_without_rename_noreplace(tmp_path: Path) -> None:
    report, output = _inproc(tmp_path, "einval")
    assert report["rc"] == 1
    assert "atomic no-replace rename" in output and "EINVAL" in output, output
    assert "install_airgap.ps1" in output and "ext4/xfs" in output
    assert report["target"] is None, "the install directory this run created survived"


@pytest.mark.skipif(os.name != "nt" or POSIX is None, reason="needs a Windows drive in WSL")
def test_sh_promotion_on_a_windows_drive_fails_closed_for_real(tmp_path: Path) -> None:
    """A real Windows drive under /mnt/c (9p/drvfs) fails closed with nothing left behind:
    without drvfs metadata every directory reports mode 0777, so the install-directory
    permission check refuses it; with metadata, renameat2 does (EINVAL)."""
    report, output = _inproc(tmp_path, "drvfs")
    assert report["rc"] == 1
    assert ("atomic no-replace rename" in output and "EINVAL" in output) or \
        "install directory is group- or world-writable (mode 0o777)" in output, output
    assert report["target"] is None


@needs_linux
def test_sh_signal_runs_the_single_cleanup_and_exits_128_plus_signal(tmp_path: Path) -> None:
    report, output = _inproc(tmp_path, "sigterm")
    assert report["rc"] == 143, output
    assert "FAILED (nothing installed)" in output
    assert report["target"] is None, "staging or the created install dir survived SIGTERM"


@needs_linux
def test_sh_signal_right_after_rename_is_deferred_until_promotion_is_recorded(
        tmp_path: Path) -> None:
    """SIGTERM arrives the instant renameat2 has moved the bundle into place. It is held
    (pthread_sigmask) until promoted=True and stage=None are recorded, so the single
    cleanup deletes the promoted bundle instead of leaving it behind as if installed."""
    report, output = _inproc(tmp_path, "sigrename")
    assert report["rc"] == 143, output
    seen = report["seen"]
    assert seen["renamed"] == 0, output
    assert seen["at_signal"] == {"promoted": True, "stage": None, "final_exists": True}
    assert "removed incomplete install" in output and "FAILED (promoted tree removed)" in output
    assert report["target"] is None, "the promoted bundle (or the install dir) survived"


# ------------------------------------------------- install_airgap.ps1 static/function


def test_installer_contract_is_documented_in_spec_readme_and_runbook() -> None:
    spec = (ROOT / "docs" / "SPEC.md").read_text(encoding="utf-8")
    row6 = next(line for line in spec.splitlines() if line.startswith("| 6 | Air-gap trust"))
    row7 = next(line for line in spec.splitlines() if line.startswith("| 7 | SBOMs are"))
    runbook = (DEPLOY / "AIRGAP_INSTALL.md").read_text(encoding="utf-8")
    readme = (DEPLOY / "README.md").read_text(encoding="utf-8")
    for text in (row6, runbook, readme):
        for needle in (".pv-stage-", "renameat2", "RENAME_NOREPLACE", "FileShare.None",
                       "openssl pkeyutl" if text is not readme else "pkeyutl"):
            assert needle in text, needle
    for text in (row6, row7, runbook, readme):
        for gone in ("`jq` filter", "jq` (preferred)", "/dev/fd", "fd 3", "EXIT` trap",
                     "GNU tar", "OpenSSL path"):
            assert gone not in text, gone
    for needle in ("python3", "ext4", "install_airgap.ps1"):
        assert needle in runbook, needle
    assert "EINVAL" in row6 and "ENOSYS" in row6 and "16 MiB" in row6


def _ps1_code() -> str:
    return "\n".join(line for line in PS1_TEXT.split("#>", 1)[1].splitlines()
                     if not line.lstrip().startswith("#"))


def test_ps1_installer_verifies_and_extracts_from_one_locked_stream() -> None:
    code = _ps1_code()
    assert "ExtractToDirectory" not in code and "TarFile]::" not in code
    assert "OpenRead($Archive" not in code and "Get-FileHash" not in code
    opener = code.index("[IO.FileStream]::new($ArchivePath")
    assert "[IO.FileShare]::None" in code[opener:opener + 200]
    after = code[opener:]
    assert not re.search(r"\$Archive(Path)?\b", after.split("\n", 1)[1]), "archive reopened"
    assert after.count("TarReader]::new($ArchiveStream, $true)") == 2   # verify, then extract
    assert after.count("$ArchiveStream.Seek(0") == 2                     # checksum, extract
    assert "ConvertFrom-Json" not in code, "lenient JSON parsing is back"


def test_ps1_installer_runs_the_six_phases_in_order_with_one_cleanup_owner() -> None:
    code = _ps1_code()
    steps = ["[IO.FileStream]::new($ArchivePath", "Confirm-Signature $KeyDer",
             'Join-Path $InstallDir (".pv-stage-"', "New-PrivateDirectory $script:Stage",
             "[IO.FileMode]::CreateNew", "Get-ChildItem -Recurse -Force -LiteralPath $script:Stage",
             "Get-CycloneDxProblem $Parsed[$rel]", "Get-VerifiedApiImage $Parsed",
             "Move-StagedBundle $StagedTop $Bundle", "$script:Promoted = $true",
             "[IO.Directory]::Delete($script:Stage, $false)", "docker load",
             "docker run", "config --images", "$script:Completed = $true"]
    positions = [code.index(step) for step in steps]
    assert positions == sorted(positions), steps
    # the first pass buffers only the manifest and signature, each with a hard cap
    first_pass = code.split("TarReader]::new($ArchiveStream, $true)")[1]
    assert first_pass.count("$data.CopyTo($buffer)") == 1
    assert "$ManifestMaxBytes = 16MB" in code and "$SigBytesExact = 64" in code
    final = code.split("} finally {")[-1]
    for needle in ("if ($script:Promoted)", "Remove-Item -Recurse -Force -LiteralPath $script:FinalDest",
                   "Remove-Item -Recurse -Force -LiteralPath $script:Stage",
                   "if ($script:CreatedInstallDir)", "[IO.Directory]::Delete($InstallDir, $false)"):
        assert needle in final, needle
    assert code.count("Remove-Item -Recurse -Force -LiteralPath $script:") == 3   # all in finally
    assert "\\z'" in code.split("$DigestRef = ", 1)[1].split("\n", 1)[0]


def _ps1_functions(*names: str) -> str:
    """Source of named functions of install_airgap.ps1, plus the constants they use."""
    out = [PS1_TEXT[PS1_TEXT.index("$ManifestName = "):PS1_TEXT.index("# Cleanup state")]]
    for name in names:
        start = PS1_TEXT.index(f"function {name}(")
        end = PS1_TEXT.index("\n}\n", start) + 3
        out.append(PS1_TEXT[start:end])
    return "$ErrorActionPreference = 'Stop'\n" + "\n".join(out)


def _pwsh_script(tmp_path: Path, body: str, *args: str) -> subprocess.CompletedProcess[str]:
    assert PWSH
    script = tmp_path / "t.ps1"
    script.write_text(body, encoding="utf-8")
    return subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-File",  # nosec B603
                           str(script), *args], check=False, capture_output=True,
                          text=True, timeout=120)


@needs_pwsh
@pytest.mark.parametrize("existing", ["populated", "empty"])
def test_ps1_promotion_never_replaces_or_nests_into_an_existing_top(existing: str,
                                                                    tmp_path: Path) -> None:
    body = _ps1_functions("Move-StagedBundle") + r"""
$src = Join-Path $args[0] "stage\top"; $dst = Join-Path $args[0] "top"
[void][IO.Directory]::CreateDirectory($src); Set-Content -LiteralPath (Join-Path $src "ours") "ours"
[void][IO.Directory]::CreateDirectory($dst)
if ($args[1] -eq "populated") { Set-Content -LiteralPath (Join-Path $dst "theirs") "theirs" }
try { Move-StagedBundle $src $dst; "MOVED" } catch { "ERROR: $($_.Exception.Message)" }
"""
    result = _pwsh_script(tmp_path, body, str(tmp_path), existing)
    assert "already exists" in result.stdout and "left untouched" in result.stdout, \
        result.stdout + result.stderr
    theirs = sorted(p.name for p in (tmp_path / "top").iterdir())
    assert theirs == (["theirs"] if existing == "populated" else []), "bundle was nested"
    assert (tmp_path / "stage" / "top" / "ours").is_file()   # finally deletes staging


@needs_pwsh
def test_ps1_promotion_moves_onto_an_absent_top(tmp_path: Path) -> None:
    body = _ps1_functions("Move-StagedBundle") + r"""
$src = Join-Path $args[0] "stage\top"
[void][IO.Directory]::CreateDirectory($src); Set-Content -LiteralPath (Join-Path $src "ours") "ours"
Move-StagedBundle $src (Join-Path $args[0] "top"); "MOVED"
"""
    result = _pwsh_script(tmp_path, body, str(tmp_path))
    assert "MOVED" in result.stdout, result.stdout + result.stderr
    assert (tmp_path / "top" / "ours").is_file() and not (tmp_path / "stage" / "top").exists()


@needs_pwsh
def test_ps1_staging_directory_is_private(tmp_path: Path) -> None:
    body = _ps1_functions("New-PrivateDirectory") + r"""
$dir = Join-Path $args[0] ".pv-stage-test"
New-PrivateDirectory $dir
$acl = Get-Acl -LiteralPath $dir
"PROTECTED=$($acl.AreAccessRulesProtected)"
foreach ($r in $acl.Access) { "RULE=$($r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value)" }
"ME=$([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)"
"""
    result = _pwsh_script(tmp_path, body, str(tmp_path))
    lines = result.stdout.split()
    assert "PROTECTED=True" in lines, result.stdout + result.stderr
    me = next(x for x in lines if x.startswith("ME="))[3:]
    rules = {x[5:] for x in lines if x.startswith("RULE=")}
    assert rules == {me, "S-1-5-18", "S-1-5-32-544"}, rules


@needs_pwsh
@pytest.mark.parametrize("case", sorted(_ADVERSARIAL_JSON))
def test_ps1_strict_json_matches_the_sh_verifier(case: str, tmp_path: Path) -> None:
    raw, ok = _ADVERSARIAL_JSON[case]
    (tmp_path / "doc.json").write_bytes(raw)
    body = _ps1_functions("Assert-NoDuplicateKey", "Read-StrictJson") + r"""
$Kind = [Text.Json.JsonValueKind]
try { $d = Read-StrictJson ([IO.File]::ReadAllBytes($args[0])); $d.Dispose(); "ACCEPTED" }
catch { "REJECTED" }
"""
    result = _pwsh_script(tmp_path, body, str(tmp_path / "doc.json"))
    assert result.stdout.strip() == ("ACCEPTED" if ok else "REJECTED"), \
        result.stdout + result.stderr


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


# Build-host sealing and standalone SBOM checks parse with strict_json_bytes(): the same
# UTF-8/no-BOM/no-duplicate-key/no-NaN RFC 8259 rules as both offline installers.
def _strict_json_violations(doc: dict[str, Any]) -> dict[str, bytes]:
    valid = json.dumps(doc).encode()
    first_key = next(iter(doc))
    return {
        "utf8-bom": b"\xef\xbb\xbf" + valid,
        "duplicate-key": b"{" + json.dumps(first_key).encode() + b": "
                         + json.dumps(doc[first_key]).encode() + b", " + valid[1:],
        "nan": valid[:-1] + b', "x": NaN}',
    }


@pytest.mark.parametrize("case", ["utf8-bom", "duplicate-key", "nan"])
def test_seal_parses_the_image_lock_strictly(case: str, tmp_path: Path) -> None:
    release = Release(tmp_path)
    stage = release.stage()
    lock = json.loads((stage / "images.lock.json").read_bytes())
    (stage / "images.lock.json").write_bytes(_strict_json_violations(lock)[case])
    result = _helper("seal", "--bundle", stage, "--key", release.key_pem,
                     "--version", BUNDLE_VERSION, "--sbom-tool", "test")
    assert result.returncode != 0
    assert "images.lock.json is not strict JSON" in result.stderr
    assert "refusing to sign" in result.stderr
    assert not (stage / "release-manifest.json").exists()
    assert not (stage / "release-manifest.json.sig").exists()


def test_seal_refuses_an_image_lock_without_an_image_list(tmp_path: Path) -> None:
    release = Release(tmp_path)
    stage = release.stage()
    for lock in ([], {"images": "petrovault/api"}, {"images": [1]}, {"services": {}}):
        (stage / "images.lock.json").write_text(json.dumps(lock), encoding="utf-8")
        result = _helper("seal", "--bundle", stage, "--key", release.key_pem,
                         "--version", BUNDLE_VERSION, "--sbom-tool", "test")
        assert result.returncode != 0 and "no list of image strings" in result.stderr, lock
        assert not (stage / "release-manifest.json.sig").exists()


@pytest.mark.parametrize("case", ["utf8-bom", "duplicate-key", "nan"])
def test_wheel_sbom_check_parses_the_sbom_strictly(case: str, tmp_path: Path) -> None:
    wheels = tmp_path / "wheels"
    wheels.mkdir()
    _wheel(wheels, "alpha-pkg", "1.0")
    doc = {**CYCLONEDX_DOC, "components": [
        {"type": "library", "name": "alpha_pkg", "version": "1.0"}]}
    sbom = tmp_path / "sbom.json"
    sbom.write_bytes(json.dumps(doc).encode())
    assert _helper("wheel-sbom-check", "--dir", wheels, "--sbom", sbom).returncode == 0
    sbom.write_bytes(_strict_json_violations(doc)[case])
    result = _helper("wheel-sbom-check", "--dir", wheels, "--sbom", sbom)
    assert result.returncode != 0
    assert "wheelhouse SBOM is not strict JSON" in result.stderr


def test_sbom_check_applies_the_release_gate_to_standalone_sboms(tmp_path: Path) -> None:
    good = tmp_path / "sbom_api.json"
    good.write_bytes(CYCLONEDX)
    result = _helper("sbom-check", "--sbom", good)
    assert result.returncode == 0 and "SBOM OK: sbom_api.json" in result.stdout
    bad: dict[str, bytes] = {
        **_strict_json_violations(CYCLONEDX_DOC),
        "spdx": b'{"spdxVersion": "SPDX-2.3"}',
        "type-newer-than-spec": json.dumps(
            {**CYCLONEDX_DOC, "specVersion": "1.4", "components": [
                {"type": "cryptographic-asset", "name": "rsa"}]}).encode(),
        "spec-1.3": json.dumps({**CYCLONEDX_DOC, "specVersion": "1.3"}).encode(),
        "trailing-document": CYCLONEDX + b"\n{}",
    }
    for case, data in bad.items():
        path = tmp_path / f"sbom_{case}.json"
        path.write_bytes(data)
        result = _helper("sbom-check", "--sbom", good, path)   # one bad file fails the set
        assert result.returncode != 0, case
        assert f"sbom_{case}.json" in result.stderr and "SBOM gate FAILED" in result.stderr


def test_sbom_check_refuses_an_empty_sbom_unless_allowed(tmp_path: Path) -> None:
    empty = tmp_path / "sbom_empty.json"
    empty.write_text(json.dumps({**CYCLONEDX_DOC, "components": []}), encoding="utf-8")
    result = _helper("sbom-check", "--sbom", empty)
    assert result.returncode != 0 and "lists no components" in result.stderr
    assert _helper("sbom-check", "--sbom", empty, "--allow-empty").returncode == 0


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


@needs_pwsh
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
@pytest.mark.parametrize(("extra", "messages"), [
    (["--set", "migrations.rollbackHook.enabled=true"], ("rollbackHook.image.digest",)),
    # schema (pattern) failure: older Helm names the field dotted, newer Helm (as on the
    # GitHub runners) reports it as a JSON Pointer
    (["--set", "migrations.rollbackHook.enabled=true",
      "--set", "migrations.rollbackHook.image.digest=latest"],
     ("rollbackHook.image.digest", "/migrations/rollbackHook/image/digest")),
    (["--set", "migration.rollbackHook.enabled=true"], ("migration",)),
    (["--set", "migrations.rollbackHook.enabeld=true"], ("enabeld",)),
], ids=["no-digest", "tag-digest", "singular-key-typo", "field-typo"])
def test_helm_rollback_hook_misconfiguration_fails_closed(extra: list[str],
                                                          messages: tuple[str, ...]) -> None:
    result = _helm("template", "pv", "{chart}", "-f", "{ci}", *extra)
    assert result.returncode != 0
    assert any(message in result.stderr for message in messages), result.stderr
