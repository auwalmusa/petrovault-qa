"""Static gates over the deployment assets (docs/SPEC.md 6.0, 6.4.2 "Image Pinning").

These run with the backend suite so CI fails on a mutable image tag, a `build:` key in
the production Compose file, a container that could run as root or with a writable root
filesystem, an unhashed lock entry, or drift between the Compose and Helm copies of the
PostgreSQL bootstrap files.
"""

from __future__ import annotations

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
CYCLONEDX = b'{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}'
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


def _fake_bin(root: Path) -> tuple[Path, Path]:
    """docker stub (logs every call) and a python3 shim on PATH."""
    bin_dir, log = root / "bin", root / "docker.log"
    bin_dir.mkdir()
    images = "\\n".join(TEST_IMAGES.values())
    (bin_dir / "docker").write_text(
        "#!/bin/sh\n"
        f"printf '%s\\n' \"$*\" >> '{_msys(log)}'\n"
        f'case "$*" in *"config --images"*) printf "{images}\\n" ;; esac\n'
        "exit 0\n", encoding="utf-8", newline="\n")
    (bin_dir / "docker.cmd").write_text(
        f"@echo off\r\necho %* >> \"{log}\"\r\n"
        "echo %* | findstr /C:\"config --images\" >nul && (\r\n"
        + "".join(f"  echo {image}\r\n" for image in TEST_IMAGES.values())
        + ")\r\nexit /b 0\r\n", encoding="utf-8")
    (bin_dir / "python3").write_text(
        f"#!/bin/sh\nexec '{_msys(Path(sys.executable))}' \"$@\"\n",
        encoding="utf-8", newline="\n")
    for stub in ("docker", "python3"):
        (bin_dir / stub).chmod(0o755)
    return bin_dir, log


def _run_installer(kind: str, verifier: str, release: Release, archive: Path,
                   pub: Path | None = None) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
    bin_dir, log = _fake_bin(release.root)
    target = release.root / "install"
    env = dict(os.environ)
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
    text = (DEPLOY / installer).read_text(encoding="utf-8")
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert "airgap_bundle.py" not in code, "the archive's own verifier must never be trusted"
    assert not re.search(r"\$(BUNDLE|Bundle)\W+scripts", code.split("docker run")[0]), \
        "no bundle script may be referenced before the post-verification steps"
    verify = code.index("signature OK")
    extract = re.search(r"tar -xf \"?\$ARCHIVE\"? -C|ExtractToDirectory|tar -xf \$Archive", code)
    assert extract, "extraction step not found"
    after = code[extract.start():]
    first_use = min(after.index(tok) for tok in ("docker load", "init_secrets.py", "compose")
                    if tok in after)
    post_check = after.index("after extraction")
    assert verify < extract.start() and post_check < first_use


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
                       "pre-upgrade", "bootstrap_gate"):
            assert needle in text, needle
