"""Static gates over the deployment assets (docs/SPEC.md 6.0, 6.4.2 "Image Pinning").

These run with the backend suite so CI fails on a mutable image tag, a `build:` key in
the production Compose file, a container that could run as root or with a writable root
filesystem, an unhashed lock entry, or drift between the Compose and Helm copies of the
PostgreSQL bootstrap files.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "deploy"
DIGEST_REF = re.compile(r"^[a-z0-9][a-z0-9._/-]*(:[0-9]+)?[a-z0-9._/-]*@sha256:[0-9a-f]{64}$")
INTERP_DEFAULT = re.compile(r"^\$\{(?P<var>[A-Z0-9_]+):-(?P<default>[^}]+)\}$")
INTERP_REQUIRED = re.compile(r"^\$\{(?P<var>[A-Z0-9_]+):\?[^}]*\}$")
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


@pytest.mark.parametrize("name", sorted(SERVICES))
def test_prod_images_are_digest_pinned(name: str) -> None:
    image = SERVICES[name]["image"]
    default = INTERP_DEFAULT.match(image)
    if default:
        assert DIGEST_REF.match(default["default"]), image
    else:  # first-party: must be supplied (deploy/.env), never defaulted to a tag
        assert INTERP_REQUIRED.match(image), image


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
        match = INTERP_DEFAULT.match(SERVICES[service]["image"])
        assert match
        repo, digest = match["default"].split("@")
        image = values[key]["image"]
        assert image["digest"] == digest
        assert repo.split(":")[0] == image["repository"]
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
