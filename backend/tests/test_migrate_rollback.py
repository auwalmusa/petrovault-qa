"""Helm ``pre-rollback`` schema downgrade (SPEC 6.5, ``migrate --downgrade-to-head-of``)."""

from __future__ import annotations

import re
import subprocess  # nosec B404 - runs the exact initContainer one-liner from the chart
import sys
from pathlib import Path

import pytest
from sqlalchemy import Engine, text

from backend.app.db import migrate
from backend.app.db.session import create_db_engine

ROOT = Path(__file__).resolve().parents[2]
HEAD = migrate.head_revision()


def _engine(tmp_path: Path, name: str = "r.db") -> tuple[Engine, str]:
    url = f"sqlite:///{(tmp_path / name).as_posix()}"
    return create_db_engine(url), url


def test_head_is_known() -> None:
    assert HEAD and re.match(r"^[0-9A-Za-z_]+$", HEAD)


def test_downgrade_to_target_outcomes(tmp_path: Path) -> None:
    engine, _ = _engine(tmp_path)
    assert HEAD
    assert migrate.downgrade_to_target(engine, HEAD) == "behind"        # empty database
    assert migrate.current_revision(engine) is None                    # never upgrades
    migrate.upgrade(engine)
    assert migrate.downgrade_to_target(engine, HEAD) == "at-target"
    assert migrate.downgrade_to_target(engine, "base") == "downgraded"
    assert migrate.current_revision(engine) is None
    assert migrate.downgrade_to_target(engine, "base") == "at-target"


def test_downgrade_refuses_unknown_revisions(tmp_path: Path) -> None:
    engine, _ = _engine(tmp_path)
    migrate.upgrade(engine)
    with pytest.raises(migrate.RollbackRefused, match="target revision is unknown"):
        migrate.downgrade_to_target(engine, "ffffffffffff")
    with engine.begin() as connection:  # a schema newer than this image knows about
        connection.execute(text("UPDATE alembic_version SET version_num = 'from_the_future'"))
    with pytest.raises(migrate.RollbackRefused, match="database revision is unknown"):
        migrate.downgrade_to_target(engine, str(HEAD))


@pytest.mark.parametrize("content", ["", "base", "../etc", "a b", "x" * 65])
def test_target_head_file_must_name_a_revision(tmp_path: Path, content: str) -> None:
    path = tmp_path / "target-head"
    path.write_text(content, encoding="ascii")
    with pytest.raises(migrate.RollbackRefused):
        migrate.read_target_head(path)


def test_target_head_file_is_stripped(tmp_path: Path) -> None:
    path = tmp_path / "target-head"
    path.write_text(f"{HEAD}\n", encoding="ascii")
    assert migrate.read_target_head(path) == HEAD


def test_cli_downgrade_mode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                            capsys: pytest.CaptureFixture[str]) -> None:
    engine, url = _engine(tmp_path)
    monkeypatch.setenv("DATABASE_URL", url)
    head_file = tmp_path / "target-head"
    head_file.write_text(str(HEAD), encoding="ascii")
    migrate.upgrade(engine)
    assert migrate.main(["--downgrade-to-head-of", str(head_file)]) == 0
    assert "at-target" in capsys.readouterr().out
    head_file.write_text("ffffffffffff", encoding="ascii")
    assert migrate.main(["--downgrade-to-head-of", str(head_file)]) == 2
    assert "REFUSED" in capsys.readouterr().err
    assert migrate.main(["--downgrade-to-head-of", str(tmp_path / "missing")]) == 2
    err = capsys.readouterr().err
    assert "target head unreadable" in err and str(tmp_path) not in err  # no path leakage
    assert migrate.current_revision(engine) == HEAD                       # untouched


def test_cli_downgrade_mode_refuses_a_database_behind_the_target(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]) -> None:
    """An empty (or older) database is `behind`: never upgraded, and the hook FAILS so
    Helm aborts the rollback instead of reporting success."""
    engine, url = _engine(tmp_path)
    monkeypatch.setenv("DATABASE_URL", url)
    head_file = tmp_path / "target-head"
    head_file.write_text(str(HEAD), encoding="ascii")
    assert migrate.main(["--downgrade-to-head-of", str(head_file)]) != 0
    captured = capsys.readouterr()
    assert "REFUSED" in captured.err and "behind the target revision" in captured.err
    assert "rollback hook: behind" not in captured.out      # never reported as success
    assert migrate.current_revision(engine) is None          # never upgrades


def test_chart_target_head_one_liner_writes_this_images_head(tmp_path: Path) -> None:
    """The chart's `target-head` initContainer command, run verbatim."""
    jobs = (ROOT / "deploy" / "helm" / "petrovault-qa" / "templates" / "jobs.yaml"
            ).read_text(encoding="utf-8")
    code = re.search(r'- -c\n\s+- "([^"]+)"\n\s+- /shared/target-head', jobs)
    assert code, "target-head command not found in jobs.yaml"
    out = tmp_path / "target-head"
    subprocess.run([sys.executable, "-c", code.group(1), str(out)],  # nosec B603
                   check=True, cwd=ROOT, timeout=120)
    assert out.read_text(encoding="ascii") == HEAD
