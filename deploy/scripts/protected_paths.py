"""Protected-path guard for CI (CLAUDE.md invariant 6, Goldwyer benchmark raw data).

    python deploy/scripts/protected_paths.py --base <ref> [--head <ref>] [--allow-artifacts]

Fails (exit 1) when:

* any file under ``field_packs/goldwyer_benchmark/raw/`` (or its ``MANIFEST.sha256``)
  was added, modified, deleted or renamed between the merge base of ``--base`` and
  ``--head``: the raw benchmark pack is immutable, there is no approval path;
* the raw tree on disk does not match ``MANIFEST.sha256`` exactly (same file set, same
  SHA-256), independent of any diff;
* any file under ``papers/artifacts/`` changed, unless ``--allow-artifacts`` is given
  (CI passes it only for a pull request labelled ``protected-paths-approved``).

Standard library only; runs ``git`` with fixed argument vectors (no shell).
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess  # nosec B404 - fixed git argv, no shell
import sys
from pathlib import Path

RAW = "field_packs/goldwyer_benchmark/raw"
RAW_MANIFEST = "field_packs/goldwyer_benchmark/MANIFEST.sha256"
ARTIFACTS = "papers/artifacts"


def _git(root: Path, *args: str) -> str:
    git = shutil.which("git")
    if git is None:
        raise SystemExit("git not found")
    result = subprocess.run(  # nosec B603 - fixed argv, no shell
        [git, "-C", str(root), *args], check=False, capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit(f"git {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout


def changes(root: Path, base: str, head: str, *paths: str) -> list[str]:
    """``<status>\\t<path>`` lines for every change to ``paths`` since merge-base(base, head)."""
    merge_base = _git(root, "merge-base", base, head).strip()
    out = _git(root, "diff", "--no-renames", "--name-status", merge_base, head, "--", *paths)
    return [line for line in out.splitlines() if line.strip()]


def raw_integrity_problems(root: Path) -> list[str]:
    """The raw tree must equal ``MANIFEST.sha256`` (``<sha256>  raw/<path>`` per line)."""
    manifest = root / RAW_MANIFEST
    if not manifest.is_file():
        return [f"missing {RAW_MANIFEST}"]
    expected: dict[str, str] = {}
    problems: list[str] = []
    for number, line in enumerate(manifest.read_text("utf-8").splitlines(), 1):
        if not line.strip():
            continue
        digest, sep, rel = line.partition("  ")
        if not sep or len(digest) != 64 or not rel.startswith("raw/") or rel in expected:
            problems.append(f"{RAW_MANIFEST}:{number}: malformed or duplicate entry")
            continue
        expected[rel] = digest
    raw_dir = root / RAW
    present = {p.relative_to(raw_dir.parent).as_posix(): p
               for p in raw_dir.rglob("*") if p.is_file() or p.is_symlink()}
    for rel, path in sorted(present.items()):
        if path.is_symlink():
            problems.append(f"symlink in raw pack: {rel}")
        elif rel not in expected:
            problems.append(f"unlisted raw file: {rel}")
        elif hashlib.sha256(path.read_bytes()).hexdigest() != expected[rel]:
            problems.append(f"raw file hash mismatch: {rel}")
    problems += [f"raw file missing: {rel}" for rel in sorted(expected) if rel not in present]
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--base", required=True, help="base ref or commit")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--allow-artifacts", action="store_true",
                        help="papers/artifacts/ changes were approved (PR label)")
    args = parser.parse_args(argv)
    problems = raw_integrity_problems(args.root)
    problems += [f"raw benchmark pack mutated: {c}"
                 for c in changes(args.root, args.base, args.head, RAW, RAW_MANIFEST)]
    artifact_changes = changes(args.root, args.base, args.head, ARTIFACTS)
    if args.allow_artifacts:
        for change in artifact_changes:
            print(f"approved papers/artifacts change: {change}")
    else:
        problems += [f"unapproved papers/artifacts change: {c}" for c in artifact_changes]
    if problems:
        print("\n".join(problems), file=sys.stderr)
        print(f"protected-path guard FAILED ({len(problems)} problem(s))", file=sys.stderr)
        return 1
    print("protected-path guard OK: raw pack matches MANIFEST.sha256; no unapproved changes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
