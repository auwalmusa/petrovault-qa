#!/usr/bin/env bash
# Prints `base=<sha>` (for $GITHUB_OUTPUT): the merge base the CI diff gates
# (git diff --check, protected-path guard) compare HEAD against.
#
#   pull_request        -> merge-base(PR base SHA, HEAD)
#   push to main        -> the previous tip (github.event.before), else HEAD~1
#   push to any branch  -> merge-base(origin/main, HEAD)
#
# Inputs come from the environment (never interpolated into the script):
# EVENT_NAME, PR_BASE_SHA, PUSH_BEFORE, GIT_REF. Requires a full-history checkout.
set -euo pipefail

zero=0000000000000000000000000000000000000000
is_commit() { [ -n "${1:-}" ] && git cat-file -e "$1^{commit}" 2>/dev/null; }

if [ "${EVENT_NAME:-}" = "pull_request" ]; then
  candidate="${PR_BASE_SHA:-}"
elif [ "${GIT_REF:-}" = "refs/heads/main" ]; then
  if [ "${PUSH_BEFORE:-$zero}" != "$zero" ] && is_commit "${PUSH_BEFORE:-}"; then
    candidate="$PUSH_BEFORE"
  else
    candidate="$(git rev-parse --verify --quiet HEAD~1 || git rev-parse HEAD)"
  fi
else
  candidate="origin/main"
fi

if ! is_commit "$candidate"; then
  echo "diff base '$candidate' is not a commit in this checkout" >&2
  exit 1
fi
base="$(git merge-base "$candidate" HEAD)" || {
  echo "no merge base between '$candidate' and HEAD" >&2
  exit 1
}
echo "base=$base"
