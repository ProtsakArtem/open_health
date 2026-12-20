#!/usr/bin/env bash
# Review by default. Applying an exact reviewed commit starts CI, never a release.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
test "$(gh api user --jq .login)" = ProtsakArtem
test "$(git branch --show-current)" = codex/sideload
test -z "$(git status --porcelain)"
test "$(git remote get-url upstream)" = https://github.com/Th0rgal/open_health.git
test "$(git remote get-url origin)" = https://github.com/ProtsakArtem/open_health.git
git fetch --no-tags upstream main
git fetch --no-tags origin codex/sideload
test "$(git rev-parse HEAD)" = "$(git rev-parse origin/codex/sideload)"
next=$(git rev-parse upstream/main)
if git merge-base --is-ancestor "$next" HEAD; then
  echo "Current at $next"
  exit 0
fi
git log --oneline HEAD.."$next"
git diff --stat HEAD..."$next"
git merge-tree --write-tree HEAD "$next"
if [[ "${1:-}" != --apply || "${2:-}" != "$next" ]]; then
  echo "Inspect git diff HEAD...$next, including workflows. To build: bash tools/sideload/update.sh --apply $next"
  exit 0
fi
git merge --no-ff --no-edit "$next"
git push origin HEAD:codex/sideload
