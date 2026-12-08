#!/usr/bin/env bash
set -Eeuo pipefail
: "${GITHUB_REPOSITORY:?set owner/repository}"
: "${GH_TOKEN:?GitHub authentication is required}"
tag="temporary-openclaw-2026.9.4-linux-amd64"
release="$(gh api "repos/$GITHUB_REPOSITORY/releases/tags/$tag")"
test "$(jq -r '.draft' <<<"$release")" = "true"
test "$(jq -r '.published_at' <<<"$release")" = "null"
gh release delete "$tag" --repo "$GITHUB_REPOSITORY" --cleanup-tag -y
if gh api "repos/$GITHUB_REPOSITORY/releases/tags/$tag" >/dev/null 2>&1; then
  echo "release still exists" >&2
  exit 1
fi
test "$(gh api "repos/$GITHUB_REPOSITORY/actions/artifacts" --jq '.total_count')" -eq 0
test "$(gh api "repos/$GITHUB_REPOSITORY/actions/caches" --jq '.total_count')" -eq 0
printf '%s\n' 'PASS: draft release, assets and tag absent; Actions artifacts and caches are zero.'
