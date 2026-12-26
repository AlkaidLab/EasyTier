#!/usr/bin/env bash
set -euo pipefail

tag=${GITHUB_REF_NAME:?}
repository=${GITHUB_REPOSITORY:?}
if [[ ! $tag =~ ^easytier-strict-v1-r[0-9]+$ ]]; then
  echo "Invalid strict runtime tag: $tag" >&2
  exit 1
fi

revision=$(git rev-parse HEAD)
if [[ $(gh api "repos/$repository/commits/$tag" --jq .sha) != "$revision" ]]; then
  echo "The release tag no longer points to the build commit $revision" >&2
  exit 1
fi

cd "${1:?Specify the build artifact directory}"
assets=(strict-easytier-windows-x64.zip strict-easytier-windows-source.zip
        libeasytier_ffi.so strict-easytier-android-source.zip SHA256SUMS
        strict-easytier-macos-arm64.zip strict-easytier-macos-source.zip SHA256SUMS-macos-arm64
        strict-easytier-macos-x86_64.zip SHA256SUMS-macos-x86_64)
for asset in "${assets[@]}"; do
  if [[ ! -s $asset || ! -f $asset ]]; then
    echo "Missing or empty build artifact: $asset" >&2
    exit 1
  fi
done
for archive in strict-easytier-{windows-x64,windows-source,android-source,macos-arm64,macos-source,macos-x86_64}.zip; do
  unzip -tq "$archive"
done
diff -u <(sha256sum libeasytier_ffi.so strict-easytier-android-source.zip) <(tr -d '\r' < SHA256SUMS)
diff -u <(sha256sum strict-easytier-macos-arm64.zip strict-easytier-macos-source.zip) <(tr -d '\r' < SHA256SUMS-macos-arm64)
diff -u <(sha256sum strict-easytier-macos-x86_64.zip) <(tr -d '\r' < SHA256SUMS-macos-x86_64)

fields=databaseId,isDraft,isPrerelease
if ! release=$(gh release view "$tag" --repo "$repository" --json "$fields"); then
  run_url="$GITHUB_SERVER_URL/$repository/actions/runs/$GITHUB_RUN_ID"
  gh release create "$tag" --repo "$repository" --verify-tag --draft --prerelease \
    --target "$revision" --title "$tag" \
    --notes "Windows x64, Android arm64 and macOS arm64/x86_64 runtimes and corresponding source archives. Built from $revision in $run_url."
  release=$(gh release view "$tag" --repo "$repository" --json "$fields")
fi

if jq -e '.isDraft' <<<"$release" >/dev/null; then
  gh release upload "$tag" "${assets[@]}" --repo "$repository" --clobber
elif ! jq -e '.isPrerelease' <<<"$release" >/dev/null; then
  echo "An existing public release for $tag is not a prerelease" >&2
  exit 1
fi

release_id=$(jq -r '.databaseId' <<<"$release")
expected=$(sha256sum "${assets[@]}" | sed 's/^/sha256:/;s/$/  uploaded/' | LC_ALL=C sort)
uploaded=$(gh api "repos/$repository/releases/$release_id" \
  --jq '.assets[] | "\(.digest)  \(.name)  \(.state)"' | LC_ALL=C sort)
diff -u <(echo "$expected") <(echo "$uploaded")

if jq -e '.isDraft' <<<"$release" >/dev/null; then
  gh release edit "$tag" --repo "$repository" --draft=false --prerelease --latest=false
fi
