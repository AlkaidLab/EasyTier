#!/usr/bin/env bash
set -euo pipefail

# Build the strict macOS C ABI from the same fork revision and source tree as the
# Windows and Android producers. Keep the profile that the Moonlight Qt client CI
# used when it still built this runtime in-tree, so the shipped library is the one
# its route lifecycle test already exercised.
workspace=${1:?Specify the build workspace}
arch=${2:?Specify arm64 or x86_64}
case "$arch" in
  arm64) target=aarch64-apple-darwin ;;
  x86_64) target=x86_64-apple-darwin ;;
  *) echo "Unsupported macOS architecture: $arch" >&2; exit 1 ;;
esac
if [[ -e $workspace ]]; then
  echo "Choose a new workspace. Path already exists at $workspace" >&2
  exit 1
fi
mkdir -p "$workspace"
workspace=$(cd "$workspace" && pwd -P)
# Helper files sit next to this script both in the repository and in the
# extracted source archive. The parent directory only matters as the producer
# root that the repository layout keeps above strict-easytier/.
script_dir=$(cd "$(dirname "$0")" && pwd -P)
producer=$(cd "$script_dir/.." && pwd -P)

# protoc runs on the host, so pin it by host architecture rather than target.
case "$(uname -m)" in
  arm64)
    protoc_asset=osx-aarch_64
    protoc_sha256='a7b51b2113862690fa52c62f8891a6037bafb9db88d4f9924c486de9d9bb89d5'
    ;;
  x86_64)
    protoc_asset=osx-x86_64
    protoc_sha256='f9caa5b4d0b537acffb0ffd7d53225511a5574ef903fca550ea9e7600987f13b'
    ;;
  *) echo "Unsupported macOS host architecture: $(uname -m)" >&2; exit 1 ;;
esac
protoc_zip="$workspace/protoc-32.1.zip"
curl --fail --silent --show-error --location --retry 3 --output "$protoc_zip" \
  "https://github.com/protocolbuffers/protobuf/releases/download/v32.1/protoc-32.1-$protoc_asset.zip"
if [[ $(shasum -a 256 "$protoc_zip" | cut -d' ' -f1) != "$protoc_sha256" ]]; then
  echo 'SHA-256 verification failed for protoc 32.1' >&2
  exit 1
fi
protoc="$workspace/protoc"
unzip -q "$protoc_zip" -d "$protoc"
chmod +x "$protoc/bin/protoc"

source="$workspace/source"
source_tree=$(pwsh -NoProfile -File "$script_dir/prepare-source.ps1" \
  -Destination "$source" -Target "macos-$arch" | tail -n 1)
if [[ ! $source_tree =~ ^[0-9a-f]{40}$ ]]; then
  echo "prepare-source.ps1 did not report the source tree: $source_tree" >&2
  exit 1
fi

target_dir="$workspace/target"
cargo_home=${CARGO_HOME:-$HOME/.cargo}
rustup_home=${RUSTUP_HOME:-$HOME/.rustup}
tmp_dir=${TMPDIR:-/tmp}
tmp_dir=${tmp_dir%/}
# Put specific directories last, matching the Windows producer.
remaps=(
  "$HOME=/build/home"
  "$cargo_home=/build/cargo"
  "$rustup_home=/build/rustup"
  "$producer=/build/producer"
  "$workspace=/build/workspace"
  "$source=/build/source"
  "$tmp_dir=/build/temp"
)
rustflags=()
native_flags=()
for mapping in "${remaps[@]}"; do
  rustflags+=("--remap-path-prefix=$mapping")
  native_flags+=("-ffile-prefix-map=$mapping")
done
export CARGO_TARGET_DIR="$target_dir"
export CARGO_NET_GIT_FETCH_WITH_CLI=true
# Keep host proc-macro dylibs loadable by dyld while building the target.
# The upstream release profile strips their symbol tables too. The final
# library is stripped below instead.
export CARGO_PROFILE_RELEASE_STRIP=none
export CARGO_PROFILE_RELEASE_LTO=thin
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
# 11.0 is the floor for Apple Silicon and below the client's LSMinimumSystemVersion.
export MACOSX_DEPLOYMENT_TARGET=11.0
export PROTOC="$protoc/bin/protoc"
export PROTOC_INCLUDE="$protoc/include"
export CARGO_ENCODED_RUSTFLAGS=$(IFS=$'\037'; echo "${rustflags[*]}")
export CFLAGS="${native_flags[*]}"
export CXXFLAGS="${native_flags[*]}"
unset LDFLAGS

rustup target add --toolchain 1.95.0 "$target"
(
  cd "$source"
  cargo +1.95.0 build --locked --release --target "$target" \
    -p easytier-ffi --no-default-features --features c-abi
)
built="$target_dir/$target/release/libeasytier_ffi.dylib"
if [[ ! -s $built ]]; then
  echo "cargo did not produce $built" >&2
  exit 1
fi

staged="$workspace/libeasytier_ffi.dylib"
cp "$built" "$staged"
# Keep the exported C ABI and drop the local symbols together with the Mach-O
# debug map, which records the path of every linked object file and rlib.
strip -x "$staged"
install_name_tool -id @rpath/libeasytier_ffi.dylib "$staged"
# Changing the load commands invalidates the linker's ad-hoc signature.
codesign --force --sign - "$staged"
codesign --verify "$staged"

if [[ $(otool -D "$staged" | tail -n +2 | tr -d '[:space:]') != '@rpath/libeasytier_ffi.dylib' ]]; then
  echo 'Unexpected EasyTier install name' >&2
  exit 1
fi
# The library must load on a Mac without the runner's Homebrew installation.
if otool -L "$staged" | tail -n +3 | grep -Evq '^[[:space:]]+(/usr/lib/|/System/Library/)'; then
  echo 'Unexpected EasyTier runtime dependency' >&2
  otool -L "$staged" >&2
  exit 1
fi
lipo "$staged" -verify_arch "$arch"

# The official toolchain's prebuilt compiler_builtins embeds the Rust project's
# own dist-machine paths below the runner's home directory, and no flag remaps
# an rlib that was already compiled. Check the build paths this producer
# controls instead of the whole home directory.
leaked=0
for mapping in "${remaps[@]:1}"; do
  prefix="${mapping%%=*}/"
  if LC_ALL=C grep -a -F -q -- "$prefix" "$staged"; then
    echo "The shared macOS EasyTier library exposes a build path under $prefix" >&2
    escaped=$(printf '%s' "$prefix" | sed 's/[.[\*^$()+?{}|]/\\&/g')
    LC_ALL=C grep -a -o -E "[[:print:]]{0,60}${escaped}[[:print:]]{0,80}" "$staged" | sort -u | head -n 20 >&2 || true
    leaked=1
  fi
done
if [[ $leaked -ne 0 ]]; then
  exit 1
fi

# Every entry of the manual C ABI that the c-abi feature exports.
expected_exports=(
  parse_config run_network_instance retain_network_instance delete_network_instance
  list_instance collect_network_infos set_tun_fd call_json_rpc
  start_config_server_client stop_config_server_client is_config_server_client_connected
  get_error_msg free_string
)
exports=$(nm -gU "$staged" | awk '{print $NF}')
for symbol in "${expected_exports[@]}"; do
  if ! grep -qx "_$symbol" <<<"$exports"; then
    echo "The shared macOS EasyTier library does not export $symbol" >&2
    exit 1
  fi
done

bundle="$workspace/macos-$arch"
mkdir -p "$bundle"
cp "$staged" "$bundle/libeasytier_ffi.dylib"
cp "$source/LICENSE" "$bundle/EasyTier-LICENSE.txt"
cp "$script_dir/GPL-3.0.txt" "$bundle/"
bundle_zip="$workspace/strict-easytier-macos-$arch.zip"
(cd "$bundle" && zip -q -X "$bundle_zip" libeasytier_ffi.dylib EasyTier-LICENSE.txt GPL-3.0.txt)
unzip -tq "$bundle_zip"

# Both architectures share one source tree and one build script, so only the
# arm64 job archives the corresponding source.
assets=("$bundle_zip")
if [[ $arch == arm64 ]]; then
  source_zip="$workspace/strict-easytier-macos-source.zip"
  source_timestamp=$(git -C "$source" show -s --format=%cI HEAD)
  archive_args=(
    archive --format=zip --prefix=easytier-strict/ "--mtime=$source_timestamp" "--output=$source_zip"
    "--add-file=$script_dir/build-macos.sh"
    "--add-file=$script_dir/prepare-source.ps1"
    "--add-file=$source/.git/source-origin.json"
    "--add-file=$script_dir/macos.patch"
    "--add-file=$script_dir/GPL-3.0.txt"
    "$source_tree" -- . ':(exclude)easytier/third_party'
  )
  git -C "$source" "${archive_args[@]}"
  assets+=("$source_zip")
fi

echo "$(shasum -a 256 "$staged" | cut -d' ' -f1)  libeasytier_ffi.dylib"
checksums=()
for asset in "${assets[@]}"; do
  checksums+=("$(shasum -a 256 "$asset" | cut -d' ' -f1)  $(basename "$asset")")
done
printf '%s\n' "${checksums[@]}" > "$workspace/SHA256SUMS-macos-$arch"
printf '%s\n' "${checksums[@]}"
