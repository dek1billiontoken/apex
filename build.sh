#!/usr/bin/env bash
# APEX cross-platform Rust release builder.
#
# The default mode builds the Rust workspace binary (`apex`) for the current host
# and builds the static frontend under `webui/`.
# `./build.sh --release` builds and packages release archives.
#
# Environment variables:
#   ARTEX_TARGET_OS=linux             One target OS in single-target mode.
#   ARTEX_TARGET_ARCH=amd64           One target arch in single-target mode.
#   ARTEX_TARGETS=linux/amd64,...     Comma-separated targets for multi-target mode.
#   ARTEX_BUILD_VERSION=vX.Y.Z        Version embedded in the archive name.
#   ARTEX_OUTPUT=/path/to/apex        Explicit binary path in single-target mode.
#   ARTEX_OUTPUT_DIR=dist             Directory for default binary paths.
#   ARTEX_PACKAGE=1                   Create a zip archive for each target.
#   ARTEX_PACKAGE_DIR=dist            Directory for release archives.
#   ARTEX_COMPRESS=off                UPX mode: off, auto, or required.
#   ARTEX_UPX_ARGS="--best --lzma"    Arguments passed to UPX.
#   ARTEX_SKIP_FRONTEND=1             Skip rebuilding the frontend static export.
#   ARTEX_SKIP_NPM_CI=1               Skip npm ci while rebuilding the frontend.
#   APEX_CARGO_BINS="apex"            Space-separated Cargo binaries to compile.
set -euo pipefail

cd "$(cd "$(dirname "$0")" && pwd)"

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok() { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage:
  ./build.sh                         Build for the current OS and architecture
  ./build.sh --target linux/amd64    Build one specific target
  ./build.sh --all-bins              Build all APEX workspace binaries in release mode
  ./build.sh --release               Build and package release target(s)

Options:
  --release              Build and generate release zip archive(s)
  --all-bins             Build all Rust workspace binaries (apex, apex-runner, apex-egress-proxy,
                         apex-exec-wrap, apex-mcp-bridge, apex-nmap, apex-archive-check,
                         apex-evidence-verify)
  --target OS/ARCH       Set a single target, e.g. linux/amd64 or windows/amd64
  --upx                  Force UPX compression of the binary
  --no-compress          No UPX; keep standard Cargo release binary
  --help                 Show this help
EOF
}

ALL_WORKSPACE_BINS="apex apex-runner apex-egress-proxy apex-exec-wrap apex-mcp-bridge apex-nmap apex-archive-check apex-evidence-verify"
APEX_CARGO_BINS="${APEX_CARGO_BINS:-apex}"
ARTEX_RELEASE="${ARTEX_RELEASE:-0}"
ARTEX_COMPRESS="${ARTEX_COMPRESS:-off}"
ARTEX_PACKAGE="${ARTEX_PACKAGE:-0}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --release)
      ARTEX_RELEASE=1
      ARTEX_PACKAGE=1
      shift
      ;;
    --all-bins)
      APEX_CARGO_BINS="$ALL_WORKSPACE_BINS"
      shift
      ;;
    --target)
      [ "$#" -ge 2 ] || die "--target requires an OS/ARCH argument"
      target_arg="$2"
      case "$target_arg" in
        */*)
          ARTEX_TARGET_OS="${target_arg%%/*}"
          ARTEX_TARGET_ARCH="${target_arg##*/}"
          ARTEX_TARGETS="$target_arg"
          ;;
        *) die "target must be OS/ARCH, e.g. linux/amd64" ;;
      esac
      shift 2
      ;;
    --no-compress)
      ARTEX_COMPRESS=0
      shift
      ;;
    --upx)
      ARTEX_COMPRESS=required
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *) die "unknown argument: $1 (use --help for usage)" ;;
  esac
done

command -v cargo >/dev/null 2>&1 || die "Cargo/Rust not detected (install via https://rustup.rs/)"

host_os() {
  case "$(uname -s)" in
    Linux*)  echo linux ;;
    Darwin*) echo darwin ;;
    MINGW*|MSYS*|CYGWIN*) echo windows ;;
    *) echo linux ;;
  esac
}

host_arch() {
  case "$(uname -m)" in
    x86_64|amd64)  echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    *) echo amd64 ;;
  esac
}

rust_triple() {
  case "$1/$2" in
    linux/amd64)   echo x86_64-unknown-linux-gnu ;;
    linux/arm64)   echo aarch64-unknown-linux-gnu ;;
    darwin/amd64)  echo x86_64-apple-darwin ;;
    darwin/arm64)  echo aarch64-apple-darwin ;;
    windows/amd64) echo x86_64-pc-windows-gnu ;;
    *) die "unsupported Rust target mapping: $1/$2" ;;
  esac
}

if [ -z "${ARTEX_BUILD_VERSION:-}" ]; then
  if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    ARTEX_BUILD_VERSION="$(git describe --tags --always --dirty)"
  else
    ARTEX_BUILD_VERSION="dev"
  fi
fi
ARTEX_BUILD_VERSION="${ARTEX_BUILD_VERSION#v}"
ARTEX_REVISION="${ARTEX_REVISION:-}"
if [ -z "$ARTEX_REVISION" ] && command -v git >/dev/null 2>&1 \
   && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  ARTEX_REVISION="$(git rev-parse HEAD 2>/dev/null || true)"
fi
ARTEX_OUTPUT_DIR="${ARTEX_OUTPUT_DIR:-dist}"
ARTEX_PACKAGE_DIR="${ARTEX_PACKAGE_DIR:-$ARTEX_OUTPUT_DIR}"
ARTEX_UPX_ARGS="${ARTEX_UPX_ARGS:---best --lzma}"

HOST_OS="$(host_os)"
HOST_ARCH="$(host_arch)"
ARTEX_TARGET_OS="${ARTEX_TARGET_OS:-$HOST_OS}"
ARTEX_TARGET_ARCH="${ARTEX_TARGET_ARCH:-$HOST_ARCH}"
ARTEX_TARGETS="${ARTEX_TARGETS:-${ARTEX_TARGET_OS}/${ARTEX_TARGET_ARCH}}"

if [ "${ARTEX_SKIP_FRONTEND:-0}" = "1" ]; then
  info "Skipping frontend build (ARTEX_SKIP_FRONTEND=1)"
else
  command -v npm >/dev/null 2>&1 || die "npm not detected (building frontend static assets requires Node.js/npm)"
  node_ver="$(node --version 2>/dev/null | sed 's/^v//')"
  node_major="${node_ver%%.*}"; node_rest="${node_ver#*.}"; node_minor="${node_rest%%.*}"
  if [ -z "$node_major" ] || [ "$node_major" -lt 20 ] || { [ "$node_major" -eq 20 ] && [ "${node_minor:-0}" -lt 9 ]; }; then
    die "Node.js >= 20.9 is required to build the frontend (found ${node_ver:-none}); set ARTEX_SKIP_FRONTEND=1 to skip."
  fi
  info "Building frontend static assets"
  if [ "${ARTEX_SKIP_NPM_CI:-0}" != "1" ]; then
    (cd web && npm ci --ignore-scripts)
  fi
  (cd web && npm run build:static)
  info "Syncing frontend assets to webui/"
  rm -rf webui && mkdir -p webui && cp -R web/out/. webui/
fi

compress_binary() {
  binary="$1"
  os="$2"
  case "$ARTEX_COMPRESS" in
    0|off|false|none)
      info "Skipping UPX: $binary"
      return 0
      ;;
    auto|required|true|1) ;;
    *) die "ARTEX_COMPRESS must be off, auto, or required" ;;
  esac

  if ! command -v upx >/dev/null 2>&1; then
    [ "$ARTEX_COMPRESS" = "required" ] && die "ARTEX_COMPRESS=required but upx was not detected"
    warn "upx not detected; keeping uncompressed binary: $binary"
    return 0
  fi

  before=$(wc -c < "$binary" | tr -d ' ')
  upx_args="$ARTEX_UPX_ARGS"
  [ "$os" = "darwin" ] && upx_args="$upx_args --force-macos"
  # shellcheck disable=SC2086
  if ! upx $upx_args -- "$binary"; then
    [ "$ARTEX_COMPRESS" = "required" ] && die "UPX compression failed: $binary"
    warn "UPX does not support this target format; keeping uncompressed binary: $binary"
    return 0
  fi
  after=$(wc -c < "$binary" | tr -d ' ')
  ok "UPX compression done: $binary (${before} -> ${after} bytes)"
}

package_binary() {
  binary="$1"
  os="$2"
  arch="$3"
  package_name="apex-${ARTEX_BUILD_VERSION}-${os}-${arch}"
  package_root="${ARTEX_PACKAGE_DIR}/${package_name}"
  archive="${ARTEX_PACKAGE_DIR}/${package_name}.zip"

  command -v zip >/dev/null 2>&1 || die "packaging requires zip"
  rm -rf "$package_root" "$archive"
  mkdir -p "$package_root"
  cp "$binary" "$package_root/"
  if [ -d webui ]; then cp -R webui "$package_root/"; fi
  if [ "$os" = "windows" ]; then
    cp start.bat "$package_root/"
  else
    cp start.sh "$package_root/"
    chmod +x "$package_root/start.sh"
  fi
  cp -R skills "$package_root/"
  cp -R wordlists "$package_root/"
  rm -rf "$package_root/wordlists/seclists" "$package_root/wordlists/upstream" "$package_root/wordlists/.cache"
  cp config.example.json "$package_root/"
  if [ -f README.md ]; then cp README.md "$package_root/"; fi
  (cd "$ARTEX_PACKAGE_DIR" && zip -q -r -9 "$(basename "$archive")" "$(basename "$package_root")")
  rm -rf "$package_root"
  ok "Release archive: $archive"
}

build_target() {
  target="$1"
  case "$target" in
    */*) ;;
    *) die "invalid target: $target (must be OS/ARCH)" ;;
  esac
  os="${target%%/*}"
  arch="${target##*/}"
  case "$os" in
    linux|darwin|windows) ;;
    *) die "unsupported OS: $os (supported: linux, darwin, windows)" ;;
  esac

  ext=""
  [ "$os" = "windows" ] && ext=".exe"

  cargo_args=(build --release)
  for bin in $APEX_CARGO_BINS; do
    cargo_args+=(--bin "$bin")
  done

  if [ "$os" = "$HOST_OS" ] && [ "$arch" = "$HOST_ARCH" ]; then
    release_dir="target/release"
  else
    triple="$(rust_triple "$os" "$arch")"
    cargo_args+=(--target "$triple")
    release_dir="target/${triple}/release"
  fi

  info "Compiling ${os}/${arch} (${APEX_CARGO_BINS}), version ${ARTEX_BUILD_VERSION}${ARTEX_REVISION:+ (${ARTEX_REVISION:0:12})}"
  APEX_VERSION="${ARTEX_BUILD_VERSION}" \
  APEX_REVISION="${ARTEX_REVISION}" \
  cargo "${cargo_args[@]}"

  for bin in $APEX_CARGO_BINS; do
    src_bin="${release_dir}/${bin}${ext}"
    [ -f "$src_bin" ] || die "expected built binary not found: $src_bin"
    if [ "$bin" = "apex" ] && [ -n "${ARTEX_OUTPUT:-}" ] && [ "$ARTEX_RELEASE" != "1" ]; then
      output="$ARTEX_OUTPUT"
    else
      output="${ARTEX_OUTPUT_DIR}/apex-${os}-${arch}/${bin}${ext}"
    fi
    mkdir -p "$(dirname "$output")"
    cp "$src_bin" "$output"
    chmod +x "$output" || true
    compress_binary "$output" "$os"
    if command -v file >/dev/null 2>&1; then file "$output"; fi
    if [ "$bin" = "apex" ] && [ "$ARTEX_PACKAGE" = "1" ]; then
      package_binary "$output" "$os" "$arch"
    fi
    ok "Build complete: $output"
  done
}

write_checksums() {
  [ "$ARTEX_PACKAGE" = "1" ] || return 0
  checksum_file="$ARTEX_PACKAGE_DIR/SHA256SUMS"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$ARTEX_PACKAGE_DIR" && for archive in *.zip; do sha256sum "$archive"; done > "$(basename "$checksum_file")")
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$ARTEX_PACKAGE_DIR" && for archive in *.zip; do shasum -a 256 "$archive"; done > "$(basename "$checksum_file")")
  else
    warn "Neither sha256sum nor shasum detected; skipping SHA256SUMS"
    return 0
  fi
  ok "Checksum file: $checksum_file"
}

mkdir -p "$ARTEX_OUTPUT_DIR"
if [ "$ARTEX_PACKAGE" = "1" ]; then mkdir -p "$ARTEX_PACKAGE_DIR"; fi

old_ifs="$IFS"
IFS=','
read -r -a targets <<< "$ARTEX_TARGETS"
IFS="$old_ifs"
[ "${#targets[@]}" -gt 0 ] || die "ARTEX_TARGETS must not be empty"
for target in "${targets[@]}"; do
  target="${target//[[:space:]]/}"
  [ -n "$target" ] || continue
  build_target "$target"
done

if [ "$ARTEX_PACKAGE" = "1" ]; then
  write_checksums
  info "Release packages generated in: $ARTEX_PACKAGE_DIR"
fi
