#!/usr/bin/env bash
# Builds the fork's stealth release binary in a docker container and packages
# it the way the workflow does. No build script of this tree runs on the host:
# the tree is mounted read-only into the container, the target directory and
# the cargo home are host directories mounted read-write, and the container is
# capped in cpus and memory on purpose (the host is the owner's desktop). The
# version is computed on the host with version.sh and passed in: a linked
# worktree's .git does not resolve inside the container, and the build does
# not need git beyond the version string.
#
# usage: build-local.sh [--jobs N] [--output DIR]
#
# Environment knobs (defaults fit the owner's desktop):
#   FORK_TARGET_DIR    build tree, default under the XDG cache
#   FORK_CARGO_HOME    cargo registry and cache, default under the XDG cache
#   FORK_BUILDER_IMAGE  builder image, default obscura-fork-builder:local
#   FORK_MEMORY        container memory cap, default 11g
#
# The build runs in the blocking form and takes the caps above: a desktop does
# not fit two of them next to each other.
set -euo pipefail

die() {
    printf 'build-local.sh: %s\n' "$1" >&2
    exit 1
}

usage() {
    printf 'usage: build-local.sh [--jobs N] [--output DIR]\n' >&2
}

jobs=8
output=''
while [ "$#" -gt 0 ]; do
    case "$1" in
    --jobs)
        [ "$#" -ge 2 ] || {
            usage
            exit 2
        }
        jobs=$2
        shift 2
        ;;
    --output)
        [ "$#" -ge 2 ] || {
            usage
            exit 2
        }
        output=$2
        shift 2
        ;;
    -h | --help)
        usage
        exit 0
        ;;
    *)
        die "unknown argument: $1 (run with --help)"
        ;;
    esac
done

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cache_root="${XDG_CACHE_HOME:-$HOME/.cache}/obscura-fork"
target_dir="${FORK_TARGET_DIR:-$cache_root/target}"
cargo_home="${FORK_CARGO_HOME:-$cache_root/cargo}"
image="${FORK_BUILDER_IMAGE:-obscura-fork-builder:local}"
memory="${FORK_MEMORY:-11g}"
[ -n "$output" ] || output="$target_dir/fork-dist"

version="$("$root/scripts/fork/version.sh")"

# The builder image: the official rust image plus the packages upstream's CI
# installs (clang cmake libclang-dev libssl-dev llvm-dev pkg-config) and the
# ones the third-party build scripts additionally need (g++ make perl curl
# ca-certificates git). Built once, then reused; FORK_BUILDER_IMAGE can
# point at an image of your own, which is built under that name when missing.
if ! docker image inspect "$image" >/dev/null 2>&1; then
    prep=obscura-fork-prep
    printf 'build-local.sh: building the builder image %s\n' "$image"
    docker rm -f "$prep" >/dev/null 2>&1 || true
    docker run --name "$prep" rust:1-slim-bookworm bash -c '
        set -euo pipefail
        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
            clang cmake g++ libclang-dev libssl-dev llvm-dev pkg-config \
            make perl curl ca-certificates git
        rm -rf /var/lib/apt/lists/*
    ' >&2
    docker commit "$prep" "$image" >/dev/null
    docker rm "$prep" >/dev/null
fi

# The build: the command of FORK.md's release recipe. The log lands in
# the output directory next to the artifacts; the v8 static archive is picked
# up from the target cache when a previous build left one there (see
# FORK.md), so a warm cache never reaches beyond apt-get and crates.io.
container=obscura-fork-build
log="$output/build.log"
mkdir -p "$target_dir" "$cargo_home" "$output"
docker rm -f "$container" >/dev/null 2>&1 || true
: >"$log"
printf 'build-local.sh: version %s, image %s, jobs %s, memory %s\n' \
    "$version" "$image" "$jobs" "$memory"
printf 'build-local.sh: log %s\n' "$log"

status=0
docker run --rm --name "$container" \
    --cpus "$jobs" --memory "$memory" --memory-swap "$memory" \
    -u "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -e CARGO_HOME=/cargo-home \
    -e CARGO_TARGET_DIR=/target \
    -e CARGO_TERM_COLOR=never \
    -e OBSCURA_VERSION="$version" \
    -v "$root:/src:ro" \
    -v "$target_dir:/target" \
    -v "$cargo_home:/cargo-home" \
    -w /src \
    "$image" \
    bash -c 'set -euo pipefail
        cargo build --profile release-dist --locked --target x86_64-unknown-linux-gnu \
          -p obscura-cli --bin obscura --features render,stealth' \
    >"$log" 2>&1 || status=$?

if [ "$status" -ne 0 ]; then
    printf 'build-local.sh: the build container exited with status %s, last lines of %s:\n' \
        "$status" "$log" >&2
    tail -n 40 "$log" >&2 || true
    exit "$status"
fi

# Packaging: kept literally in sync with the Package step of
# .github/workflows/fork.yml (paths differ, the commands do not).
stage="$target_dir/fork-stage"
mkdir -p "$stage"
cp "$target_dir/x86_64-unknown-linux-gnu/release-dist/obscura" "$stage/obscura"
cp "$root/LICENSE" "$root/FORK.md" "$stage/"
(
    cd "$output"
    tar czf obscura-x86_64-linux-stealth.tar.gz -C "$stage" obscura LICENSE FORK.md
    sha256sum obscura-x86_64-linux-stealth.tar.gz >SHA256SUMS
)

binary="$target_dir/x86_64-unknown-linux-gnu/release-dist/obscura"
printf '%s\n' "$("$binary" --version)"
printf 'archive: %s\n' "$output/obscura-x86_64-linux-stealth.tar.gz"
printf 'checksums: %s\n' "$output/SHA256SUMS"
