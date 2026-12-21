#!/usr/bin/env bash
# Run the workspace's native tests under Miri.
#
# The crates themselves forbid `unsafe`, so what this checks is the unsafe in
# their dependencies (the hash and cipher crates, Arti's document parsers, the
# KCP and smux framing underneath) along the paths the tests drive. Nothing
# that calls into JavaScript runs off wasm, under Miri or not, so the browser
# transports stay out of reach either way.
#
# The proptests are skipped: each pins hundreds of cases, which Miri takes tens
# of minutes over, and the plain tests already reach the same code.
#
# Isolation is off for the real clock some tests read. Miri builds go to
# target/miri, so the RUSTFLAGS below never touch normal builds.
#
#   scripts/miri.sh            # MIRI_TOOLCHAIN overrides the pinned nightly
set -euo pipefail
cd "$(dirname "$0")/.."

toolchain="${MIRI_TOOLCHAIN:-nightly-2026-10-31}"
rustup toolchain install "$toolchain" --profile minimal --component miri,rust-src >/dev/null
export MIRIFLAGS="${MIRIFLAGS:--Zmiri-disable-isolation}"
# The SHA crates pick the CPU's SHA instructions at run time, whose intrinsics
# Miri does not implement on every host; their portable backends compute the
# same digests.
export RUSTFLAGS="${RUSTFLAGS:-} --cfg sha1_backend=\"soft\" --cfg sha2_backend=\"soft\""

cargo "+$toolchain" miri test --workspace -- --skip proptests
