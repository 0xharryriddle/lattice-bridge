#!/usr/bin/env bash
# From the repo root, using only the targeted lib graph and the pinned rustc.
set -euo pipefail
OUT=${1:?new capture directory}; D=$OUT/host; A=$(dirname "$0"); L=output/benchmark-evidence/20261204T173502Z-fgcs-closure/scratch
S=crates/evm-relation-bench/examples/research_tensor_gkr.rs
mkdir -p "$D/build"
[[ ! -e "$D/build/sources.sha256" ]]
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true RUSTC_WRAPPER='' RUSTUP_NO_UPDATE_CHECK=1 RAYON_NUM_THREADS=1 TMPDIR="$PWD/$L"
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
exec 8>>"$L/build.lock" 9>>"$L/cpu.lock"; flock -w 360 -x 8; flock -w 360 -s 9
{
    printf '%s\n' Cargo.toml Cargo.lock rust-toolchain.toml .cargo/config.toml crates/{devirgo,evm-relation,evm-relation-bench}/Cargo.toml "$S" fixtures/evm-bridge/depth{6,8}.json
    find crates/{devirgo,evm-relation}/src -type f
} | LC_ALL=C sort -u | xargs sha256sum > "$D/build/sources.sha256"
cut -c67- "$D/build/sources.sha256" | tar --sort=name --owner=0 --group=0 --mtime=@0 -czf "$D/build/sources.tar.gz" -T -
R=$(rustup which rustc); [[ $($R -V) == 'rustc 1.87.0-nightly (30f168ef8 2025-03-05)' ]]
{ "$R" -Vv; cargo -Vv; sha256sum "$R"; git rev-parse HEAD; } > "$D/build/toolchain.txt"
export RUSTC="$R"
guard() { systemd-run --user --quiet --scope -p MemoryMax=512M -p MemorySwapMax=0 -p TasksMax=64 -- /usr/bin/taskset -c 11 /usr/bin/python3 -IB "$A/guard.py" "$@"; }
guard "$D/build/cargo.guard.json" 90 /usr/bin/time -f 'elapsed_s=%e peak_rss_kib=%M exit=%x' -o "$D/build/cargo.time" cargo build -p evm-relation --release --lib --offline --locked -j1 -v --message-format=json-render-diagnostics > "$D/build/artifacts.jsonl" 2> "$D/build/cargo.stderr"
python3 -IB "$A/link.py" "$D" > "$D/build/externs.txt"
mapfile -t externs < "$D/build/externs.txt"
args=(--edition=2024 --crate-name research_tensor_gkr -C opt-level=3 -C lto=fat -C codegen-units=1 -C target-cpu=native -C strip=debuginfo -L dependency=target/release/deps)
for dep in "${externs[@]}"; do args+=(--extern "$dep"); done
args+=("$S" -o "$D/research_tensor_gkr")
printf '%q ' "$R" "${args[@]}" > "$D/build/link.command"; printf '\n' >> "$D/build/link.command"
guard "$D/build/link.guard.json" 90 /usr/bin/time -f 'elapsed_s=%e peak_rss_kib=%M exit=%x' -o "$D/build/link.time" "$R" "${args[@]}" > "$D/build/link.stdout" 2> "$D/build/link.stderr"
sha256sum -c --quiet "$D/build/sources.sha256"
sha256sum "$D/research_tensor_gkr" > "$D/build/binary.sha256"
python3 -IB "$A/public_build.py" "$OUT"
