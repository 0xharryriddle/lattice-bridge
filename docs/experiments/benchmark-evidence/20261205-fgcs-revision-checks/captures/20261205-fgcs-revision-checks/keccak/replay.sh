#!/usr/bin/env bash
# From repository root: bash path/to/replay.sh NEW_RESULTS_DIR NEW_SCRATCH_DIR
set -eu -o pipefail
here=$(dirname "$0")
out=${1:?new results directory required}
tmp=${2:?new scratch directory required}
locks=output/benchmark-evidence/20261204T173502Z-fgcs-closure/scratch
rl=target/release/deps
mkdir -p -- "$out" "$tmp"
for f in binary.sha256 build.stderr build.resources run.stderr run.resources runtime.txt samples.csv; do
    [[ ! -e "$out/$f" ]] || { echo "refusing to overwrite $out/$f" >&2; exit 1; }
done
[[ ! -e "$tmp/native-keccak" && -f "$locks/build.lock" && -f "$locks/cpu.lock" ]]
export TMPDIR="$(cd "$tmp" && pwd)" CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 RUSTC_WRAPPER='' RAYON_NUM_THREADS=1 RUSTUP_NO_UPDATE_CHECK=1
sha256sum --quiet -c "$here/source.sha256"
python3 - "$here/provenance.json" <<'PY' | sha256sum --quiet -c -
import json, sys
with open(sys.argv[1]) as f: p = json.load(f)
print(p['source_overlay_sha256'], '', p['source_overlay'])
for a in p['cargo_artifacts'].values(): print(a['sha256'], '', a['artifact'])
PY
/usr/bin/flock -x "$locks/build.lock" /usr/bin/flock -s "$locks/cpu.lock" /usr/bin/taskset -c 11 \
    /usr/bin/prlimit --as=2147483648:2147483648 -- /usr/bin/time \
    -f 'exit_status=%x\npeak_rss_kib=%M\nwhole_process_seconds=%e' -o "$out/build.resources" \
    rustc --edition=2024 --crate-name native_keccak -C opt-level=3 -C lto=fat -C codegen-units=1 \
    -C target-cpu=native -C strip=debuginfo -L dependency="$rl" \
    --extern evm_relation="$rl/libevm_relation-65e10f0d7c7bbed7.rlib" \
    --extern devirgo="$rl/libdevirgo-ec05c00c74b20738.rlib" \
    --extern sha3="$rl/libsha3-8deee3ed6389d47e.rlib" --extern hex="$rl/libhex-191526eb8831c294.rlib" \
    "$here/measure.rs" -o "$tmp/native-keccak" 2>"$out/build.stderr"
sha256sum -- "$tmp/native-keccak" > "$out/binary.sha256"
/usr/bin/flock -x "$locks/cpu.lock" /usr/bin/taskset -c 11 /usr/bin/prlimit --as=805306368:805306368 -- \
    bash -eu -c '
        { date -u +start_utc=%FT%T.%NZ; grep "^Cpus_allowed_list:" /proc/self/status;
          grep "^Max address space" /proc/self/limits; echo "RAYON_NUM_THREADS=$RAYON_NUM_THREADS"; } > "$2/runtime.txt"
        exec /usr/bin/time -f "exit_status=%x\npeak_rss_kib=%M\nwhole_process_seconds=%e" -o "$2/run.resources" \
            "$1" > "$2/samples.csv" 2> "$2/run.stderr"
    ' _ "$tmp/native-keccak" "$out"
