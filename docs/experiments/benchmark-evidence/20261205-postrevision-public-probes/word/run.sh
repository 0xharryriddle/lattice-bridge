#!/usr/bin/env bash
# Original-host replay from the repository root. Argument names a NEW capture directory.
set -euo pipefail
here=$(dirname "$0"); out=${1:?supply a new output directory}; locks=output/benchmark-evidence/20261204T173502Z-fgcs-closure/scratch
old=output/benchmark-evidence/20261205-fgcs-revision-checks/openings
mkdir -- "$out"; mkdir -- "$out/tmp"
export TMPDIR="$(cd "$out/tmp" && pwd)" RAYON_NUM_THREADS=1 RUSTC_WRAPPER='' RUSTUP_NO_UPDATE_CHECK=1
r=target/release/deps
sha256sum -c --quiet "$here/dependencies.sha256"
sha256sum -c --quiet "$old/inputs.sha256"
[[ $(rustc -V) == 'rustc 1.87.0-nightly (30f168ef8 2025-03-05)' ]]
exec 8>"$locks/build.lock" 9>"$locks/cpu.lock"
guard() {
    local kb
    kb=$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)
    printf '%s MemAvailable_KiB=%s minimum_KiB=%s\n' "$1" "$kb" "$2" >> "$out/resources.log"
    if (( kb < $2 )); then printf 'not admitted: %s\n' "$1" >&2; exit 75; fi
}
flock -w 30 -x 8; flock -w 30 -s 9
guard link 1800000
/usr/bin/taskset -c 11 /usr/bin/prlimit --as=2147483648:2147483648 -- /usr/bin/timeout 45s \
    /usr/bin/time -f 'link exit=%x peak_rss_kib=%M' -a -o "$out/resources.log" \
    rustc --edition=2024 --crate-name public_word_check -C opt-level=3 -C lto=fat -C codegen-units=1 \
    -C target-cpu=native -C strip=debuginfo -L dependency="$r" \
    --extern devirgo="$r/libdevirgo-ec05c00c74b20738.rlib" --extern sha2="$r/libsha2-d77f54874b5d78dc.rlib" \
    --extern hex="$r/libhex-191526eb8831c294.rlib" --extern serde_json="$r/libserde_json-3c1b56c7b7ccced2.rlib" \
    "$here/check.rs" -o "$out/tmp/check" 2>"$out/link.stderr"
flock -u 9; flock -u 8; flock -w 30 -x 9
guard run 1550000
/usr/bin/taskset -c 11 /usr/bin/prlimit --as=402653184:402653184 -- /usr/bin/timeout 25s \
    /usr/bin/time -f 'run exit=%x peak_rss_kib=%M' -a -o "$out/resources.log" \
    "$out/tmp/check" > "$out/result.json" 2>"$out/run.stderr"
sha256sum "$out/tmp/check" "$here/check.rs" "$out/result.json" > "$out/run.sha256"
