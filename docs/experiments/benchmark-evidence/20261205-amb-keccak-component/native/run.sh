#!/usr/bin/env bash
# capture: create new component transcripts; replay: verify the originals, never call prove().
set -eCuo pipefail
[[ $# == 6 && ( $1 == capture || $1 == replay ) ]] || { echo 'usage: bash run.sh capture|replay NEW_DIR PUBLIC_EVIDENCE_ROOT UPSTREAM_TAR SHARED_LOCKS REGISTRY_ARCHIVES' >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
mode=$1; out=$(realpath -m "$2"); pub=$(realpath "$3"); archive=$(realpath "$4"); locks=$(realpath "$5"); cache=$(realpath "$6")
base=$pub/20261205-strict-implementation/keccacheck
fixture=$here/../fixture/fixtures.tsv
[[ ! -e $out && ! -L $out && -f $locks/build.lock && -f $locks/cpu.lock && -d $cache ]] || { echo 'need unused output directory, shared locks and local public cache' >&2; exit 2; }
(cd "$pub" && sha256sum --strict --check --quiet "$here/prior.sha256")
printf '%s  %s\n' fe491a85256aee4dc7c2d6d2a905016f98280ccd58e6c1f9c5f6c5781955d460 "$archive" 8d59223485b84a61eb7f76f2d9d16fe9a4a8c8d1eb58968fa44c5ca1b79c8ecd "$fixture" | sha256sum --strict --check --quiet
if [[ $mode == replay ]]; then python3 -IB "$here/check.py" "$pub"; fi
mkdir "$out"; s=$out/scratch; ws=$s/workspace
mkdir -p "$ws/probe/src" "$s/wire"
cp "$base"/{sandbox.sh,guard.py,pin_registry.py,Cargo.lock,resolved-index.jsonl} "$out/"
cp "$base/Cargo.lock" "$ws/"; cp "$base/workspace.toml" "$ws/Cargo.toml"
tar -xzf "$archive" --no-same-owner --no-same-permissions --strip-components=2 -C "$ws" keccacheck-ec20ea40fe6be6260e3cdbb96dc5f9cae6bdca00/rust/gkr/src
awk -F, '/^rust\/gkr\/src\// { sub(/^rust\//,"",$1); print $4 "  " $1 }' "$pub/20261205-postrevision-public-probes/keccacheck/git-blobs.csv" | tr -d '\r' > "$out/gkr.sha256"
(cd "$ws" && sha256sum --strict --check --quiet "$out/gkr.sha256" && [[ $(find gkr/src -type f | wc -l) == 26 && $(wc -l < "$out/gkr.sha256") == 26 ]])
cp "$base/gkr.toml" "$ws/gkr/Cargo.toml"; cp "$base/probe.toml" "$ws/probe/Cargo.toml"
cp "$base"/{main.rs,challenge.rs} "$fixture" "$ws/probe/src/"
patch --batch --fuzz=0 "$ws/probe/src/main.rs" < "$here/driver.patch"
if [[ $mode == replay ]]; then cp "$here"/proofs/*.og "$s/wire/"; fi
export RUST_TOOLCHAIN_PATH; RUST_TOOLCHAIN_PATH=$(dirname "$(dirname "$(rustup which --toolchain stable cargo)")")
scope() { local mib=$1 name=$2; shift 2; /usr/bin/systemd-run --user --quiet --scope -p "MemoryMax=${mib}M" -p MemorySwapMax=0 -p TasksMax=40 -- /usr/bin/python3 -IB "$out/guard.py" "$name-guard.json" "$@"; }
# Open existing lock files read-only: no truncation or mutation of the earlier capture.
exec 8<"$locks/build.lock" 9<"$locks/cpu.lock"
flock -x 8; flock -s 9
scope 128 pins env -i PATH=/usr/bin:/bin /usr/bin/python3 -IB "$out/pin_registry.py" "$cache" > "$out/registry.json"
scope 512 build /usr/bin/bash "$out/sandbox.sh" build cargo build --release --offline --locked -j 1 --no-default-features -p fixture-probe > "$out/build.log" 2>&1
/usr/bin/python3 -IB - "$ws/probe/src" "$s/target/release/fixture-probe" "$RUST_TOOLCHAIN_PATH/bin" <<'PY' > "$out/runtime.json"
from hashlib import sha256
import json, os, platform, subprocess, sys
from pathlib import Path
src, binary, toolchain = map(Path, sys.argv[1:])
def sha(p): return sha256(p.read_bytes()).hexdigest()
def ver(*args): return subprocess.check_output(args, text=True).splitlines()[0]
print(json.dumps({'rustc': subprocess.check_output([toolchain/'rustc', '-vV'], text=True).strip(), 'cargo': ver(toolchain/'cargo', '-V'),
    'cc': ver('/usr/bin/cc', '--version'), 'bubblewrap': ver('/usr/bin/bwrap', '--version'), 'systemd': ver('/usr/bin/systemd-run', '--version'),
    'cpu': next(x.split(':',1)[1].strip() for x in Path('/proc/cpuinfo').read_text().splitlines() if x.startswith('model name')),
    'arch': platform.machine(), 'kernel': platform.release(), 'taskset_logical_cpu': min(os.sched_getaffinity(0)), 'rayon_threads': 1,
    'profile': 'release opt-level=3, panic=abort, lto=false, codegen-units=16, incremental=false; no GKR default features, no WHIR',
    'main_rs_sha256': sha(src/'main.rs'), 'challenge_rs_sha256': sha(src/'challenge.rs'), 'embedded_fixture_sha256': sha(src/'fixtures.tsv'),
    'executable_sha256': sha(binary)}, indent=2))
PY
flock -u 9; flock -u 8; flock -x 9
scope 256 states /usr/bin/bash "$out/sandbox.sh" states > "$out/states.tsv" 2> "$out/states.stderr"
/usr/bin/python3 -IB "$here/check.py" --states "$out/states.tsv"
if [[ $mode == capture ]]; then
    scope 256 measure /usr/bin/bash "$out/sandbox.sh" measure > "$out/samples.csv" 2> "$out/measure.stderr"
else
    cmp "$here/states.tsv" "$out/states.tsv"
fi
# A new process, read-only proof directory. Never reconstruct a proof on replay.
scope 256 replay /usr/bin/bash "$out/sandbox.sh" replay > "$out/replay.tsv" 2> "$out/replay.stderr"
if [[ $mode == replay ]]; then cmp "$here/replay.tsv" "$out/replay.tsv"; fi
printf '%s: fresh-process replay completed; results in %s\n' "$mode" "$out"
