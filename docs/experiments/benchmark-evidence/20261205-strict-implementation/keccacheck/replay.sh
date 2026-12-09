#!/usr/bin/env bash
# Build from the frozen lock in a new directory, then verify the three saved public transcripts.
# No network by default; --online explicitly permits bounded HTTPS retrieval of missing public .crate files during prep only.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?new replay directory}; upstream=$(realpath "${2:?pinned upstream.tar.gz}"); locks=$(realpath "${3:?shared build/cpu lock directory}"); cache=$(realpath "${4:?public crate archive cache directory}"); shift 4
[[ $# == 0 || ($# == 1 && $1 == --online) ]] || exit 2
[[ ! -e $out && -f $locks/build.lock && -f $locks/cpu.lock ]] || { echo 'new directory and existing resource locks required' >&2; exit 2; }
(cd "$here" && sha256sum -c --quiet SHA256SUMS)
[[ $(sha256sum "$upstream" | cut -d' ' -f1) == fe491a85256aee4dc7c2d6d2a905016f98280ccd58e6c1f9c5f6c5781955d460 ]]
mkdir "$out"; out=$(cd "$out" && pwd); s=$out/scratch
mkdir -p "$s/workspace/probe/src" "$s/wire"
cp "$here"/{sandbox.sh,guard.py,pin_registry.py,Cargo.lock,resolved-index.jsonl,check_states.py,fixtures.tsv} "$out/"
cp "$here/Cargo.lock" "$s/workspace/"; cp "$here/workspace.toml" "$s/workspace/Cargo.toml"
tar -xzf "$upstream" --no-same-owner --no-same-permissions --strip-components=2 -C "$s/workspace" keccacheck-ec20ea40fe6be6260e3cdbb96dc5f9cae6bdca00/rust/gkr/src
cp "$here/gkr.toml" "$s/workspace/gkr/Cargo.toml"; cp "$here/probe.toml" "$s/workspace/probe/Cargo.toml"
cp "$here"/{challenge.rs,main.rs,fixtures.tsv} "$s/workspace/probe/src/"; cp "$here"/proofs/*.og "$s/wire/"
scope(){ local mib=$1 name=$2; shift 2; systemd-run --user --quiet --scope -p "MemoryMax=${mib}M" -p MemorySwapMax=0 -p TasksMax=40 -- /usr/bin/python3 -IB "$out/guard.py" "$name-guard.json" "$@"; }
scope 128 pins env -i PATH=/usr/bin:/bin /usr/bin/python3 -IB "$out/pin_registry.py" "$cache" "$@" > "$out/registry-summary.json"
exec 8>"$locks/build.lock" 9>"$locks/cpu.lock"
flock -x 8; flock -s 9
scope 512 build "$out/sandbox.sh" build cargo build --release -j 1 --offline --locked --no-default-features -p fixture-probe
flock -u 9; flock -u 8; flock -x 9
scope 256 states "$out/sandbox.sh" states > "$out/states.tsv"
cmp "$out/states.tsv" "$here/states.tsv"
/usr/bin/python3 -IB "$out/check_states.py" > "$out/state-checks.json"; cmp "$out/state-checks.json" "$here/state-checks.json"
scope 256 replay "$out/sandbox.sh" replay > "$out/replay.tsv"
cmp "$out/replay.tsv" "$here/replay.tsv"
printf 'accepted three saved OG transcripts; replay did not time or regenerate them\n'
