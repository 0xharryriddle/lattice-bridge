#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
s=$here/scratch
ix=index.crates.io-1949cf8c6b5b557f
mode=$1; shift
base=(--unshare-all --die-with-parent --new-session --cap-drop ALL --clearenv --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin --proc /proc --dev /dev --setenv LANG C --setenv RAYON_NUM_THREADS 1)
case $mode in
  run|replay) mount=--ro-bind; [[ $mode == run ]] && mount=--bind; base+=(--ro-bind "$s/target/debug/public_nightstream" /probe "$mount" "$s/wire" /wire --setenv PATH /usr/bin:/bin); set -- /probe "$@";;
  cargo|resolve)
    registry=${CARGO_HOME:-$HOME/.cargo}/registry
    tc=$(dirname "$(dirname "$(rustup which --toolchain nightly-2026-05-01 cargo)")")
    mount=--ro-bind; [[ $mode == resolve ]] && mount=--bind
    base+=(--ro-bind "$tc" /tc --symlink "$(readlink -f /usr/bin/cc)" /etc/alternatives/cc --ro-bind "$s/nightstream" /nightstream --ro-bind "$s/crates" /crates "$mount" "$s/src" /src --bind "$s/home" /cargo --bind "$s/tmp" /tmp --bind "$s/target" /target --ro-bind "$registry/index/$ix" "/cargo/registry/index/$ix" --ro-bind "$registry/cache/$ix" /old-cache --setenv HOME /tmp --setenv TMPDIR /tmp --setenv CARGO_HOME /cargo --setenv CARGO_TARGET_DIR /target --setenv CARGO_BUILD_JOBS 1 --setenv CARGO_INCREMENTAL 0 --setenv CARGO_NET_OFFLINE true --setenv PATH /tc/bin:/usr/bin:/bin --chdir /src)
    ;;
  *) exit 2;;
esac
ulimit -c 0
exec taskset -c "$(python3 -IB -c 'import os;print(min(os.sched_getaffinity(0)))')" bwrap "${base[@]}" -- "$@"
