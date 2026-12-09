#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
s=$here/scratch
registry=index.crates.io-1949cf8c6b5b557f
mode=$1; shift
cpu=$(python3 -IB -c 'import os;print(min(os.sched_getaffinity(0)))')
base=(--unshare-all --new-session --die-with-parent --cap-drop ALL --clearenv --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin --proc /proc --dev /dev --setenv LANG C --setenv RAYON_NUM_THREADS 1)
case $mode in
    resolve|relock|build)
        tc=${RUST_TOOLCHAIN_PATH:-$(dirname "$(dirname "$(rustup which --toolchain stable cargo)")")}
        # Debian's /usr/bin/cc goes through /etc; expose that single public link, not host /etc.
        base+=(--symlink "$(readlink -f /usr/bin/cc)" /etc/alternatives/cc)
        mount=--ro-bind
        extra=()
        if [[ $mode == resolve ]]; then
            # Trusted cargo reads cached public index/archives for version selection; no build scripts execute.
            old=${CARGO_HOME:-$HOME/.cargo}/registry
            extra+=(--ro-bind "$old/index/$registry" "/cargo/registry/index/$registry" --ro-bind "$old/cache/$registry" "/cargo/registry/cache/$registry")
            mount=--bind # generate the new Cargo.lock; all inputs are scratch copies
        else
            [[ $mode == relock ]] && mount=--bind
            extra+=(--ro-bind "$s/home/registry/index/$registry" "/cargo/registry/index/$registry" --ro-bind "$s/home/registry/cache/$registry" "/cargo/registry/cache/$registry")
        fi
        mkdir -p "$s"/{target,tmp,home/registry/index,home/registry/cache} "$s/home/registry/index/$registry" "$s/home/registry/cache/$registry"
        base+=(--ro-bind "$tc" /toolchain "$mount" "$s/workspace" /src --bind "$s/target" /target --bind "$s/home" /cargo --bind "$s/tmp" /tmp "${extra[@]}" --setenv PATH /toolchain/bin:/usr/bin:/bin --setenv HOME /tmp --setenv CARGO_HOME /cargo --setenv CARGO_TARGET_DIR /target --setenv CARGO_BUILD_JOBS 1 --setenv CARGO_INCREMENTAL 0 --setenv CARGO_NET_OFFLINE true --setenv CARGO_TERM_COLOR never --setenv TMPDIR /tmp --chdir /src)
        ;;
    states|measure|replay)
        mkdir -p "$s/wire"
        mount=--ro-bind; [[ $mode == measure ]] && mount=--bind
        base+=(--ro-bind "$s/target/release/fixture-probe" /probe "$mount" "$s/wire" /proofs --setenv PATH /usr/bin:/bin --chdir /)
        set -- /probe "$mode" /proofs
        ;;
    *) echo 'unsupported sandbox mode' >&2; exit 2;;
esac
ulimit -c 0
exec /usr/bin/taskset -c "$cpu" /usr/bin/bwrap "${base[@]}" -- "$@"
