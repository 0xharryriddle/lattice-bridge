#!/bin/bash
set -euo pipefail
s=$(realpath "$1"); destination=$(realpath "$2"); lock=$3
# No other timed measurement may overlap. Do not include lock wait in timings.
exec 8>"$lock"; flock -x 8
# Sage's imported libraries reserve virtual address space well beyond their RSS.
as=3221225472
printf '%s\n' "$as" >"$destination/as-limit.bytes"
python3 -B "$s/guard.py" "$destination/resource-run.json" \
 /usr/bin/time -o "$destination/process.resources" -f 'exit=%x\nelapsed_s=%e\nuser_s=%U\nsystem_s=%S\nmax_rss_kib=%M' \
 taskset -c 0 prlimit --as="$as:$as" --cpu=45:45 --core=0:0 --fsize=67108864:67108864 \
 -- /usr/bin/timeout -k 2s 55s /usr/bin/bwrap --unshare-all --unshare-user --disable-userns --uid 1000 --gid 1000 \
 --cap-drop ALL --new-session --die-with-parent --hostname estimator-offline --clearenv \
 --ro-bind "$s/rootfs" / --dev /dev --proc /proc --size 67108864 --tmpfs /tmp \
 --ro-bind "$s/work" /work --ro-bind "$s/observer" /observer --chdir /tmp \
 --setenv HOME /tmp --setenv TMPDIR /tmp --setenv DOT_SAGE /tmp/.sage --setenv XDG_CACHE_HOME /tmp/.cache \
 --setenv PATH /usr/local/bin:/usr/bin:/bin --setenv SHELL /bin/bash --setenv LC_ALL C.UTF-8 \
 --setenv LANG C.UTF-8 --setenv SAGE_NUM_THREADS 1 --setenv OPENBLAS_NUM_THREADS 1 --setenv OMP_NUM_THREADS 1 \
 --setenv MKL_NUM_THREADS 1 --setenv NUMEXPR_NUM_THREADS 1 --setenv PYTHONHASHSEED 0 \
 --setenv PYTHONNOUSERSITE 1 --setenv PYTHONDONTWRITEBYTECODE 1 --setenv PYTHONPATH /observer \
 -- /bin/sh /observer/inside.sh </dev/null >"$destination/estimates.json" 2>"$destination/stderr.log"
