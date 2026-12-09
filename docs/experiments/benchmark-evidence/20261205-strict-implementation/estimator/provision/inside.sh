#!/bin/sh
set -eu
test "$(id -u)" != 0
awk '/^CapEff:/ {c=($2=="0000000000000000")} /^NoNewPrivs:/ {n=($2=="1")} END {exit !(c && n)}' /proc/self/status
awk -F: 'NR>2 {gsub(/ /,"",$1); if($1!="lo") exit 1}' /proc/net/dev
awk '$5=="/"||$5=="/work"||$5=="/observer" { if($6!~/^ro(,|$)/) exit 1; ok[$5]=1 } END {exit !(ok["/"] && ok["/work"] && ok["/observer"])}' /proc/self/mountinfo
printf '%s\n' 'isolated: non-root UID, CapEff=0, NoNewPrivs=1, only loopback, read-only root/work/observer' >&2
exec /usr/bin/sage -python -B /work/run_revision_sis_estimator.py --source-zip /work/upstream.zip
