#!/bin/sh
set -eu
# Arguments: directory containing authenticated blobs and preflight selection; manifest.
# Run inside rootless, networkless bwrap; only /out is writable. No image code runs here.
for i in 0 1 2 3 4 5 6 7 8 9; do
  if test -s "$1/keep-$i.names"; then
    blob=$(/usr/bin/jq -r ".layers[$i].digest|split(\":\")[1]" "$2")
    /usr/bin/tar -xzf "$1/$blob.tgz" -C /out --no-same-owner --no-same-permissions --no-overwrite-dir --no-recursion --no-wildcards --null --verbatim-files-from -T "$1/keep-$i.names"
  fi
done
