#!/bin/sh
# sh os/fetch.sh URL SHA256 FILE
# build.sh holds the cache lock. Keep the prior file until the new one verifies.
set -eu

if [ ! -r "$3" ] || ! echo "$2  $3" | sha256sum -c --quiet - 2>/dev/null; then
    curl -fsSL --retry 3 -o "$3.part" -- "$1"
    echo "$2  $3.part" | sha256sum -c --quiet - || {
        echo "build.sh: $1 is not the file pinned here" >&2
        exit 1
    }
    mv "$3.part" "$3"
fi
