#!/usr/bin/env bash
# Cargo passes rustc as the first argument. Only wrap workspace packages
# in test jobs. Never preload a linker into the tests or their subprocesses.
set -euo pipefail
for arg in "$@"; do
    if [[ $arg == --test ]]; then
        exec "$@" -C link-arg=-fuse-ld=mold
    fi
done
exec sccache "$@"
