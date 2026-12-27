#!/usr/bin/env bash
# Cargo passes rustc as the first argument. Only wrap workspace packages
# in test jobs. Never preload a linker into the tests or their subprocesses.
set -euo pipefail
runner="${0%/*}/ci-rust-shard.sh"
for arg in "$@"; do
    if [[ $arg == --test ]]; then
        # Only the sharded workspace invocation has a target runner that
        # can handle programs built on other hosts. Keep Cargo's complete
        # test graph, but generate machine code only where it will run.
        if [[ -n ${VPNCTL_RUST_LOG:-} && -n ${CARGO_CRATE_NAME:-} &&
              ${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER:-} == "$runner" ]]; then
            owner=$("$runner" --owner "$CARGO_CRATE_NAME")
            if [[ $GITHUB_JOB != "$owner" ]]; then
                args=("$@")
                for i in "${!args[@]}"; do
                    if [[ ${args[i]} == --emit=dep-info,link ]]; then
                        args[i]=--emit=dep-info,metadata
                        exec "${args[@]}"
                    fi
                done
            fi
        fi
        exec "$@" -C link-arg=-fuse-ld=mold
    fi
done
# sccache hashes CARGO_* variables. The workspace runner controls execution
# only. Leave Cargo and its tests alone, but compile the same libraries as
# the unsharded Corp and SSH jobs.
if [[ ${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER:-} == "$runner" ]]; then
    unset CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER
fi
exec sccache "$@"
