#!/usr/bin/env bash
# Cargo target runner for the workspace test step only. Cargo supplies the
# package, working directory, executable and arguments on every host.
set -euo pipefail
case "$GITHUB_JOB" in
    test|test-daemon|test-other) ;;
    *) echo 'Unknown Rust test group' >&2; exit 1 ;;
esac
log=${VPNCTL_RUST_LOG:?}
unset VPNCTL_RUST_LOG
target=${1##*/}
case "$CARGO_PKG_NAME" in
    vpnctl|vpnctl-inventory) owner='test' ;;
    vpnctl-boosty-bridge) owner=test-daemon ;;
    vpnctld)
        case "${target%-*}" in
            vpnctld|admin_smoke) owner=test-daemon ;;
            *) owner=test-other ;;
        esac ;;
    *) owner=test-other ;;
esac

if [[ $GITHUB_JOB == "$owner" ]]; then
    echo "Executing $target on $owner"
    # Nested Cargo commands must not inherit the outer partition.
    unset CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER
    "$@"
    status=ran
else
    echo "Assigned $target to $owner"
    status=other
fi
printf '%s %s\n' "$status" "$target" >> "$log"
