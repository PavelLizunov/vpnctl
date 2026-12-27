#!/usr/bin/env bash
# Cargo target runner for the workspace test step only. Cargo supplies the
# package, working directory, executable and arguments on every host.
set -euo pipefail
case "$GITHUB_JOB" in
    test|test-daemon|test-admin|test-other) ;;
    *) echo 'Unknown Rust test group' >&2; exit 1 ;;
esac
target=${1##*/}
crate=${target%-*}
if [[ $1 == --owner ]]; then crate=${2:?}; fi
case "$CARGO_PKG_NAME:$crate" in
    vpnctl-inventory:monitoring|vpnctl-ssh:*|vpnctld:admin_smoke|vpnctld:vpn_router_endpoint)
        owner=test-admin ;;
    vpnctl:*|vpnctl-inventory:*|vpnctld:spec_vpnrouter_source_diagnosis)
        owner='test' ;;
    vpnctl-boosty-bridge:*|vpnctld:vpnctld|vpnctld:spec_corp_probe_runtime|vpnctld:spec_ha_transport)
        owner=test-daemon ;;
    *) owner=test-other ;;
esac

if [[ $1 == --owner ]]; then
    echo "$owner"
    exit 0
fi

log=${VPNCTL_RUST_LOG:?}
unset VPNCTL_RUST_LOG
if [[ $GITHUB_JOB == "$owner" ]]; then
    [[ -f $1 && -x $1 ]] || { echo "Missing test executable: $target" >&2; exit 1; }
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
