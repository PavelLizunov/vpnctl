#!/usr/bin/env bash
# Overlap the two independent prerequisites with Rust setup on the same
# Actions runner. Keep the lock open until both exit codes are collected.
set -euo pipefail

install_packages() {
    local sources=/etc/apt/sources.list.d/ubuntu.sources
    [[ -s $sources ]] || sources=/etc/apt/sources.list
    local opts=(-o Dir::Etc::sourcelist="$sources" -o Dir::Etc::sourceparts=- -o Acquire::Languages=none)
    local packages=(musl-tools qemu-user)
    if ! command -v cmake >/dev/null; then packages+=(cmake); fi
    # Hosted images can already have usable Ubuntu indexes. Refresh on a
    # missing or outdated index, keeping unrelated runner feeds out of apt.
    if ! sudo apt-get "${opts[@]}" install -y --no-install-recommends "${packages[@]}"; then
        sudo apt-get "${opts[@]}" update
        sudo apt-get "${opts[@]}" install -y --no-install-recommends "${packages[@]}"
    fi
}

build_helper() {
    tools/singbox-stats-helper/build.sh "$RUNNER_TEMP/singbox-stats-helper"
    cd tools/singbox-stats-helper
    go mod verify
}

case "${1:?}" in
    start)
        dir=$(mktemp -d "$RUNNER_TEMP/musl.XXXXXXXX")
        echo "MUSL_PREP=$dir" >> "$GITHUB_ENV"
        exec 9>"$dir/lock"
        flock -x 9
        (
            install_packages &
            packages_pid=$!
            build_helper &
            helper=$!
            status=0
            wait "$packages_pid" || status=$?
            wait "$helper" || status=$?
            echo "$status" > "$dir/status"
        ) </dev/null >"$dir/log" 2>&1 &
        ;;
    finish)
        dir=${MUSL_PREP:?}
        flock -w 600 "$dir/lock" true
        cat "$dir/log"
        [[ $(<"$dir/status") == 0 ]] || { echo "Release preparation failed" >&2; exit 1; }
        for tool in musl-gcc cmake qemu-x86_64; do command -v "$tool"; done
        test -x "$RUNNER_TEMP/singbox-stats-helper"
        ;;
    *) exit 2 ;;
esac
