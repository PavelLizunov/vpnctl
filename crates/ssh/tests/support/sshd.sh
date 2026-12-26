#!/usr/bin/env bash
# One disposable local SSH server. Only the selected port goes to stdout.
set -euo pipefail

# linuxserver/openssh-server 10.3_p1-r2-ls247. Its init cannot remap abc to root.
image=ghcr.io/linuxserver/openssh-server@sha256:8cdd15198d23b44b2d5f2c229927f02f02a4cdce2e11cb430d0ef406160fb210
if [[ $1 == --pull ]]; then
    exec docker pull "$image"
fi

args=(--rm --detach --publish 127.0.0.1::2222/tcp --env PUBLIC_KEY)
if [[ $1 == root ]]; then
    [[ -n "$PUBLIC_KEY" && -z "$USER_PASSWORD" && "$SUDO_ACCESS" == false ]]
    # Run the image's OpenSSH directly. No host mounts, password, forwarding
    # or sudo. The per-container host key and test payload live only in tmpfs.
    args+=(--user 0:0 --read-only --security-opt no-new-privileges
        --tmpfs '/run:rw,noexec,nosuid,nodev,mode=0755,size=16m'
        --tmpfs '/tmp:rw,noexec,nosuid,nodev,mode=1777,size=16m'
        --entrypoint /bin/sh "$image" -ec '
            umask 077
            mkdir -p /run/sshd
            printenv PUBLIC_KEY > /run/authorized_keys
            ssh-keygen -q -N "" -t ed25519 -f /run/ssh_host_ed25519_key
            exec /usr/sbin/sshd.pam -D -e -f /dev/null -p 2222 \
                -h /run/ssh_host_ed25519_key -o AuthorizedKeysFile=/run/authorized_keys \
                -o UsePAM=yes -o AllowUsers=root -o PermitRootLogin=prohibit-password \
                -o AuthenticationMethods=publickey -o PasswordAuthentication=no \
                -o KbdInteractiveAuthentication=no -o DisableForwarding=yes
        ')
else
    # Preserve the image's normal account, password fallback and sudo setup.
    args+=(--env PUID=1000 --env PGID=1000 --env "USER_NAME=$1" --env SUDO_ACCESS)
    if [[ -n "$USER_PASSWORD" ]]; then
        args+=(--env PASSWORD_ACCESS=true --env USER_PASSWORD)
    else
        args+=(--env PASSWORD_ACCESS=false)
    fi
    args+=("$image")
fi

id=$(docker run "${args[@]}")
trap 'docker rm -fv "$id" >/dev/null || exit 1' EXIT
trap 'exit 1' HUP INT TERM
binding=$(docker port "$id" 2222/tcp)
if [[ ! $binding =~ ^127\.0\.0\.1:([0-9]+)$ ]]; then
    echo "Expected a single loopback port for sshd" >&2
    exit 1
fi
port=${BASH_REMATCH[1]}
deadline=$((SECONDS + 45))
until ssh-keyscan -T 1 -t ed25519 -p "$port" 127.0.0.1 >/dev/null 2>&1; do
    if (( SECONDS >= deadline )) || ! docker inspect "$id" >/dev/null 2>&1; then
        echo "Isolated sshd did not become ready" >&2
        exit 1
    fi
    sleep 0.2
done

# ssh-keyscan only probes readiness. The tested transports verify host keys.
printf '%s\n' "$port"
# The test owns the write end. EOF also cleans up after a failed parent.
read -r _ || true
