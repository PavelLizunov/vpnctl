#!/usr/bin/env bash

set -euo pipefail
umask 077

## ── tunables ────────────────────────────────────────────────────────────
DB_PATH=${DB_PATH:-/var/lib/vpnctl/inv.db}
ENV_FILE=${ENV_FILE:-/etc/vpnctl/vpnctld.env}
ASSETS_DIR=${ASSETS_DIR:-/opt/vpnctl/assets}
DEPLOY_KEY=${DEPLOY_KEY:-${VPNCTLD_DEPLOY_KEY:-/var/lib/vpnctl/.ssh/id_ed25519}}
DEPLOY_KEY_PUB=${DEPLOY_KEY_PUB:-${DEPLOY_KEY}.pub}
DEPLOY_KNOWN_HOSTS=${DEPLOY_KNOWN_HOSTS:-/var/lib/vpnctl/.ssh/known_hosts}
RECIPIENT_FILE=${RECIPIENT_FILE:-/etc/vpnctl/backup-recipient.txt}
GEOIP_DIR=${GEOIP_DIR:-/var/lib/vpnctl/geoip}
SYSTEMD_UNIT_VPNCTLD=${SYSTEMD_UNIT_VPNCTLD:-/etc/systemd/system/vpnctld.service}
SYSTEMD_UNIT_BACKUP_SERVICE=${SYSTEMD_UNIT_BACKUP_SERVICE:-/etc/systemd/system/vpnctl-backup.service}
SYSTEMD_UNIT_BACKUP_TIMER=${SYSTEMD_UNIT_BACKUP_TIMER:-/etc/systemd/system/vpnctl-backup.timer}
IPTABLES_RULES=${IPTABLES_RULES:-/etc/iptables/rules.v4}
TARGET_HOST=${TARGET_HOST:-user@192.168.0.207}
TARGET_DIR=${TARGET_DIR:-/home/user/backups/vpnctl}
RETENTION_DAYS=${RETENTION_DAYS:-14}
BACKUP_DIR=${BACKUP_DIR:-/var/lib/vpnctl/backups}
OFFSITE_HOST=${OFFSITE_HOST-root@93.95.226.167}
OFFSITE_PORT=${OFFSITE_PORT:-22}
OFFSITE_DIR=${OFFSITE_DIR:-/root/vpnctl-backups}
OFFSITE_KEY=${OFFSITE_KEY:-$DEPLOY_KEY}
OFFSITE_RETENTION_DAYS=${OFFSITE_RETENTION_DAYS:-30}
TMPDIR=${TMPDIR:-/tmp}

## ── derived ─────────────────────────────────────────────────────────────
STAMP=$(date -u +%Y-%m-%dT%H-%M-%SZ)
ARCHIVE_NAME="${STAMP}.tar.zst.age"
LOCAL_PATH="${BACKUP_DIR}/${ARCHIVE_NAME}"

log() { echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] vpnctl-backup: $*" >&2; }
fail() { log "FAIL: $*"; exit "${2:-1}"; }

mkdir -p "$TMPDIR" "$BACKUP_DIR"
WORK=$(mktemp -d "${TMPDIR}/vpnctl-backup-${STAMP}.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

PROVIDER_SETTINGS=()
if [[ -v VPNCTLD_CLOUDING_TOKEN_FILE || -v VPNCTLD_CLOUDING_BOOTSTRAP_KEY ]]; then
    PROVIDER_SETTINGS+=(VPNCTLD_CLOUDING_TOKEN_FILE VPNCTLD_CLOUDING_BOOTSTRAP_KEY)
fi
if [[ -v VPNCTLD_SERVERSPACE_TOKEN_FILE ]]; then
    PROVIDER_SETTINGS+=(VPNCTLD_SERVERSPACE_TOKEN_FILE)
fi

PROVIDER_PATHS=()
for setting in "${PROVIDER_SETTINGS[@]}"; do
    path=${!setting:-}
    [[ "$path" = /* && "$path" != */../* && "$path" != */.. ]] \
        || fail "$setting must specify an absolute path without parent traversal" 13
    [[ ! -L "$path" && -f "$path" && -r "$path" && -s "$path" ]] \
        || fail "$setting must point to a nonempty, readable regular file and cannot be a symlink" 13
    PROVIDER_PATHS+=("${path#"${path%%[!/]*}"}")
done

[ ! -L "$DB_PATH" ] && [ -f "$DB_PATH" ] && [ -r "$DB_PATH" ] && [ -s "$DB_PATH" ] \
    || fail "inventory DB missing, empty, unreadable or symlinked: $DB_PATH" 10
[[ "$DB_PATH" = /* ]] || DB_PATH="$PWD/$DB_PATH"

log "snapshotting $DB_PATH"
(cd "$WORK" && sqlite3 -batch -bail -readonly "$DB_PATH" '.backup inv.db') \
    || fail "sqlite3 .backup failed" 10

INTEGRITY=$(sqlite3 -batch -bail "$WORK/inv.db" 'PRAGMA integrity_check') \
    && [ "$INTEGRITY" = ok ] \
    || fail "staged inventory DB failed integrity_check" 10
FK_ISSUES=$(sqlite3 -batch -bail -readonly "$WORK/inv.db" 'PRAGMA foreign_key_check') \
    && [ -z "$FK_ISSUES" ] \
    || fail "staged inventory DB failed foreign_key_check" 10
TABLE_COUNT=$(sqlite3 -batch -bail -readonly "$WORK/inv.db" \
    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'
     AND name IN ('users', 'servers', 'grants', 'sub_access_log', '_sqlx_migrations')") \
    && [ "$TABLE_COUNT" = 5 ] \
    || fail "staged inventory DB is missing required vpnctl tables" 10

log "collecting files to archive"

[ ! -L "$DEPLOY_KEY" ] && [ -f "$DEPLOY_KEY" ] && [ -r "$DEPLOY_KEY" ] && [ -s "$DEPLOY_KEY" ] \
    || fail "deploy key missing, empty, unreadable or symlinked: $DEPLOY_KEY" 13
REQUIRED=(
    "$ENV_FILE"
    "$ASSETS_DIR"
    "$DEPLOY_KEY"
)
for p in "${REQUIRED[@]}"; do
    [ -e "$p" ] || fail "required path missing: $p" 13
done

OPTIONAL=(
    "$DEPLOY_KEY_PUB"
    "$DEPLOY_KNOWN_HOSTS"
    "$RECIPIENT_FILE"
    "$GEOIP_DIR"
    "$SYSTEMD_UNIT_VPNCTLD"
    "$SYSTEMD_UNIT_BACKUP_SERVICE"
    "$SYSTEMD_UNIT_BACKUP_TIMER"
    "$IPTABLES_RULES"
)
TAR_PATHS=("inv.db" "${REQUIRED[@]}")
for p in "${OPTIONAL[@]}"; do
    if [ -e "$p" ]; then
        TAR_PATHS+=("$p")
    else
        log "  skip (absent on host): $p"
    fi
done

PROVIDER_TAR_ARGS=()
if (( ${#PROVIDER_PATHS[@]} > 0 )); then
    # Validate the private copies that tar will read, even if a source is rotated.
    for setting in "${PROVIDER_SETTINGS[@]}"; do
        path=${!setting}
        staged="$WORK/provider-credentials/${path#/}"
        mkdir -p -- "${staged%/*}" 2>/dev/null \
            && cp --no-dereference --preserve=mode -T -- "$path" "$staged" 2>/dev/null \
            || fail "$setting file could not be copied for backup" 13
        [[ ! -L "$staged" && -f "$staged" && -r "$staged" && -s "$staged" ]] \
            || fail "$setting did not produce a nonempty, readable regular backup copy" 13
        mode=$(stat -c %a -- "$staged" 2>/dev/null) \
            || fail "$setting backup copy permissions could not be read" 13
        (( (8#$mode & 077) == 0 )) \
            || fail "$setting file must have no group or other permissions" 13
    done
    PROVIDER_TAR_ARGS=(-C "$WORK/provider-credentials" -- "${PROVIDER_PATHS[@]}")
fi

log "tarring $((${#TAR_PATHS[@]} + ${#PROVIDER_PATHS[@]})) paths"
tar -C "$WORK" \
    --transform='s|^|vpnctl-snap/|' \
    --absolute-names \
    -cf "${WORK}/snap.tar" \
    "${TAR_PATHS[@]}" "${PROVIDER_TAR_ARGS[@]}"
zstd -q -3 -o "${WORK}/snap.tar.zst" "${WORK}/snap.tar" \
    || fail "zstd compress failed" 10
rm -rf -- "${WORK}/snap.tar" "${WORK}/provider-credentials"

[ -f "$RECIPIENT_FILE" ] || fail "recipient file missing: $RECIPIENT_FILE" 12
RECIPIENT=$(awk '/^Public key:/ {print $3}' "$RECIPIENT_FILE")
[ -n "$RECIPIENT" ] || fail "couldn't parse Public key from $RECIPIENT_FILE" 12

log "encrypting to $RECIPIENT"
age -r "$RECIPIENT" -o "$LOCAL_PATH" "${WORK}/snap.tar.zst" \
    || fail "age encrypt failed" 12
rm -f "${WORK}/snap.tar.zst" "${WORK}/inv.db"

LOCAL_SIZE=$(stat -c%s "$LOCAL_PATH")
log "local archive: $ARCHIVE_NAME (${LOCAL_SIZE} bytes)"

log "uploading to ${TARGET_HOST}:${TARGET_DIR}/"
scp -O -q -i "$DEPLOY_KEY" -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=yes \
    "$LOCAL_PATH" \
    "${TARGET_HOST}:${TARGET_DIR}/${ARCHIVE_NAME}" \
    || fail "scp to ${TARGET_HOST} failed (network or auth); local archive kept at ${LOCAL_PATH} for manual recovery" 11

RESULT=0
log "rotating ${TARGET_DIR} (keep ${RETENTION_DAYS} days)"
ssh -i "$DEPLOY_KEY" -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=yes "$TARGET_HOST" \
    "find '${TARGET_DIR}' -maxdepth 1 -name '*.tar.zst.age' -mtime +${RETENTION_DAYS} -delete" \
    || { log "WARN: primary rotation failed; archive preserved"; RESULT=15; }

if [ -n "${OFFSITE_HOST:-}" ]; then
    if [ ! -r "$OFFSITE_KEY" ]; then
        log "WARN: off-site SSH key not readable: $OFFSITE_KEY (skipping off-site push)"
        RESULT=14
    else
        log "off-site uploading to ${OFFSITE_HOST}:${OFFSITE_DIR}/ (port ${OFFSITE_PORT})"
        if scp -q -i "$OFFSITE_KEY" -P "$OFFSITE_PORT" \
            -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=yes \
            "$LOCAL_PATH" \
            "${OFFSITE_HOST}:${OFFSITE_DIR}/${ARCHIVE_NAME}"; then
            log "off-site rotating ${OFFSITE_DIR} (keep ${OFFSITE_RETENTION_DAYS} days)"
            ssh -i "$OFFSITE_KEY" -p "$OFFSITE_PORT" \
                -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=yes "$OFFSITE_HOST" \
                "find '${OFFSITE_DIR}' -maxdepth 1 -name '*.tar.zst.age' -mtime +${OFFSITE_RETENTION_DAYS} -delete" \
                || { log "WARN: off-site rotation failed; archive preserved"; RESULT=15; }
        else
            log "WARN: off-site scp failed; local and primary archives preserved"
            RESULT=14
        fi
    fi
else
    log "off-site push disabled (OFFSITE_HOST empty)"
fi

log "rotating local ${BACKUP_DIR} (keep ${RETENTION_DAYS} days)"
find "$BACKUP_DIR" -maxdepth 1 -name '*.tar.zst.age' -mtime +"${RETENTION_DAYS}" -delete \
    || { log "WARN: local rotation failed"; [ "$RESULT" -ne 0 ] || RESULT=15; }

[ "$RESULT" -eq 0 ] || fail "incomplete backup ${ARCHIVE_NAME}; inspect stage warnings; local archive preserved" "$RESULT"
log "ok ${ARCHIVE_NAME}"
exit 0
