#!/usr/bin/env bash

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT_PATH="${REPO_ROOT}/scripts/vpnctl-backup.sh"
SERVICE_PATH="${REPO_ROOT}/scripts/vpnctl-backup.service"
RESTORE_PATH="${REPO_ROOT}/scripts/vpnctl-restore.sh"

unset VPNCTLD_CLOUDING_TOKEN_FILE VPNCTLD_CLOUDING_BOOTSTRAP_KEY
unset VPNCTLD_SERVERSPACE_TOKEN_FILE VPNCTLD_SERVERSPACE_PROJECT_ID

PASSED=0
FAILED=0

assert_eq() {
    local expected="$1"
    local actual="$2"
    local desc="$3"
    if [ "$expected" = "$actual" ]; then
        echo "  [PASS] $desc"
        PASSED=$((PASSED + 1))
    else
        echo "  [FAIL] $desc (expected '$expected', got '$actual')"
        FAILED=$((FAILED + 1))
    fi
}

assert_contains() {
    local haystack="$1"
    local needle="$2"
    local desc="$3"
    if echo "$haystack" | grep -Fq -- "$needle"; then
        echo "  [PASS] $desc"
        PASSED=$((PASSED + 1))
    else
        echo "  [FAIL] $desc (pattern '$needle' not found)"
        FAILED=$((FAILED + 1))
    fi
}

echo "=== Running vpnctl-backup regression tests ==="

echo "Test 1: Service loads optional /etc/vpnctl/vpnctld.env"
service_content="$(cat "$SERVICE_PATH")"
assert_contains "$service_content" "EnvironmentFile=-/etc/vpnctl/vpnctld.env" "vpnctl-backup.service has EnvironmentFile=-/etc/vpnctl/vpnctld.env"

eval_tunables() {
    local env_prefix="$1"
    env -i bash -c "
        ${env_prefix}
        eval \"\$(sed -n '/^## ── tunables/,/^## ── derived/p' '$SCRIPT_PATH' | grep -v '^##')\"
        echo \"DEPLOY_KEY=\$DEPLOY_KEY|DEPLOY_KEY_PUB=\$DEPLOY_KEY_PUB|OFFSITE_KEY=\$OFFSITE_KEY\"
    "
}

echo "Test 2: Default resolution fallback"
vals=$(eval_tunables "")
assert_contains "$vals" "DEPLOY_KEY=/var/lib/vpnctl/.ssh/id_ed25519" "DEPLOY_KEY defaults to canonical fallback"
assert_contains "$vals" "DEPLOY_KEY_PUB=/var/lib/vpnctl/.ssh/id_ed25519.pub" "DEPLOY_KEY_PUB derived with .pub"
assert_contains "$vals" "OFFSITE_KEY=/var/lib/vpnctl/.ssh/id_ed25519" "OFFSITE_KEY defaults to resolved deploy key"

echo "Test 3: Resolution from VPNCTLD_DEPLOY_KEY"
vals=$(eval_tunables "VPNCTLD_DEPLOY_KEY='/custom/deploy/key'")
assert_contains "$vals" "DEPLOY_KEY=/custom/deploy/key" "DEPLOY_KEY resolved from VPNCTLD_DEPLOY_KEY"
assert_contains "$vals" "DEPLOY_KEY_PUB=/custom/deploy/key.pub" "DEPLOY_KEY_PUB derived from VPNCTLD_DEPLOY_KEY"
assert_contains "$vals" "OFFSITE_KEY=/custom/deploy/key" "OFFSITE_KEY defaults to VPNCTLD_DEPLOY_KEY"

echo "Test 4: Dotted custom path resolution"
vals=$(eval_tunables "VPNCTLD_DEPLOY_KEY='/var/lib/vpnctl/.ssh/id.custom.ed25519'")
assert_contains "$vals" "DEPLOY_KEY=/var/lib/vpnctl/.ssh/id.custom.ed25519" "DEPLOY_KEY handles dotted custom path"
assert_contains "$vals" "DEPLOY_KEY_PUB=/var/lib/vpnctl/.ssh/id.custom.ed25519.pub" "DEPLOY_KEY_PUB appends .pub to dotted custom path"
assert_contains "$vals" "OFFSITE_KEY=/var/lib/vpnctl/.ssh/id.custom.ed25519" "OFFSITE_KEY inherits dotted custom path"

echo "Test 5: Override precedence"
vals=$(eval_tunables "VPNCTLD_DEPLOY_KEY='/base/key' DEPLOY_KEY='/override/key' OFFSITE_KEY='/custom/offsite' DEPLOY_KEY_PUB='/override/pub'")
assert_contains "$vals" "DEPLOY_KEY=/override/key" "DEPLOY_KEY overrides VPNCTLD_DEPLOY_KEY"
assert_contains "$vals" "DEPLOY_KEY_PUB=/override/pub" "DEPLOY_KEY_PUB explicit override preserved"
assert_contains "$vals" "OFFSITE_KEY=/custom/offsite" "OFFSITE_KEY explicit override preserved"

echo "Test 6: Archive creation with dotted key pair & offsite command execution"
TMP_TEST_DIR=$(mktemp -d /tmp/vpnctl-backup-test.XXXXXX)
trap 'rm -rf "$TMP_TEST_DIR"' EXIT

MOCK_BIN="$TMP_TEST_DIR/bin"
mkdir -p "$MOCK_BIN"

cat <<'EOF' > "$MOCK_BIN/age"
#!/usr/bin/env bash
out=""
while [ $# -gt 0 ]; do
    case "$1" in
        -o) out="$2"; shift 2 ;;
        *) shift ;;
    esac
done
if [ -n "$out" ]; then
    echo "ENCRYPTED_MOCK_DATA" > "$out"
    exit 0
fi
exit 1
EOF
chmod +x "$MOCK_BIN/age"

SCP_LOG="$TMP_TEST_DIR/scp.log"
cat <<EOF > "$MOCK_BIN/scp"
#!/usr/bin/env bash
echo "scp \$@" >> "$SCP_LOG"
exit 0
EOF
chmod +x "$MOCK_BIN/scp"

SSH_LOG="$TMP_TEST_DIR/ssh.log"
cat <<EOF > "$MOCK_BIN/ssh"
#!/usr/bin/env bash
echo "ssh \$@" >> "$SSH_LOG"
exit 0
EOF
chmod +x "$MOCK_BIN/ssh"

DB_FILE="$TMP_TEST_DIR/inv.db"
sqlite3 "$DB_FILE" '
    CREATE TABLE users (id INTEGER);
    CREATE TABLE servers (id INTEGER);
    CREATE TABLE grants (id INTEGER);
    CREATE TABLE sub_access_log (id INTEGER);
    CREATE TABLE _sqlx_migrations (id INTEGER);
'
ENV_FILE="$TMP_TEST_DIR/vpnctld.env"
echo "SECRET_ENV_VAR=super_secret_value" > "$ENV_FILE"
ASSETS_DIR="$TMP_TEST_DIR/assets"
mkdir -p "$ASSETS_DIR"
echo "body { color: red; }" > "$ASSETS_DIR/admin.css"
RECIPIENT_FILE="$TMP_TEST_DIR/recipient.txt"
echo "Public key: age1mockrecipientkeyxyz" > "$RECIPIENT_FILE"

KEY_DIR="$TMP_TEST_DIR/keys"
mkdir -p "$KEY_DIR"
DEPLOY_KEY_FILE="$KEY_DIR/id.custom.ed25519"
DEPLOY_KEY_PUB_FILE="$KEY_DIR/id.custom.ed25519.pub"
echo "PRIVATE KEY CONTENT" > "$DEPLOY_KEY_FILE"
echo "PUBLIC KEY CONTENT" > "$DEPLOY_KEY_PUB_FILE"

BACKUP_DEST="$TMP_TEST_DIR/backups"

OUTPUT=$(PATH="$MOCK_BIN:$PATH" \
    DB_PATH="$DB_FILE" \
    ENV_FILE="$ENV_FILE" \
    ASSETS_DIR="$ASSETS_DIR" \
    RECIPIENT_FILE="$RECIPIENT_FILE" \
    BACKUP_DIR="$BACKUP_DEST" \
    VPNCTLD_DEPLOY_KEY="$DEPLOY_KEY_FILE" \
    TARGET_HOST="user@remote.primary" \
    OFFSITE_HOST="root@remote.offsite" \
    TMPDIR="$TMP_TEST_DIR/tmp" \
    bash "$SCRIPT_PATH" 2>&1)

assert_contains "$OUTPUT" "ok " "Script completed successfully"

if echo "$OUTPUT" | grep -Fq "super_secret_value"; then
    echo "  [FAIL] Secret leaked in log output!"
    FAILED=$((FAILED + 1))
elif echo "$OUTPUT" | grep -Fq "PRIVATE KEY CONTENT"; then
    echo "  [FAIL] Private key leaked in log output!"
    FAILED=$((FAILED + 1))
else
    echo "  [PASS] No secret logging detected"
    PASSED=$((PASSED + 1))
fi

SCP_CALLS=$(cat "$SCP_LOG")
assert_contains "$SCP_CALLS" "scp -O " "Primary LAN scp forces legacy protocol for VM 118"
assert_contains "$SCP_CALLS" "scp -O -q -i $DEPLOY_KEY_FILE" "Primary LAN scp uses resolved deploy key"
assert_contains "$SCP_CALLS" "-i $DEPLOY_KEY_FILE" "Offsite scp command used resolved deploy key (-i $DEPLOY_KEY_FILE)"

SSH_CALLS=$(cat "$SSH_LOG")
assert_contains "$SSH_CALLS" "StrictHostKeyChecking=yes" "Retention requires pinned host keys"
assert_contains "$SCP_CALLS" "StrictHostKeyChecking=yes" "Delivery requires pinned host keys"
assert_contains "$SSH_CALLS" "ssh -i $DEPLOY_KEY_FILE" "Primary LAN retention ssh uses resolved deploy key"
assert_contains "$SSH_CALLS" "-i $DEPLOY_KEY_FILE" "Offsite ssh command used resolved deploy key (-i $DEPLOY_KEY_FILE)"

echo "Test 7: Explicit OFFSITE_KEY override command execution"
> "$SCP_LOG"
> "$SSH_LOG"
OFFSITE_OVERRIDE_KEY="$KEY_DIR/offsite_special.key"
touch "$OFFSITE_OVERRIDE_KEY"

OUTPUT=$(PATH="$MOCK_BIN:$PATH" \
    DB_PATH="$DB_FILE" \
    ENV_FILE="$ENV_FILE" \
    ASSETS_DIR="$ASSETS_DIR" \
    RECIPIENT_FILE="$RECIPIENT_FILE" \
    BACKUP_DIR="$BACKUP_DEST" \
    VPNCTLD_DEPLOY_KEY="$DEPLOY_KEY_FILE" \
    OFFSITE_KEY="$OFFSITE_OVERRIDE_KEY" \
    TARGET_HOST="user@remote.primary" \
    OFFSITE_HOST="root@remote.offsite" \
    TMPDIR="$TMP_TEST_DIR/tmp" \
    bash "$SCRIPT_PATH" 2>&1)

SCP_CALLS=$(cat "$SCP_LOG")
assert_contains "$SCP_CALLS" "-i $OFFSITE_OVERRIDE_KEY" "Offsite scp command used explicit OFFSITE_KEY override"

SSH_CALLS=$(cat "$SSH_LOG")
assert_contains "$SSH_CALLS" "-i $OFFSITE_OVERRIDE_KEY" "Offsite ssh command used explicit OFFSITE_KEY override"

echo "Test 8: Verify tar archive contains actual key pair"
TAR_ENTRIES_LOG="$TMP_TEST_DIR/tar_entries.log"
cat <<EOF > "$MOCK_BIN/tar"
#!/usr/bin/env bash
for arg in "\$@"; do
    echo "\$arg" >> "$TAR_ENTRIES_LOG"
done
/usr/bin/tar "\$@"
EOF
chmod +x "$MOCK_BIN/tar"

rm -rf "$BACKUP_DEST"/*
OUTPUT=$(PATH="$MOCK_BIN:$PATH" \
    DB_PATH="$DB_FILE" \
    ENV_FILE="$ENV_FILE" \
    ASSETS_DIR="$ASSETS_DIR" \
    RECIPIENT_FILE="$RECIPIENT_FILE" \
    BACKUP_DIR="$BACKUP_DEST" \
    VPNCTLD_DEPLOY_KEY="$DEPLOY_KEY_FILE" \
    TARGET_HOST="user@remote.primary" \
    OFFSITE_HOST="root@remote.offsite" \
    TMPDIR="$TMP_TEST_DIR/tmp" \
    bash "$SCRIPT_PATH" 2>&1)

TAR_LOG_CONTENT=$(cat "$TAR_ENTRIES_LOG")
assert_contains "$TAR_LOG_CONTENT" "$DEPLOY_KEY_FILE" "Tar archive input contains resolved deploy key"
assert_contains "$TAR_LOG_CONTENT" "$DEPLOY_KEY_PUB_FILE" "Tar archive input contains derived public deploy key"

echo "Test 9: Invalid inventories leave existing backups and delivery untouched"
check_invalid_db() {
    local source="$1" reason="$2" case_name="$3" status=0
    local dest="$TMP_TEST_DIR/invalid-$case_name"
    mkdir "$dest"
    printf 'previous backup' > "$dest/old.tar.zst.age"
    touch -d '60 days ago' "$dest/old.tar.zst.age"
    : > "$SCP_LOG"
    : > "$SSH_LOG"
    : > "$TAR_ENTRIES_LOG"
    OUTPUT=$(env PATH="$MOCK_BIN:$PATH" DB_PATH="$source" ENV_FILE="$ENV_FILE" \
        ASSETS_DIR="$ASSETS_DIR" RECIPIENT_FILE="$RECIPIENT_FILE" BACKUP_DIR="$dest" \
        DEPLOY_KEY="$DEPLOY_KEY_FILE" TARGET_HOST="user@remote.primary" \
        OFFSITE_HOST="root@remote.offsite" TMPDIR="$TMP_TEST_DIR/tmp 'invalid'" \
        bash "$SCRIPT_PATH" 2>&1) || status=$?
    assert_eq 10 "$status" "$case_name exits with inventory failure"
    assert_contains "$OUTPUT" "$reason" "$case_name reports the failed check"
    assert_eq 'old.tar.zst.age' "$(find "$dest" -maxdepth 1 -name '*.tar.zst.age' -printf '%f\n')" \
        "$case_name preserves the existing archive"
    assert_eq '' "$(cat "$SCP_LOG" "$SSH_LOG" "$TAR_ENTRIES_LOG")" \
        "$case_name skips packaging, upload, and remote retention"
}

BAD_SOURCE='inventory DB missing, empty, unreadable or symlinked'
check_invalid_db "$TMP_TEST_DIR/missing.db" "$BAD_SOURCE" missing
missing_status=0
[ ! -e "$TMP_TEST_DIR/missing.db" ] || missing_status=$?
assert_eq 0 "$missing_status" 'Missing source DB is not created'
touch "$TMP_TEST_DIR/empty.db"
check_invalid_db "$TMP_TEST_DIR/empty.db" "$BAD_SOURCE" empty
ln -s "$DB_FILE" "$TMP_TEST_DIR/symlink.db"
check_invalid_db "$TMP_TEST_DIR/symlink.db" "$BAD_SOURCE" symlink
cp -- "$DB_FILE" "$TMP_TEST_DIR/incomplete.db"
sqlite3 "$TMP_TEST_DIR/incomplete.db" 'DROP TABLE sub_access_log'
check_invalid_db "$TMP_TEST_DIR/incomplete.db" 'missing required vpnctl tables' incomplete-schema
cp -- "$DB_FILE" "$TMP_TEST_DIR/invalid.db"
sqlite3 "$TMP_TEST_DIR/invalid.db" '
    CREATE TABLE integrity_probe (value INTEGER CHECK (value > 0));
    PRAGMA ignore_check_constraints = ON;
    INSERT INTO integrity_probe VALUES (-1);
'
check_invalid_db "$TMP_TEST_DIR/invalid.db" 'failed integrity_check' failed-integrity

cat <<'EOF' > "$MOCK_BIN/scp"
#!/usr/bin/env bash
case "$*" in
    *remote.primary*) [ "${FAIL_STAGE:-}" != primary ] ;;
    *remote.offsite*) [[ "${FAIL_STAGE:-}" != offsite* ]] ;;
    *) exit 90 ;;
esac
EOF
cat <<'EOF' > "$MOCK_BIN/ssh"
#!/usr/bin/env bash
[ "${FAIL_STAGE:-}" != retention ]
EOF
cat <<'EOF' > "$MOCK_BIN/find"
#!/usr/bin/env bash
[[ "${FAIL_STAGE:-}" != *local-retention* ]] || exit 1
exec /usr/bin/find "$@"
EOF
chmod +x "$MOCK_BIN/find"
cat <<'EOF' > "$MOCK_BIN/zstd"
#!/usr/bin/env bash
printf '%s\n' "$2" > "$COMPRESSION_LOG"
exec /usr/bin/zstd "$@"
EOF
chmod +x "$MOCK_BIN/zstd"

check_result() {
    local stage="$1" expected="$2" key="$3" offsite="$4"
    local dest="$TMP_TEST_DIR/case-$stage" status=0
    OUTPUT=$(env PATH="$MOCK_BIN:$PATH" FAIL_STAGE="$stage" COMPRESSION_LOG="$TMP_TEST_DIR/compression.log" \
        DB_PATH="$DB_FILE" ENV_FILE="$ENV_FILE" ASSETS_DIR="$ASSETS_DIR" \
        RECIPIENT_FILE="$RECIPIENT_FILE" BACKUP_DIR="$dest" \
        DEPLOY_KEY="$key" TARGET_HOST="user@remote.primary" \
        OFFSITE_HOST="$offsite" TMPDIR="$TMP_TEST_DIR/tmp" \
        bash "$SCRIPT_PATH" 2>&1) || status=$?
    assert_eq "$expected" "$status" "$stage has distinct exit status"
    if [ "$expected" = 13 ]; then
        assert_eq 0 "$(find "$dest" -name '*.tar.zst.age' | wc -l)" "$stage produces no unusable archive"
    else
        assert_eq 1 "$(find "$dest" -name '*.tar.zst.age' | wc -l)" "$stage preserves local archive"
        assert_eq 600 "$(stat -c %a "$dest"/*.tar.zst.age)" "$stage archive is private"
    fi
    if [ "$expected" != 0 ]; then
        if [[ "$OUTPUT" == *'vpnctl-backup: ok '* ]]; then
            echo "  [FAIL] $stage falsely reports ok"
            FAILED=$((FAILED + 1))
        else
            PASSED=$((PASSED + 1))
        fi
    fi
}
check_result primary 11 "$DEPLOY_KEY_FILE" root@remote.offsite
assert_eq -3 "$(<"$TMP_TEST_DIR/compression.log")" 'Scheduled backup uses measured fast compression'
check_result offsite 14 "$DEPLOY_KEY_FILE" root@remote.offsite
check_result retention 15 "$DEPLOY_KEY_FILE" root@remote.offsite
check_result local-retention 15 "$DEPLOY_KEY_FILE" ""
check_result offsite-local-retention 14 "$DEPLOY_KEY_FILE" root@remote.offsite
check_result disabled 0 "$DEPLOY_KEY_FILE" ""
assert_contains "$OUTPUT" 'off-site push disabled' 'Empty offsite explicitly disables delivery'
check_result missing-key 13 "$KEY_DIR/missing" root@remote.offsite
: > "$KEY_DIR/empty"
check_result empty-key 13 "$KEY_DIR/empty" root@remote.offsite
ln -s "$DEPLOY_KEY_FILE" "$KEY_DIR/symlink"
check_result symlink-key 13 "$KEY_DIR/symlink" root@remote.offsite

echo "Test 10: Provider credential archive and restore"
# Use real SQLite, tar and zstd. Pass the compressed bundle through the age
# fixture so the existing restore script can verify and extract it in CI.
cat <<'EOF' > "$MOCK_BIN/age"
#!/usr/bin/env bash
set -eu
case "$1" in
    -r) cp -- "$5" "$4" ;;
    -d) cp -- "$6" "$5" ;;
    *) exit 1 ;;
esac
EOF
CLOUDING_DIR="$TMP_TEST_DIR/clouding credentials"
mkdir -m 0700 "$CLOUDING_DIR"
CLOUDING_TOKEN="$CLOUDING_DIR/token"
CLOUDING_KEY="$CLOUDING_DIR/bootstrap_rsa"
(umask 077; printf 'fixture-token-marker\n\n' > "$CLOUDING_TOKEN")
(umask 077; printf 'fixture-bootstrap-marker\nfixture-second-line' > "$CLOUDING_KEY")
SERVERSPACE_TOKEN="$TMP_TEST_DIR/serverspace credentials/api-token"
mkdir -m 0700 "${SERVERSPACE_TOKEN%/*}"
(umask 077; printf 'fixture-serverspace-token-marker\n\n' > "$SERVERSPACE_TOKEN")

check_provider_credentials() {
    local case_name="$1" expected="$2" reason="$3"
    shift 3
    local dest="$TMP_TEST_DIR/provider-$case_name" status=0 leaked=no
    OUTPUT=$(env PATH="$MOCK_BIN:$PATH" COMPRESSION_LOG="$TMP_TEST_DIR/compression.log" \
        DB_PATH="$DB_FILE" ENV_FILE="$ENV_FILE" ASSETS_DIR="$ASSETS_DIR" \
        RECIPIENT_FILE="$RECIPIENT_FILE" BACKUP_DIR="$dest" DEPLOY_KEY="$DEPLOY_KEY_FILE" \
        TARGET_HOST="user@remote.primary" OFFSITE_HOST="" TMPDIR="$TMP_TEST_DIR/tmp" \
        "$@" bash "$SCRIPT_PATH" 2>&1) || status=$?
    assert_eq "$expected" "$status" "$case_name exit status"
    if [[ "$OUTPUT" = *fixture-token-marker* || "$OUTPUT" = *fixture-bootstrap-marker* ||
          "$OUTPUT" = *fixture-serverspace-token-marker* || "$OUTPUT" = *"$SERVERSPACE_TOKEN"* ]]; then
        leaked=yes
    fi
    assert_eq no "$leaked" "$case_name keeps fixture values out of logs"

    if [ "$expected" != 0 ]; then
        assert_contains "$OUTPUT" "$reason" "$case_name reports the invalid setting and reason"
        assert_eq 0 "$(find "$dest" -name '*.tar.zst.age' | wc -l)" "$case_name produces no archive"
        return
    fi
    if [ "$status" != 0 ]; then
        return
    fi

    local restore_output scratch source
    restore_output=$(PATH="$MOCK_BIN:$PATH" COMPRESSION_LOG="$TMP_TEST_DIR/compression.log" \
        TMPDIR="$TMP_TEST_DIR/tmp" bash "$RESTORE_PATH" "$dest"/*.tar.zst.age "$RECIPIENT_FILE")
    assert_contains "$restore_output" 'restore verified' "$case_name restores verified inventory"
    scratch=$(sed -n 's/^  scratch: *//p' <<< "$restore_output")
    local snapshot="$scratch/vpnctl-snap" sources=()
    if [ "$case_name" = configured ]; then
        sources=("$CLOUDING_TOKEN" "$CLOUDING_KEY")
    else
        local absent_status=0
        [ ! -e "$snapshot$CLOUDING_DIR" ] || absent_status=$?
        assert_eq 0 "$absent_status" "$case_name archive contains no Clouding credential paths"
    fi
    if [ "$case_name" = serverspace-only ]; then
        sources=("$SERVERSPACE_TOKEN")
        local env_status=0
        cmp -s -- "$ENV_FILE" "$snapshot$ENV_FILE" || env_status=$?
        assert_eq 0 "$env_status" 'Restored env retains the Serverspace settings'
    fi
    for source in "${sources[@]}"; do
        local extracted="$snapshot$source" compare_status=0
        cmp -s -- "$source" "$extracted" || compare_status=$?
        assert_eq 0 "$compare_status" "Restored ${source##*/} retains all original bytes"
        assert_eq 'regular file:600' "$(LC_ALL=C stat -c '%F:%a' -- "$extracted")" \
            "Restored ${source##*/} is a private regular file"
    done
}

TOKEN_SETTING="VPNCTLD_CLOUDING_TOKEN_FILE=$CLOUDING_TOKEN"
KEY_SETTING="VPNCTLD_CLOUDING_BOOTSTRAP_KEY=$CLOUDING_KEY"
check_provider_credentials unconfigured 0 ''
check_provider_credentials configured 0 '' "$TOKEN_SETTING" "$KEY_SETTING"
check_provider_credentials token-only 13 'VPNCTLD_CLOUDING_BOOTSTRAP_KEY must specify an absolute path' "$TOKEN_SETTING"
check_provider_credentials key-only 13 'VPNCTLD_CLOUDING_TOKEN_FILE must specify an absolute path' "$KEY_SETTING"
check_provider_credentials empty-setting 13 'VPNCTLD_CLOUDING_TOKEN_FILE must specify an absolute path' VPNCTLD_CLOUDING_TOKEN_FILE= "$KEY_SETTING"
check_provider_credentials literal-token 13 'VPNCTLD_CLOUDING_TOKEN_FILE must specify an absolute path' VPNCTLD_CLOUDING_TOKEN_FILE=fixture-token-marker "$KEY_SETTING"
check_provider_credentials parent-traversal 13 'without parent traversal' \
    "VPNCTLD_CLOUDING_TOKEN_FILE=$CLOUDING_DIR/../${CLOUDING_DIR##*/}/token" "$KEY_SETTING"
check_provider_credentials missing-token 13 'VPNCTLD_CLOUDING_TOKEN_FILE must point to a nonempty, readable regular file' \
    "VPNCTLD_CLOUDING_TOKEN_FILE=$CLOUDING_DIR/missing" "$KEY_SETTING"
check_provider_credentials directory-key 13 'VPNCTLD_CLOUDING_BOOTSTRAP_KEY must point to a nonempty, readable regular file' \
    "$TOKEN_SETTING" "VPNCTLD_CLOUDING_BOOTSTRAP_KEY=$CLOUDING_DIR"
check_provider_credentials empty-key 13 'VPNCTLD_CLOUDING_BOOTSTRAP_KEY must point to a nonempty, readable regular file' \
    "$TOKEN_SETTING" "VPNCTLD_CLOUDING_BOOTSTRAP_KEY=$KEY_DIR/empty"
ln -s "$CLOUDING_KEY" "$CLOUDING_DIR/symlink"
check_provider_credentials symlink-key 13 'cannot be a symlink' "$TOKEN_SETTING" "VPNCTLD_CLOUDING_BOOTSTRAP_KEY=$CLOUDING_DIR/symlink"
chmod 0640 "$CLOUDING_TOKEN"
check_provider_credentials shared-token 13 'VPNCTLD_CLOUDING_TOKEN_FILE file must have no group or other permissions' "$TOKEN_SETTING" "$KEY_SETTING"

SERVERSPACE_SETTING="VPNCTLD_SERVERSPACE_TOKEN_FILE=$SERVERSPACE_TOKEN"
PROJECT_SETTING=VPNCTLD_SERVERSPACE_PROJECT_ID=12345
printf 'VPNCTLD_SERVERSPACE_TOKEN_FILE="%s"\n%s\n' "$SERVERSPACE_TOKEN" "$PROJECT_SETTING" >> "$ENV_FILE"
check_provider_credentials serverspace-only 0 '' "$SERVERSPACE_SETTING" "$PROJECT_SETTING"
check_provider_credentials serverspace-literal-token 13 'VPNCTLD_SERVERSPACE_TOKEN_FILE must specify an absolute path' \
    VPNCTLD_SERVERSPACE_TOKEN_FILE=fixture-serverspace-token-marker "$PROJECT_SETTING"
check_provider_credentials serverspace-with-incomplete-clouding 13 'VPNCTLD_CLOUDING_TOKEN_FILE must specify an absolute path' \
    "$SERVERSPACE_SETTING" "$PROJECT_SETTING" "$KEY_SETTING"

echo ""
echo "=== Test Summary: $PASSED passed, $FAILED failed ==="
if [ "$FAILED" -gt 0 ]; then
    exit 1
fi
exit 0
