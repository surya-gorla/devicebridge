#!/bin/sh
# Authorized loopback-only DeviceBridge demo. No customer files, cloud or CI.
set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$repo_root"
work=$(mktemp -d /tmp/devicebridge-approval-smoke.XXXXXX)
device_pid=""
broker_pid=""
owner_dir=""
fixture=""
state_dir=""
cleanup() {
    if [ -n "$broker_pid" ]; then kill "$broker_pid" 2>/dev/null || true; wait "$broker_pid" 2>/dev/null || true; fi
    if [ -n "$device_pid" ]; then kill "$device_pid" 2>/dev/null || true; wait "$device_pid" 2>/dev/null || true; fi
    unset DEVICEBRIDGE_DEMO_DEVICE_TOKEN DEVICEBRIDGE_DEMO_MCP_TOKEN
    if [ -n "$fixture" ]; then rm -rf -- "$fixture"; fi
    if [ -n "$owner_dir" ]; then rm -rf -- "$owner_dir"; fi
    if [ -n "$state_dir" ]; then rm -rf -- "$state_dir"; fi
    rm -rf -- "$work"
}
trap cleanup EXIT

go build -o "$work/broker" ./cmd/demo-bridge
go build -o "$work/device" ./cmd/demo-device
go build -o "$work/client" ./cmd/demo-client
go build -o "$work/owner" ./cmd/demo-owner
owner_dir=$("$work/owner" -action init)
fixture=$("$work/device" -create-fixture)
state_dir=$("$work/device" -init-state -root "$fixture" -owner-dir "$owner_dir")
DEVICEBRIDGE_DEMO_DEVICE_TOKEN=$(openssl rand -hex 32)
DEVICEBRIDGE_DEMO_MCP_TOKEN=$(openssl rand -hex 32)
export DEVICEBRIDGE_DEMO_DEVICE_TOKEN DEVICEBRIDGE_DEMO_MCP_TOKEN

"$work/device" -root "$fixture" -owner-dir "$owner_dir" -state-dir "$state_dir" > "$work/device.log" 2>&1 &
device_pid=$!
sleep 1
"$work/broker" > "$work/broker.log" 2>&1 &
broker_pid=$!

connected=0
i=0
while [ "$i" -lt 30 ]; do
    if curl -fsS http://127.0.0.1:8092/demo-status 2>/dev/null | grep -q '"connected"'; then connected=1; break; fi
    sleep 1
    i=$((i+1))
done
if [ "$connected" -ne 1 ]; then echo BROKER_CONNECTION_FAILED; exit 1; fi
echo "1/10 DEVICE_CONNECT_PASS"

approval=$("$work/owner" -action approve -owner-dir "$owner_dir" -root "$fixture" -operation read -path hello.txt)
"$work/client" -mode read -path hello.txt -approval-file "$approval" > "$work/first.json"
if ! grep -q '46' "$work/first.json"; then echo APPROVED_READ_FAILED; exit 1; fi
echo "2/10 OWNER_APPROVED_READ_PASS"

if "$work/client" -mode read -path hello.txt -approval-file "$approval" > "$work/replay.out" 2>&1; then
    echo REPLAY_ACCEPTED; exit 1
fi
echo "3/10 REPLAY_DENIED_PASS"

another=$("$work/owner" -action approve -owner-dir "$owner_dir" -root "$fixture" -operation read -path hello.txt)
if "$work/client" -mode read -path wrong.txt -approval-file "$another" > "$work/path.out" 2>&1; then
    echo WRONG_PATH_ACCEPTED; exit 1
fi
echo "4/10 WRONG_PATH_DENIED_PASS"

list=$("$work/owner" -action approve -owner-dir "$owner_dir" -root "$fixture" -operation list -path .)
"$work/client" -mode list -path . -approval-file "$list" > "$work/list.json"
if ! grep -q 'hello.txt' "$work/list.json"; then echo APPROVED_LIST_FAILED; exit 1; fi
echo "5/10 OWNER_APPROVED_LIST_PASS"

kill "$broker_pid" 2>/dev/null || true
wait "$broker_pid" 2>/dev/null || true
broker_pid=""
sleep 1
"$work/broker" > "$work/broker-restarted.log" 2>&1 &
broker_pid=$!
connected=0
i=0
while [ "$i" -lt 30 ]; do
    if curl -fsS http://127.0.0.1:8092/demo-status 2>/dev/null | grep -q '"connected"'; then connected=1; break; fi
    sleep 1
    i=$((i+1))
done
if [ "$connected" -ne 1 ]; then echo RECONNECTION_FAILED; exit 1; fi
again=$("$work/owner" -action approve -owner-dir "$owner_dir" -root "$fixture" -operation read -path hello.txt)
"$work/client" -mode read -path hello.txt -approval-file "$again" > "$work/reconnected.json"
if ! grep -q '46' "$work/reconnected.json"; then echo READ_AFTER_RESTART_FAILED; exit 1; fi
echo "6/10 RECONNECT_AND_READ_PASS"

# Kill the DEVICE PROCESS, reopen the exact same durable authorization state,
# and prove that previously consumed grants remain refused.
kill "$device_pid" 2>/dev/null || true
wait "$device_pid" 2>/dev/null || true
device_pid=""
i=0
while [ "$i" -lt 30 ]; do
    if curl -fsS http://127.0.0.1:8092/demo-status 2>/dev/null | grep -q '"offline"'; then break; fi
    sleep 1
    i=$((i+1))
done
"$work/device" -root "$fixture" -owner-dir "$owner_dir" -state-dir "$state_dir" > "$work/device-restarted.log" 2>&1 &
device_pid=$!
connected=0
i=0
while [ "$i" -lt 30 ]; do
    if curl -fsS http://127.0.0.1:8092/demo-status 2>/dev/null | grep -q '"connected"'; then connected=1; break; fi
    sleep 1
    i=$((i+1))
done
if [ "$connected" -ne 1 ]; then echo DEVICE_RESTART_FAILED; exit 1; fi
if "$work/client" -mode read -path hello.txt -approval-file "$again" > "$work/restart-replay.out" 2>&1; then
    echo REPLAY_ACCEPTED_AFTER_DEVICE_RESTART; exit 1
fi
fresh=$("$work/owner" -action approve -owner-dir "$owner_dir" -root "$fixture" -operation read -path hello.txt)
"$work/client" -mode read -path hello.txt -approval-file "$fresh" > "$work/after-device-restart.json"
if ! grep -q '46' "$work/after-device-restart.json"; then echo DEVICE_RESTART_FRESH_GRANT_FAILED; exit 1; fi
echo "7/10 DEVICE_RESTART_REPLAY_DENIED_AND_NEW_APPROVAL_PASS"

# The owner can revoke only with the device stopped and the bbolt file unlocked.
kill "$device_pid" 2>/dev/null || true
wait "$device_pid" 2>/dev/null || true
device_pid=""
"$work/device" -revoke-state -root "$fixture" -owner-dir "$owner_dir" -state-dir "$state_dir" > "$work/revoke-result"
if ! grep -q 'SYNTHETIC_DEVICE_OWNER_REVOCATION_PERSISTED' "$work/revoke-result"; then echo REVOCATION_COMMIT_FAILED; exit 1; fi
if "$work/device" -root "$fixture" -owner-dir "$owner_dir" -state-dir "$state_dir" > "$work/revoked-device.log" 2>&1; then
    echo REVOKED_DEVICE_STARTED; exit 1
fi
if ! grep -q 'permission state unavailable or revoked' "$work/revoked-device.log"; then echo UNEXPECTED_REVOKED_DEVICE_FAILURE; exit 1; fi
echo "8/10 REVOCATION_PERSISTS_ACROSS_DEVICE_STARTUP"

# Missing history is never reset. Move only our own test DB; do not touch user files.
mv "$state_dir/permissions.db" "$state_dir/permission-history.saved"
if "$work/device" -root "$fixture" -owner-dir "$owner_dir" -state-dir "$state_dir" > "$work/missing-state.log" 2>&1; then
    echo MISSING_PERMISSION_STATE_RECREATED; exit 1
fi
if [ -e "$state_dir/permissions.db" ]; then echo PERMISSIONS_DB_WAS_RECREATED; exit 1; fi
if ! grep -q 'permission history unavailable' "$work/missing-state.log"; then echo UNEXPECTED_MISSING_DB_FAILURE; exit 1; fi
echo "9/10 MISSING_STATE_FAILS_CLOSED"

# Corrupt (rather than deleted) state is also refused without replacement.
printf 'invalid-bbolt-database-content' > "$state_dir/permissions.db"
chmod 600 "$state_dir/permissions.db"
if "$work/device" -root "$fixture" -owner-dir "$owner_dir" -state-dir "$state_dir" > "$work/corrupt-state.log" 2>&1; then
    echo CORRUPT_PERMISSION_STATE_ACCEPTED; exit 1
fi
if ! grep -q 'permission history unavailable' "$work/corrupt-state.log"; then echo UNEXPECTED_CORRUPT_DB_FAILURE; exit 1; fi
echo "10/10 CORRUPT_STATE_FAILS_CLOSED"
echo "DEVICEBRIDGE_DURABLE_PERMISSION_SMOKE_PASS"
