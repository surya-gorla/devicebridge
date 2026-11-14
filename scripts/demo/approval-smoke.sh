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
cleanup() {
    if [ -n "$broker_pid" ]; then kill "$broker_pid" 2>/dev/null || true; wait "$broker_pid" 2>/dev/null || true; fi
    if [ -n "$device_pid" ]; then kill "$device_pid" 2>/dev/null || true; wait "$device_pid" 2>/dev/null || true; fi
    unset DEVICEBRIDGE_DEMO_DEVICE_TOKEN DEVICEBRIDGE_DEMO_MCP_TOKEN
    if [ -n "$fixture" ]; then rm -rf -- "$fixture"; fi
    if [ -n "$owner_dir" ]; then rm -rf -- "$owner_dir"; fi
    rm -rf -- "$work"
}
trap cleanup EXIT

go build -o "$work/broker" ./cmd/demo-bridge
go build -o "$work/device" ./cmd/demo-device
go build -o "$work/client" ./cmd/demo-client
go build -o "$work/owner" ./cmd/demo-owner
owner_dir=$("$work/owner" -action init)
fixture=$("$work/device" -create-fixture)
DEVICEBRIDGE_DEMO_DEVICE_TOKEN=$(openssl rand -hex 32)
DEVICEBRIDGE_DEMO_MCP_TOKEN=$(openssl rand -hex 32)
export DEVICEBRIDGE_DEMO_DEVICE_TOKEN DEVICEBRIDGE_DEMO_MCP_TOKEN

"$work/device" -root "$fixture" -owner-dir "$owner_dir" > "$work/device.log" 2>&1 &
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
echo "1/6 DEVICE_CONNECT_PASS"

approval=$("$work/owner" -action approve -owner-dir "$owner_dir" -root "$fixture" -operation read -path hello.txt)
"$work/client" -mode read -path hello.txt -approval-file "$approval" > "$work/first.json"
if ! grep -q '46' "$work/first.json"; then echo APPROVED_READ_FAILED; exit 1; fi
echo "2/6 OWNER_APPROVED_READ_PASS"

if "$work/client" -mode read -path hello.txt -approval-file "$approval" > "$work/replay.out" 2>&1; then
    echo REPLAY_ACCEPTED; exit 1
fi
echo "3/6 REPLAY_DENIED_PASS"

another=$("$work/owner" -action approve -owner-dir "$owner_dir" -root "$fixture" -operation read -path hello.txt)
if "$work/client" -mode read -path wrong.txt -approval-file "$another" > "$work/path.out" 2>&1; then
    echo WRONG_PATH_ACCEPTED; exit 1
fi
echo "4/6 WRONG_PATH_DENIED_PASS"

list=$("$work/owner" -action approve -owner-dir "$owner_dir" -root "$fixture" -operation list -path .)
"$work/client" -mode list -path . -approval-file "$list" > "$work/list.json"
if ! grep -q 'hello.txt' "$work/list.json"; then echo APPROVED_LIST_FAILED; exit 1; fi
echo "5/6 OWNER_APPROVED_LIST_PASS"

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
echo "6/6 RECONNECT_AND_READ_PASS"
echo "DEVICEBRIDGE_OWNER_APPROVAL_SYNTHETIC_SMOKE_PASS"
