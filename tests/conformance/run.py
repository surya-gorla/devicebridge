#!/usr/bin/env python3
"""Local MCP behavioral parity checks for the DeviceBridge Go and Rust gateways.

This test suite operates only on loopback, never initiates remote device actions,
and avoids using test throughput as a production capacity claim.
"""
import json
import sys
import urllib.error
import urllib.request

TARGETS = ("http://127.0.0.1:8080", "http://127.0.0.1:8081")

CASES = [
    ("initialize", {"jsonrpc":"2.0", "id":1, "method":"initialize",
                    "params":{"protocolVersion":"2025-06-18"}}, 200),
    ("ping", {"jsonrpc":"2.0", "id":2, "method":"ping"}, 200),
    ("list", {"jsonrpc":"2.0", "id":3, "method":"tools/list"}, 200),
    ("call", {"jsonrpc":"2.0", "id":4, "method":"tools/call",
              "params":{"name":"devicebridge_status", "arguments":{}}}, 200),
    ("unknown tool", {"jsonrpc":"2.0", "id":5, "method":"tools/call",
                      "params":{"name":"run_shell"}}, 200),
    ("unknown method", {"jsonrpc":"2.0", "id":6, "method":"admin/delete"}, 200),
    ("tool args denied", {"jsonrpc":"2.0", "id":7, "method":"tools/call",
                          "params":{"name":"devicebridge_status","arguments":{"path":"/"}}}, 200),
    ("missing version", {"jsonrpc":"2.0", "id":8, "method":"initialize", "params":{}}, 200),
    ("invalid rpc", {"jsonrpc":"1.0", "id":9, "method":"ping"}, 200),
    ("notification", {"jsonrpc":"2.0", "method":"notifications/initialized"}, 202),
]

def send(base, payload):
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        base + "/mcp",
        data=body,
        headers={"Content-Type":"application/json", "Accept":"application/json, text/event-stream"},
        method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            content = resp.read()
            return resp.status, json.loads(content) if content else None
    except urllib.error.HTTPError as exc:
        content = exc.read()
        try:
            value = json.loads(content)
        except (ValueError, UnicodeDecodeError):
            value = None
        return exc.code, value

def normalize(payload):
    if isinstance(payload, dict):
        return {k: normalize(v) for k, v in payload.items()
                if k != "serverInfo"}
    if isinstance(payload, list):
        return [normalize(v) for v in payload]
    return payload

def main():
    successes = 0
    for name, payload, expected_code in CASES:
        results = [send(target, payload) for target in TARGETS]
        if any(code != expected_code for code, _ in results):
            raise AssertionError(f"{name}: unexpected status {results}")
        if normalize(results[0][1]) != normalize(results[1][1]):
            raise AssertionError(f"{name}: Go/Rust result mismatch: {results}")
        successes += 1
        print(f"PASS {name}")
    print(f"PASS {successes} Go/Rust protocol parity scenarios (loopback)")
    return 0

if __name__ == "__main__":
    sys.exit(main())
