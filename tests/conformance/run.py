#!/usr/bin/env python3
"""Expanded local-only, language-neutral black-box MCP legacy protocol tests.

This deliberately does NOT claim modern 2026-07-28 MCP compatibility.
Use isolated loopback Go/Rust gateways on ports 8080 and 8081.
"""
import json
import sys
import urllib.error
import urllib.request

from security_contract import assert_security_contract

TARGETS = ("http://127.0.0.1:8080", "http://127.0.0.1:8081")
ACCEPT = "application/json, text/event-stream"

def rpc(method, id=1, params=None, with_id=True):
    v = {"jsonrpc": "2.0", "method": method}
    if with_id:
        v["id"] = id
    if params is not None:
        v["params"] = params
    return v

CASES = [
    ("initialize 2025-06-18", rpc("initialize", 1, {"protocolVersion":"2025-06-18"}), 200, {}),
    ("initialize 2025-11-25", rpc("initialize", 2, {"protocolVersion":"2025-11-25"}), 200, {}),
    ("initialize unsupported negotiates legacy", rpc("initialize", 3, {"protocolVersion":"2026-07-28"}), 200, {}),
    ("ping numeric id", rpc("ping", 4), 200, {}),
    ("ping string id", rpc("ping", "req-5"), 200, {}),
    ("ping null id", rpc("ping", None), 200, {}),
    ("ping negative id", rpc("ping", -7), 200, {}),
    ("list", rpc("tools/list", 8), 200, {}),
    ("call", rpc("tools/call", 9, {"name":"devicebridge_status", "arguments":{}}), 200, {}),
    ("call without arguments", rpc("tools/call", 10, {"name":"devicebridge_status"}), 200, {}),
    ("unknown tool", rpc("tools/call", 11, {"name":"run_shell"}), 200, {}),
    ("unknown method", rpc("admin/delete", 12), 200, {}),
    ("tool args denied", rpc("tools/call", 13, {"name":"devicebridge_status","arguments":{"path":"/"}}), 200, {}),
    ("missing initialize version", rpc("initialize", 14, {}), 200, {}),
    ("notification", rpc("notifications/initialized", with_id=False), 202, {}),
    ("other notification", rpc("notifications/example", with_id=False), 202, {}),
    ("ping without id denied", rpc("ping", with_id=False), 400, {}),
    ("invalid rpc revision", {"jsonrpc":"1.0","id":16,"method":"ping"}, 400, {}),
    ("invalid boolean id", rpc("ping", True), 400, {}),
    ("invalid array id", rpc("ping", ["bad"]), 400, {}),
    ("legacy MCP header", rpc("ping", 19), 200, {"MCP-Protocol-Version":"2025-11-25"}),
    ("unsupported MCP header", rpc("ping", 20), 400, {"MCP-Protocol-Version":"2026-07-28"}),
    ("MIME with charset", rpc("ping", 21), 200, {"Content-Type":"application/json; charset=utf-8"}),
    ("spoofed MIME", rpc("ping", 22), 415, {"Content-Type":"text/plain;application/json"}),
    ("plain MIME", rpc("ping", 23), 415, {"Content-Type":"text/plain"}),
    ("missing Accept", rpc("ping", 24), 406, {"Accept":None}),
    ("only JSON accepted", rpc("ping", 25), 406, {"Accept":"application/json"}),
    ("only event stream accepted", rpc("ping", 26), 406, {"Accept":"text/event-stream"}),
    ("valid same origin", rpc("ping", 27), 200, {"Origin":"$SAME_ORIGIN"}),
    ("evil origin", rpc("ping", 28), 403, {"Origin":"http://evil.test"}),
    ("null origin", rpc("ping", 29), 403, {"Origin":"null"}),
    ("wrong origin port", rpc("ping", 30), 403, {"Origin":"http://127.0.0.1:9999"}),
    ("spoofed Host", rpc("ping", 31), 403, {"Host":"evil.test"}),
    ("malformed JSON", b'{"jsonrpc":', 400, {}),
    ("valid JSON array unsupported", b'[]', 400, {}),
    ("valid JSON scalar unsupported", b'42', 400, {}),
    ("invalid JSON-RPC method type", b'{"jsonrpc":"2.0","id":34,"method":5}', 400, {}),
    ("oversized body", b'x' * (1048576 + 32), 413, {}),
    ("GET unsupported", None, 405, {"$METHOD":"GET"}),
]

def send(base, payload, extras):
    headers = {"Content-Type":"application/json", "Accept":ACCEPT}
    for key, value in extras.items():
        if key.startswith("$"):
            continue
        if value is None:
            headers.pop(key, None)
        else:
            headers[key] = base if value == "$SAME_ORIGIN" else value
    data = payload if isinstance(payload, bytes) else (
        json.dumps(payload).encode("utf-8") if payload is not None else None
    )
    method = extras.get("$METHOD", "POST")
    req = urllib.request.Request(base + "/mcp", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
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
        return {k:normalize(v) for k,v in payload.items() if k!="serverInfo"}
    if isinstance(payload, list):
        return [normalize(v) for v in payload]
    return payload

def main():
    passed=0
    for name, payload, expected, extras in CASES:
        results=[send(target,payload,extras) for target in TARGETS]
        if any(code!=expected for code,_ in results):
            # Never print response bodies: a broken gateway might return
            # private file data or credentials in place of an error.
            statuses = [code for code, _ in results]
            raise AssertionError(f"{name}: expected HTTP {expected}, got statuses {statuses}")
        for _, body in results:
            assert_security_contract(name, body, payload, expected)
        if normalize(results[0][1]) != normalize(results[1][1]):
            # Only a discrepancy is reported, not raw response payloads.
            raise AssertionError(f"{name}: Go/Rust response mismatch (contents redacted)")
        if isinstance(payload,dict) and payload.get("method")=="initialize" and (
            payload.get("params") or {}
        ).get("protocolVersion")=="2026-07-28":
            body = results[0][1]
            if (not isinstance(body, dict) or not isinstance(body.get("result"), dict)
                    or body["result"].get("protocolVersion") != "2025-11-25"):
                raise AssertionError(
                    f"{name}: expected legacy protocol version (response contents redacted)"
                )
        passed+=1
        print(f"PASS {name}")
    print(f"PASS {passed} equivalent Go/Rust legacy MCP scenarios")
    return 0

if __name__=="__main__":
    sys.exit(main())
