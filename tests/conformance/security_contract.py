"""Semantic security checks for the synthetic, loopback-only legacy MCP gateways.

Matching Go/Rust outputs is insufficient: both may regress in the same way.
Never interpolate an untrusted response into a diagnostic.
"""

ERROR_CODES = {
    "unknown tool": -32602,
    "unknown method": -32601,
    "tool args denied": -32602,
    "missing initialize version": -32602,
    "ping without id denied": -32600,
    "invalid rpc revision": -32600,
    "invalid boolean id": -32600,
    "invalid array id": -32600,
    "malformed JSON": -32700,
    "valid JSON array unsupported": -32600,
    "valid JSON scalar unsupported": -32600,
    "invalid JSON-RPC method type": -32600,
}

STATUS_TEXT = "DeviceBridge gateway ready (local development only; no devices connected)"
STATUS_TOOL = {
    "name": "devicebridge_status",
    "description": "Return static gateway readiness; never touches a computer.",
    "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
}
LEGACY_VERSIONS = frozenset({"2025-03-26", "2025-06-18", "2025-11-25"})


def assert_security_contract(case_name, response, request=None, http_status=None):
    """Enforce denied operations and exact, non-sensitive responses.

    `request` is the synthetic test payload, never an arbitrary customer request.
    `http_status` is the status already checked by the runner. Both optional
    arguments preserve focused offline checks without a live HTTP gateway.
    """
    if case_name in ERROR_CODES:
        expected = ERROR_CODES[case_name]
        if (not isinstance(response, dict) or response.get("jsonrpc") != "2.0"
                or "result" in response or not isinstance(response.get("error"), dict)
                or type(response["error"].get("code")) is not int
                or response["error"]["code"] != expected):
            raise AssertionError(f"{case_name}: required JSON-RPC denial was not returned")
    elif case_name in ("list", "call", "call without arguments"):
        if not isinstance(response, dict) or response.get("jsonrpc") != "2.0":
            raise AssertionError(f"{case_name}: invalid JSON-RPC response envelope")
        if "error" in response:
            raise AssertionError(f"{case_name}: expected a safe successful response")
        if case_name == "list":
            _assert_status_tool_only(response)
        else:
            _assert_static_status_only(case_name, response)

    # The legacy gateway has *no* production identity or computer permissions.
    # Check the entire successful response, not merely Go/Rust parity. A common
    # regression must not leak extra fields, misroute IDs, or add capabilities.
    if http_status == 200 and isinstance(request, dict) and "id" in request:
        if not isinstance(response, dict) or response.get("jsonrpc") != "2.0":
            raise AssertionError(f"{case_name}: expected a JSON-RPC response")
        if "id" not in response or type(response["id"]) is not type(request["id"]) or response["id"] != request["id"]:
            raise AssertionError(f"{case_name}: JSON-RPC response ID mismatch (redacted)")
        if ("result" in response) == ("error" in response):
            raise AssertionError(f"{case_name}: JSON-RPC result/error envelope invalid")
        if set(response) != ({"jsonrpc", "id", "error"} if "error" in response else {"jsonrpc", "id", "result"}):
            raise AssertionError(f"{case_name}: unexpected JSON-RPC response fields")
        if "error" not in response:
            if request.get("method") == "ping":
                if response["result"] != {}:
                    raise AssertionError(f"{case_name}: nonempty ping response")
            elif request.get("method") == "initialize":
                _assert_safe_initialize(case_name, request, response["result"])
            elif request.get("method") == "tools/list":
                _assert_status_tool_only(response)
            elif request.get("method") == "tools/call":
                _assert_static_status_only(case_name, response)
    if http_status == 202 and response is not None:
        raise AssertionError(f"{case_name}: notification returned unexpected data")


def _assert_safe_initialize(case_name, request, result):
    params = request.get("params")
    version = params.get("protocolVersion") if isinstance(params, dict) else None
    expected_version = version if version in LEGACY_VERSIONS else "2025-11-25"
    if (not isinstance(result, dict) or set(result) != {"protocolVersion", "capabilities", "serverInfo"}
            or result["protocolVersion"] != expected_version
            or result["capabilities"] != {"tools": {"listChanged": False}}):
        raise AssertionError(f"{case_name}: unsafe or incorrect initialize capabilities")
    info = result["serverInfo"]
    if (not isinstance(info, dict) or set(info) != {"name", "version"}
            or info["name"] not in ("devicebridge-go", "devicebridge-rust")
            or info["version"] != "0.1.1"):
        raise AssertionError(f"{case_name}: unexpected legacy gateway identity metadata")


def _assert_status_tool_only(response):
    result = response.get("result")
    if not isinstance(result, dict) or result != {"tools": [STATUS_TOOL]}:
        raise AssertionError("list: local gateway advertised an unexpected tool or metadata")


def _assert_static_status_only(case_name, response):
    result = response.get("result")
    if result != {"content": [{"type": "text", "text": STATUS_TEXT}]}:
        raise AssertionError(f"{case_name}: unexpected static status response")
