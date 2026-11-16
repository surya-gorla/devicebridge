"""Semantic security checks for the synthetic, loopback-only legacy MCP gateways.

Matching Go/Rust outputs is insufficient: both may regress in the same way.
This module never prints response bodies, file contents, tokens or paths.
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


def assert_security_contract(case_name, response):
    """Fail if both gateways accept a forbidden RPC or advertise an unsafe tool."""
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


def _assert_status_tool_only(response):
    result = response.get("result")
    tools = result.get("tools") if isinstance(result, dict) else None
    if (not isinstance(tools, list) or len(tools) != 1
            or not isinstance(tools[0], dict)
            or tools[0].get("name") != "devicebridge_status"):
        raise AssertionError("list: local gateway advertised an unexpected tool")


def _assert_static_status_only(case_name, response):
    result = response.get("result")
    content = result.get("content") if isinstance(result, dict) else None
    if content != [{"type": "text", "text": STATUS_TEXT}]:
        raise AssertionError(f"{case_name}: unexpected static status response")
