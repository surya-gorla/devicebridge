"""Independent offline regression checks; no Go/Rust process or network needed."""
import unittest
from unittest.mock import patch

import run

from security_contract import ERROR_CODES, STATUS_TEXT, STATUS_TOOL, assert_security_contract


def error_response(code):
    return {"jsonrpc": "2.0", "id": 1, "error": {"code": code, "message": "denied"}}


class SecurityContractTests(unittest.TestCase):
    def test_all_required_denials_are_recognized(self):
        for name, code in ERROR_CODES.items():
            with self.subTest(name=name):
                assert_security_contract(name, error_response(code))

    def test_identical_unsafe_success_is_not_parity_success(self):
        accepted = {"jsonrpc": "2.0", "id": 11,
                    "result": {"content": [{"type": "text", "text": "ran shell"}]}}
        for name in ("unknown tool", "unknown method", "tool args denied"):
            with self.subTest(name=name):
                with self.assertRaisesRegex(AssertionError, "required JSON-RPC denial"):
                    assert_security_contract(name, accepted)

    def test_wrong_code_or_success_field_denied(self):
        for response in (error_response(-32601), {**error_response(-32602), "result": {}},
                         {"jsonrpc": "2.0", "error": {"code": True}}):
            with self.subTest(response=response):
                with self.assertRaises(AssertionError):
                    assert_security_contract("unknown tool", response)

    def test_only_status_tool_may_be_listed(self):
        safe = {"jsonrpc": "2.0", "result": {"tools": [STATUS_TOOL]}}
        assert_security_contract("list", safe)
        for tools in ([], [{"name": "run_shell"}],
                      [{"name": "devicebridge_status"}, {"name": "read_text_file"}],
                      [{**STATUS_TOOL, "dangerous": "anything"}],
                      [{**STATUS_TOOL, "inputSchema": {"type": "object"}}]):
            with self.subTest(tools=tools):
                with self.assertRaises(AssertionError):
                    assert_security_contract("list", {"jsonrpc": "2.0", "result": {"tools": tools}})

    def test_only_fixed_static_status_result_is_accepted(self):
        result = {"jsonrpc": "2.0", "result": {"content": [{"type": "text", "text": STATUS_TEXT}]}}
        assert_security_contract("call", result)
        assert_security_contract("call without arguments", result)
        for bad in ({"content": ["unexpected private data"]},
                    {"content": result["result"]["content"], "debug": "secret"}):
            with self.assertRaises(AssertionError):
                assert_security_contract("call", {"jsonrpc": "2.0", "result": bad})

    def test_runner_rejects_two_identically_unsafe_gateway_results(self):
        fixture = ("unknown tool", run.rpc("tools/call", 11, {"name": "run_shell"}), 200, {})
        unsafe = {"jsonrpc": "2.0", "id": 11, "result": {"content": "shell executed"}}
        with patch.object(run, "CASES", [fixture]), patch.object(run, "send", return_value=(200, unsafe)):
            with self.assertRaisesRegex(AssertionError, "required JSON-RPC denial"):
                run.main()
        safe = {**error_response(-32602), "id": 11}
        with patch.object(run, "CASES", [fixture]), patch.object(run, "send", return_value=(200, safe)):
            self.assertEqual(run.main(), 0)

    def test_required_denial_names_exist_in_live_runner_fixtures(self):
        names = [name for name, _, _, _ in run.CASES]
        self.assertEqual(len(names), len(set(names)))
        self.assertTrue(set(ERROR_CODES).issubset(set(names)))

    def test_no_response_bodies_echoed_in_failures(self):
        secret = "sensitive-data-must-never-appear-in-test-failure"
        with self.assertRaises(AssertionError) as err:
            assert_security_contract("unknown tool", {"result": {"content": secret}})
        self.assertNotIn(secret, str(err.exception))

    def test_runner_http_error_never_logs_response_body(self):
        secret = "SYNTHETIC_PRIVATE_CONTENT_MUST_NOT_APPEAR"
        fixture = ("ping numeric id", run.rpc("ping", 4), 200, {})
        response = {"jsonrpc": "2.0", "error": {"code": -32600, "secret": secret}}
        with patch.object(run, "CASES", [fixture]), patch.object(
            run, "send", return_value=(403, response)
        ):
            with self.assertRaisesRegex(AssertionError, "expected HTTP 200") as err:
                run.main()
        self.assertNotIn(secret, str(err.exception))
        self.assertIn("statuses [403, 403]", str(err.exception))

    def test_runner_language_mismatch_never_logs_response_body(self):
        secret = "SYNTHETIC_RESPONSE_DIFFERENCE_PRIVATE"
        fixture = ("GET unsupported", None, 405, {"$METHOD": "GET"})
        one = {"synthetic": secret}
        two = {"synthetic": "other"}
        with patch.object(run, "CASES", [fixture]), patch.object(
            run, "send", side_effect=[(405, one), (405, two)]
        ):
            with self.assertRaisesRegex(AssertionError, "Go/Rust response mismatch") as err:
                run.main()
        self.assertNotIn(secret, str(err.exception))
        self.assertNotIn("other", str(err.exception))

    def test_runner_unsupported_initialize_never_logs_response_body(self):
        secret = "SYNTHETIC_INITIALIZE_SECRET_MUST_NOT_APPEAR"
        fixture = (
            "initialize unsupported negotiates legacy",
            run.rpc("initialize", 3, {"protocolVersion": "2026-07-28"}),
            200, {},
        )
        response = {
            "jsonrpc": "2.0",
            "id": 3,
            "result": {"protocolVersion": "2026-07-28", "data": secret},
        }
        with patch.object(run, "CASES", [fixture]), patch.object(
            run, "send", return_value=(200, response)
        ):
            with self.assertRaises(AssertionError) as err:
                run.main()
        self.assertNotIn(secret, str(err.exception))
        self.assertNotIn("data", str(err.exception))

    def test_same_wrong_id_from_both_gateways_must_fail(self):
        fixture = ("ping numeric id", run.rpc("ping", 4), 200, {})
        wrong = {"jsonrpc": "2.0", "id": 9, "result": {}}
        with patch.object(run, "CASES", [fixture]), patch.object(run, "send", return_value=(200, wrong)):
            with self.assertRaisesRegex(AssertionError, "response ID mismatch"):
                run.main()
        for incorrect in (True, "4", None):
            with self.subTest(id=incorrect):
                with self.assertRaisesRegex(AssertionError, "response ID mismatch"):
                    assert_security_contract(fixture[0], {**wrong, "id": incorrect}, fixture[1], 200)

    def test_both_gateways_exposing_ping_payload_are_caught_without_logging_it(self):
        fixture = ("ping numeric id", run.rpc("ping", 4), 200, {})
        private = "SIMULATED_PRIVATE_FILE_BYTES_123"
        unsafe = {"jsonrpc": "2.0", "id": 4, "result": {"debug": private}}
        with patch.object(run, "CASES", [fixture]), patch.object(run, "send", return_value=(200, unsafe)):
            with self.assertRaisesRegex(AssertionError, "nonempty ping") as error:
                run.main()
        self.assertNotIn(private, str(error.exception))

    def test_initialize_cannot_advertise_other_tools_or_hidden_metadata(self):
        fixture = ("initialize 2025-06-18", run.rpc("initialize", 1, {"protocolVersion": "2025-06-18"}), 200, {})
        safe = {"jsonrpc": "2.0", "id": 1, "result": {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "devicebridge-go", "version": "0.1.1"},
        }}
        assert_security_contract(fixture[0], safe, fixture[1], 200)
        for altered in (
            {**safe["result"], "capabilities": {"tools": {}, "resources": {}}},
            {**safe["result"], "serverInfo": {"name": "hostname-private", "version": "0.1.1"}},
            {**safe["result"], "debug": "sensitive user paths"},
        ):
            with self.assertRaises(AssertionError):
                assert_security_contract(fixture[0], {**safe, "result": altered}, fixture[1], 200)

    def test_all_successful_legacy_fixtures_accept_exact_safe_responses(self):
        for name, payload, status, _ in run.CASES:
            if status != 200 or name in ERROR_CODES:
                continue
            with self.subTest(name=name):
                request_id = payload["id"]
                method = payload["method"]
                if method == "ping":
                    result = {}
                elif method == "initialize":
                    version = payload["params"]["protocolVersion"]
                    result = {
                        "protocolVersion": version if version != "2026-07-28" else "2025-11-25",
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": "devicebridge-rust", "version": "0.1.1"},
                    }
                elif method == "tools/list":
                    result = {"tools": [STATUS_TOOL]}
                else:
                    result = {"content": [{"type": "text", "text": STATUS_TEXT}]}
                response = {"jsonrpc": "2.0", "id": request_id, "result": result}
                assert_security_contract(name, response, payload, status)

    def test_extraneous_rpc_fields_and_notification_bodies_denied(self):
        fixture = ("ping numeric id", run.rpc("ping", 4), 200, {})
        for extra in ({"secret": "private"}, {"error": {"code": -1}}):
            with self.assertRaises(AssertionError):
                assert_security_contract(fixture[0], {"jsonrpc": "2.0", "id": 4, "result": {}, **extra}, fixture[1], 200)
        with self.assertRaisesRegex(AssertionError, "notification returned unexpected data"):
            assert_security_contract("notification", {"private": "user data"}, run.rpc("notifications/initialized", with_id=False), 202)


if __name__ == "__main__":
    unittest.main()
