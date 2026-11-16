"""Independent offline regression checks; no Go/Rust process or network needed."""
import unittest
from unittest.mock import patch

import run

from security_contract import ERROR_CODES, STATUS_TEXT, assert_security_contract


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
        safe = {"jsonrpc": "2.0", "result": {"tools": [{"name": "devicebridge_status"}]}}
        assert_security_contract("list", safe)
        for tools in ([], [{"name": "run_shell"}],
                      [{"name": "devicebridge_status"}, {"name": "read_text_file"}]):
            with self.subTest(tools=tools):
                with self.assertRaises(AssertionError):
                    assert_security_contract("list", {"jsonrpc": "2.0", "result": {"tools": tools}})

    def test_only_fixed_static_status_result_is_accepted(self):
        result = {"jsonrpc": "2.0", "result": {"content": [{"type": "text", "text": STATUS_TEXT}]}}
        assert_security_contract("call", result)
        assert_security_contract("call without arguments", result)
        with self.assertRaises(AssertionError):
            assert_security_contract("call", {"jsonrpc": "2.0", "result": {"content": ["unexpected private data"]}})

    def test_runner_rejects_two_identically_unsafe_gateway_results(self):
        fixture = ("unknown tool", run.rpc("tools/call", 11, {"name": "run_shell"}), 200, {})
        unsafe = {"jsonrpc": "2.0", "id": 11, "result": {"content": "shell executed"}}
        with patch.object(run, "CASES", [fixture]), patch.object(run, "send", return_value=(200, unsafe)):
            with self.assertRaisesRegex(AssertionError, "required JSON-RPC denial"):
                run.main()
        safe = error_response(-32602)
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
        fixture = ("ping numeric id", run.rpc("ping", 4), 200, {})
        one = {"jsonrpc": "2.0", "result": {"content": secret}}
        two = {"jsonrpc": "2.0", "result": {"content": "other"}}
        with patch.object(run, "CASES", [fixture]), patch.object(
            run, "send", side_effect=[(200, one), (200, two)]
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
            "result": {"protocolVersion": "2026-07-28", "data": secret},
        }
        with patch.object(run, "CASES", [fixture]), patch.object(
            run, "send", return_value=(200, response)
        ):
            with self.assertRaisesRegex(AssertionError, "expected legacy protocol version") as err:
                run.main()
        self.assertNotIn(secret, str(err.exception))
        self.assertNotIn("data", str(err.exception))


if __name__ == "__main__":
    unittest.main()
