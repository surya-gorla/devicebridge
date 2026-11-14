import unittest
from dataclasses import replace

from model import Scenario, calculate, validate


class FinancialScenarioTests(unittest.TestCase):
    def test_default_never_claims_profit_without_rate_or_egress(self):
        r = calculate(Scenario())
        self.assertIsNone(r["illustrative_contribution_before_unmodeled_costs_usd"])
        self.assertIsNone(r["instance_count"])
        self.assertIsNone(r["network_shadow_reserve_usd"])
        self.assertEqual(r["buyers"], 200)
        self.assertEqual(r["monthly_topup_revenue_usd"], 400.0)
        self.assertEqual(r["published_instance_730h_rate_usd"], 4.76)

    def test_charge_count_includes_retries_and_paid_topups(self):
        s = Scenario(active_users=1000, free_ops_used_per_user=4000,
                     conversion=0.10, extra_attempt_multiplier=1.05)
        r = calculate(s)
        self.assertEqual(r["buyers"], 100)
        self.assertEqual(r["customer_completed_operations"], 5_000_000)
        self.assertEqual(r["gateway_attempts_including_retries"], 5_250_000)

    def test_explicit_scenario_gives_only_provisional_contribution(self):
        s = Scenario(active_users=1000, free_ops_used_per_user=1000,
                     conversion=0.05, rated_rps_per_instance=50,
                     egress_usd_per_gb=0.05)
        r = calculate(s)
        self.assertIsNotNone(r["instance_count"])
        self.assertIsNotNone(r["illustrative_contribution_before_unmodeled_costs_usd"])
        self.assertIn("NOT VALIDATED AGENT37", r["capacity_source"])
        self.assertGreater(len(r["missing_or_unverified_costs"]), 0)

    def test_large_payload_increases_network_cost(self):
        base = Scenario(rated_rps_per_instance=50, egress_usd_per_gb=0.05)
        low = calculate(replace(base, payload_kib=50))
        high = calculate(replace(base, payload_kib=5120))
        self.assertGreater(high["network_shadow_reserve_usd"], low["network_shadow_reserve_usd"])
        self.assertLess(high["illustrative_contribution_before_unmodeled_costs_usd"],
                        low["illustrative_contribution_before_unmodeled_costs_usd"])

    def test_free_tier_cannot_be_exceeded(self):
        with self.assertRaises(ValueError):
            validate(Scenario(free_ops_used_per_user=4001))
        with self.assertRaises(ValueError):
            validate(Scenario(conversion=1.01))
        with self.assertRaises(ValueError):
            validate(Scenario(extra_attempt_multiplier=0.99))

    def test_idle_accounts_still_need_gateway_allocation(self):
        r = calculate(Scenario(active_users=100, conversion=0, free_ops_used_per_user=0,
                               rated_rps_per_instance=50, egress_usd_per_gb=0))
        self.assertEqual(r["instance_count"], 1)
        self.assertEqual(r["instance_lease_usd"], 4.76)

    def test_payment_fixed_fee_matters_for_two_dollar_pack(self):
        r = calculate(Scenario(active_users=1000, conversion=1.0, free_ops_used_per_user=0))
        self.assertEqual(r["processing_scenario_usd"], 600.0)
        self.assertEqual(r["monthly_topup_revenue_usd"], 2000.0)


if __name__ == "__main__":
    unittest.main()
