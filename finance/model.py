"""Evidence-gated, scenario-only DeviceBridge SaaS unit economics.

All monetary values in USD. Inputs and results are planning scenarios, not
real-world invoices or demonstrated throughput. No external dependencies.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
import math

AGENT37_URL = "https://www.agent37.com/pricing"
PADDLE_URL = "https://www.paddle.com/paddle-101"
COMPETITOR_URL = "https://desktopcommander.app/pricing/"
DAYS = 30
SECONDS_MONTH = DAYS * 86400
FREE_ALLOWANCE = 4_000

@dataclass(frozen=True)
class Scenario:
    active_users: int = 10_000
    free_ops_used_per_user: int = 1_000
    conversion: float = 0.02
    topup_ops: int = 10_000
    topup_price: float = 2.00
    extra_attempt_multiplier: float = 1.05
    peak_factor: float = 10.0
    payload_kib: float = 50.0
    rated_rps_per_instance: float | None = None
    egress_usd_per_gb: float | None = None
    gateway_usable_fraction: float = 0.70
    provider_vcpu: int = 2
    provider_ram_gb: int = 4
    provider_disk_gb: int = 4
    provider_usd_per_vcpu: float = 0.80
    provider_usd_per_ram_gb: float = 0.70
    provider_usd_per_disk_gb: float = 0.09
    processing_percent: float = 0.05
    processing_fixed: float = 0.50
    refund_reserve_rate: float = 0.02
    support_per_buyer: float = 0.10
    account_overhead_per_mau: float = 0.01
    audit_usd_per_million_attempts: float = 5.0
    fixed_monthly_usd: float = 3150.0


# Finite, bounded scenario inputs are mandatory. Python float("nan") and
# float("inf") otherwise evade ordinary < or >= checks and can produce
# misleading financial results or non-standard JSON while exiting successfully.
MAX_SCENARIO_COUNT = 1_000_000_000
MAX_SCENARIO_NUMBER = 1_000_000_000_000


def validate(s: Scenario) -> None:
    for name in ("active_users", "free_ops_used_per_user", "topup_ops",
                 "provider_vcpu", "provider_ram_gb", "provider_disk_gb"):
        value = getattr(s, name)
        if type(value) is not int or not 0 <= value <= MAX_SCENARIO_COUNT:
            raise ValueError(f"{name} must be a bounded integer")
    for name in (
        "conversion", "topup_price", "extra_attempt_multiplier", "peak_factor",
        "payload_kib", "rated_rps_per_instance", "egress_usd_per_gb",
        "gateway_usable_fraction", "provider_usd_per_vcpu",
        "provider_usd_per_ram_gb", "provider_usd_per_disk_gb",
        "processing_percent", "processing_fixed", "refund_reserve_rate",
        "support_per_buyer", "account_overhead_per_mau",
        "audit_usd_per_million_attempts", "fixed_monthly_usd",
    ):
        value = getattr(s, name)
        if value is None and name in ("rated_rps_per_instance", "egress_usd_per_gb"):
            continue
        if type(value) not in (int, float) or abs(value) > MAX_SCENARIO_NUMBER or not math.isfinite(value):
            raise ValueError(f"{name} must be a bounded finite number")
    if s.provider_vcpu < 1 or s.provider_ram_gb < 1 or s.provider_disk_gb < 1:
        raise ValueError("provider resources must be positive")
    if s.active_users < 1:
        raise ValueError("active_users must be positive")
    if not (0 <= s.free_ops_used_per_user <= FREE_ALLOWANCE):
        raise ValueError("free operations cannot exceed the 4000 allowance")
    if not (0 <= s.conversion <= 1):
        raise ValueError("conversion must be between 0 and 1")
    if s.topup_ops < 1 or s.topup_price <= 0:
        raise ValueError("topup package must have positive price and operations")
    if s.extra_attempt_multiplier < 1 or s.peak_factor < 1:
        raise ValueError("retry and peak multipliers must be >=1")
    if s.payload_kib < 0 or not (0 < s.gateway_usable_fraction <= 1):
        raise ValueError("invalid payload or utilization assumption")
    if s.rated_rps_per_instance is not None and s.rated_rps_per_instance < 1e-9:
        raise ValueError("rated RPS must be at least 1e-9")
    if s.egress_usd_per_gb is not None and s.egress_usd_per_gb < 0:
        raise ValueError("egress rate cannot be negative")
    if s.gateway_usable_fraction < 1e-9:
        raise ValueError("gateway utilization is too close to zero")
    for value in (s.provider_usd_per_vcpu, s.provider_usd_per_ram_gb, s.provider_usd_per_disk_gb):
        if value < 0:
            raise ValueError("provider resource rates cannot be negative")
    if s.processing_percent > 1 or s.refund_reserve_rate > 1:
        raise ValueError("percentage assumptions must not exceed 100%")
    for value in (s.processing_percent, s.processing_fixed, s.refund_reserve_rate,
                  s.support_per_buyer, s.account_overhead_per_mau,
                  s.audit_usd_per_million_attempts, s.fixed_monthly_usd):
        if value < 0:
            raise ValueError("cost and fee assumptions cannot be negative")


def calculate(s: Scenario) -> dict:
    validate(s)
    buyers = math.floor(s.active_users * s.conversion)
    free_ops = s.active_users * s.free_ops_used_per_user
    purchased_ops = buyers * s.topup_ops
    customer_ops = free_ops + purchased_ops
    attempts = math.ceil(customer_ops * s.extra_attempt_multiplier)
    peak_rps = attempts / SECONDS_MONTH * s.peak_factor

    published_instance_rate = (
        s.provider_vcpu * s.provider_usd_per_vcpu +
        s.provider_ram_gb * s.provider_usd_per_ram_gb +
        s.provider_disk_gb * s.provider_usd_per_disk_gb
    )

    gateway_nodes = None
    gateway_usd = None
    if s.rated_rps_per_instance is not None:
        gateway_nodes = max(1, math.ceil(
            peak_rps / (s.rated_rps_per_instance * s.gateway_usable_fraction)
        ))
        gateway_usd = gateway_nodes * published_instance_rate

    volume_gb = attempts * s.payload_kib * 1024 / 1e9
    network_usd = None if s.egress_usd_per_gb is None else volume_gb * s.egress_usd_per_gb

    revenue = buyers * s.topup_price
    processing = buyers * (s.topup_price * s.processing_percent + s.processing_fixed)
    refunds = revenue * s.refund_reserve_rate
    support = buyers * s.support_per_buyer
    account_overhead = s.active_users * s.account_overhead_per_mau
    audit = attempts / 1e6 * s.audit_usd_per_million_attempts

    known_costs_except_provider = (
        processing + refunds + support + account_overhead + audit + s.fixed_monthly_usd
    )
    contribution = None
    if gateway_usd is not None and network_usd is not None:
        contribution = round(
            revenue - known_costs_except_provider - gateway_usd - network_usd, 2
        )

    missing = []
    if s.rated_rps_per_instance is None:
        missing.append("SLO-rated production-equivalent RPS per Agent37 instance")
    if s.egress_usd_per_gb is None:
        missing.append("Verified applicable ingress/egress billing rate")
    # Even the complete illustrative scenario still omits some potential charges.
    missing.extend([
        "Real database, broker, log and artifact bills (audit line is a reserve)",
        "Chargebacks, taxes, currency conversion and payment-provider merchant approval",
        "Measured human support and customer-acquisition cost",
        "High-availability spare capacity and production security cost",
    ])

    return {
        "model": "scenario_only_not_a_forecast",
        "source_links": [AGENT37_URL, PADDLE_URL, COMPETITOR_URL],
        "published_instance_730h_rate_usd": round(published_instance_rate, 4),
        "capacity_source": (
            "NOT PROVIDED" if s.rated_rps_per_instance is None
            else "USER-SUPPLIED SCENARIO, NOT VALIDATED AGENT37 BENCHMARK"
        ),
        "inputs": asdict(s),
        "buyers": buyers,
        "free_ops": free_ops,
        "purchased_ops": purchased_ops,
        "customer_completed_operations": customer_ops,
        "gateway_attempts_including_retries": attempts,
        "modeled_peak_rps": round(peak_rps, 3),
        "instance_count": gateway_nodes,
        "instance_lease_usd": None if gateway_usd is None else round(gateway_usd, 2),
        "network_gb_before_directional_egress_classification": round(volume_gb, 3),
        "network_shadow_reserve_usd": None if network_usd is None else round(network_usd, 2),
        "monthly_topup_revenue_usd": round(revenue, 2),
        "processing_scenario_usd": round(processing, 2),
        "refund_reserve_usd": round(refunds, 2),
        "support_reserve_usd": round(support, 2),
        "account_overhead_usd": round(account_overhead, 2),
        "audit_and_db_reserve_usd": round(audit, 2),
        "fixed_budget_assumption_usd": s.fixed_monthly_usd,
        "illustrative_contribution_before_unmodeled_costs_usd": contribution,
        "missing_or_unverified_costs": missing,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--users", type=int, default=10_000)
    parser.add_argument("--free-ops", type=int, default=1_000)
    parser.add_argument("--conversion", type=float, default=0.02)
    parser.add_argument("--topup-price", type=float, default=2.00)
    parser.add_argument("--topup-ops", type=int, default=10_000)
    parser.add_argument("--attempt-multiplier", type=float, default=1.05)
    parser.add_argument("--peak-factor", type=float, default=10.0)
    parser.add_argument("--payload-kib", type=float, default=50)
    parser.add_argument("--assumed-rated-rps", type=float,
                        help="Scenario only. Must later be replaced by measured SLO-rated provider capacity")
    parser.add_argument("--assumed-egress-usd-per-gb", type=float,
                        help="Scenario only. Does not establish Agent37's actual egress bill")
    args = parser.parse_args()
    scenario = Scenario(active_users=args.users,
                        free_ops_used_per_user=args.free_ops,
                        conversion=args.conversion, topup_ops=args.topup_ops,
                        topup_price=args.topup_price,
                        extra_attempt_multiplier=args.attempt_multiplier,
                        peak_factor=args.peak_factor, payload_kib=args.payload_kib,
                        rated_rps_per_instance=args.assumed_rated_rps,
                        egress_usd_per_gb=args.assumed_egress_usd_per_gb)
    try:
        print(json.dumps(calculate(scenario), indent=2, allow_nan=False))
    except ValueError as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
