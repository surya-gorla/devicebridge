# Decision 001 — DeviceBridge commercial beta, not a price-war launch

**Status:** CFO/CTO decision for controlled experiments only (2026-11-14).

## Evidence (verified 2026-11-14)
- Agent37 standard shared-host pricing: $0.80/vCPU, $0.70/GB RAM, $0.09/GB disk for 730 running hours. A 2vCPU/4GB/4GB illustrative gateway allocation is $4.76/month. https://www.agent37.com/pricing
- Desktop Commander Remote currently offers 10,000 free tool calls/month and $20/month Pro with no monthly ceiling. An uncapped free local MCP server is available. https://desktopcommander.app/pricing/
- Paddle publishes standard checkout rates of 5% + $0.50, but says special arrangements may apply for transactions under $10. The $2 top-up is not merchant-verified. https://www.paddle.com/paddle-101
- DeviceBridge has only constrained local `tools/list` measurements; **no production-equivalent Agent37 rated capacity**, measured bandwidth contract, security audit or pilot willingness-to-pay exists.

## Decision
**Do not launch as 'cheaper Desktop Commander'.** At 4k free calls, we lose on the simplest free-quota comparison (incumbent 10k). Pricing alone has no defensible moat. Focus the product on an *across-assistant, multi-device execution workspace* with explicit user approvals, reversible file changes, reliable long-running jobs, audit trails and later team policy. Those are proposed capabilities, not verified achievements.

The proposed 4,000 free calls and $2/10,000 top-up remain **beta-only assumptions**. Neither 'unlimited' nor automatic $2 checkouts are approved. Customer agreements must specify exactly what counts as a billable operation, maximum bytes moved, session concurrency, job runtimes and disputes/refunds. Do not bill for internal retries or failed dispatch.

## CFO findings — scenario analysis, **not real profit**
100,000 MAUs, assumed 50 SLO-rated RPS/instance, 10x peak traffic, 5% internal attempts, $0.05/GB network shadow cost (NOT Agent37-confirmed), Paddle standard fee *illustration* ($2 package eligibility unconfirmed), synthetic $3,150 monthly operating budget:

| Monthly average free operations used/user | Buyers (one $2 pack each) | Gross revenue | Instances | Illustrative contribution before unmodeled costs |
|---:|---:|---:|---:|---:|
| 1,000 | 2,000 (2%) | $4,000 | 14 | **-$2,649.20** |
| 1,000 | 5,000 (5%) | $10,000 | 18 | **+$873.62** |
| 4,000 | 2,000 (2%) | $4,000 | 49 | **-$5,197.20** |
| 4,000 | 5,000 (5%) | $10,000 | 53 | **-$1,674.38** |
| 4,000 | 10,000 (10%) | $20,000 | 58 | **+$4,204.92** |

All figures are calculated by `finance/model.py`. Positive values still exclude real brokerage/DB/log bills, acquisition, extra support, taxes, provider-specific transfer charges and security/HA costs. **Not forecasts, not reported VantageWave profits.** A real final pricing decision cannot follow from these assumptions.

## Customer validation required before public launch
1. Recruit at least 20 consenting developers/small teams for an invite-only pilot; use no production or unrelated personal files.
2. Measure completion of genuine bounded workflows compared with free local MCP and Desktop Commander; no automated load against competitors.
3. Record time to install, explicit consent, permission denials, first successful operation, repeat weekly usage, actual support minutes and error/retry rates.
4. Get at least five independent expressions of willingness to pay for a **specific incremental capability**; do not treat survey compliments as payment evidence.
5. Verify remote gateway approval route for ChatGPT/Claude, and Agent37 sustained networking/bandwidth terms under an authorized provider test.
6. Confirm small-ticket merchant processing fees and eligibility before shipping checkout.

## CEO decision gates
- Prioritize a meaningful product outcome: remotely recoverable jobs, local independently enforced scope, exact audit and reversibility. Compete lawfully through better product quality and trust, not exclusionary arrangements.
- No subscription or public beta until secure device pairing, strong device-side authorization, recovery, quotas and consent are implemented and adversarially tested.
- Introduce team seats only when shared-device permissions and audit accountability are real.
- Re-run the financial model from actual p95/p99 SLO-rated traffic, real transfer bills, support and churn; revisit 4k free and $2 topups rather than treating them as fixed promises.

**Next mandatory investments:** secure local broker + device pairing, modern MCP client interoperability, actual Agent37 qualification, and the first 20-user pilot.
