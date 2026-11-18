# DeviceBridge finance: implemented limits, measured evidence and scenarios

Updated 18 November 2026 (Asia/Kolkata). This directory contains **synthetic accounting and conditional economics**, not a payment integration or a commercial offer. Active customer, sales and payment work is deferred under the [founder amendment](../docs/product/FOUNDER_INTENT.md). Commercial unknowns are retained in the [canonical deferred review](../docs/commercial/DEFERRED_COMMERCIAL_REVIEW.md); they do not stop independently executable engineering. [Issue #62](https://github.com/surya-gorla/devicebridge/issues/62) remains the engineering queue.

## Three different meanings of an operation limit

| Component | Actual limit or model | What it means |
| --- | --- | --- |
| Current Go private runtime | `max_operations` is an integer from **1 to 1,024**, bound to one existing journal. | Total retained operation identities, not credits per account/month. Admitted failed and unknown operations can also occupy records. At capacity, new identities are denied; matching duplicate/status metadata remains available while state and authorization are healthy. No eviction, rollover or automatic reset. |
| Python/SQLite reference ledger | Configurable maximum of **4,000 monthly free credits**, plus simulated preverified purchased credits. | An independent accounting contract: one credit settles per successfully completed modeled operation, not per retry. It is not wired into the runtime or a payment provider. |
| `model.py` scenarios | Assumed usage, conversion, top-up size/price, retries, provider rates and costs. | Arithmetic for explicitly labeled alternatives. It is not the runtime quota, a price promise or demonstrated capacity. |

The service always enables mandatory durable IDs for read/list. Its journal stores bounded outcome metadata, not file contents; duplicates do not reexecute work, and an uncertain dispatch remains `unknown`. No monthly allowance can be implemented by deleting that history or silently recreating replay/revocation state. Retention/migration and a real usage-accounting integration require separate engineering before the illustrative 4,000-credit allowance could become an operational policy. Sources: [runtime configuration](../internal/runtimehost/config.go), [service composition](../internal/runtimehost/server.go), [journal limits](../internal/operationlog/operations.go), [journal recovery](../internal/operationlog/store.go) and [reference ledger](credit_ledger.py).

## Durable accounting reference — no payments

`credit_ledger.py` uses Python's standard `sqlite3` engine for atomic reservations, replay-safe dispatch, explicit unknown outcomes, exactly-once **credit settlement** and duplicate event rejection. This is not an exactly-once external-effects guarantee. Purchased-credit test events are supplied by the caller as already verified; the reference does not authenticate a real merchant event or collect money. It is separate from MCP, the Go service and any public endpoint.

```sh
python3 -m unittest discover -s finance -p 'test_*.py' -q
python3 -m compileall -q finance
```

The [18 November historical verification](../benchmarks/reports/verification-2026-11-18.md) records **28 finance/fingerprint tests passed on Linux**, with raw commands/results in [the evidence file](../benchmarks/evidence/session-2026-11-18/python-results.json). The tests cover concurrent reservations and duplicate dispatch/settlement/events, restart/unknown recovery, account/fingerprint conflicts, month boundaries, altered policy/schema, unsafe tools, invalid numeric inputs and canonical operation fingerprints. This documentation reconciliation did not rerun those tests or establish native Windows Python behavior.

The earlier blanket statement that Windows could not run Go is obsolete for the later recorded runs: [native evidence at `5bee989f`](../experiments/launch/2026-11-18/native-cross-host-reproducibility.json) records Go 1.27.4 suite passes and cross-host reproducibility for the older utility source. The changed private runtime/ownerclient source is separately Windows cross-compiled, with its new native source-transfer attempt blocked by automatic approval review. Historical passes are not current native acceptance; no security control or transfer route was bypassed.

Production accounting would still need authenticated identity, externally verified billing events, explicit reconciliation, migrations/backups and reviewed integration into the actual operation path. [ADR-0011](../docs/adr/0011-durable-credit-reservations.md) defines the reference contract; [accounting issue #5](https://github.com/surya-gorla/devicebridge/issues/5) is the existing integration issue, while issue #62 remains the canonical engineering queue. Missing merchant details do not stop synthetic correctness work.

## Runtime measurements and capacity

The composed [private runtime](../docs/runtime/PRIVATE_RUNTIME.md) now provides a real path to measure: owner-local SDK request, fresh provider validation, journal admission, ready WSS executor, device grant consumption and outcome commit. The [private-runtime validation](../docs/release/PRIVATE_RUNTIME_VALIDATION_2026-11-18.md) and [machine-readable receipt](../experiments/launch/2026-11-18/private-runtime-verification.json) distinguish the exact tested source, workload, environment and observed results.

A small sequential loopback fixture can establish actual call counts, latency, allocations, state growth and failure behavior for that run. It cannot establish SLO-rated concurrent-user capacity, WAN egress, real identity-provider charges, Windows fleet RAM/CPU, human approval/support time or an Agent37 bill. Process-wide allocation totals are not retained memory or RSS; test-process CPU/RSS includes its harness and does not isolate service cost. A sample percentile is not a production latency objective. Keep cold startup, successful operations, duplicate/status checks, failed authorization and recovery work identifiable before mapping any of them to a monetary model.

The canonical 18 November observation at source `617fb7590860be58b5379ae099a33609830655b0` completed **16 sequential 46-byte reads**, consumed exactly 16 grants, then returned one metadata-only duplicate and one durable status. All three authority databases used the mandatory private-custody profile. The completed-operation median was **7.364 ms**, mean **11.322 ms**, and maximum **52.147 ms**. With only 16 observations, the nearest-rank sample p95 equals that maximum; it is not a tail-latency commitment. The compiled Linux test process used **0.282 s user CPU + 0.047 s system CPU** and peaked at **19,680 KiB RSS**. That process includes the fixture provider, service, device control, client, setup and teardown; the compiler was excluded. Go 1.27.4 ran with `GOMAXPROCS=2` and `GOMEMLIMIT=512MiB`. Exact samples, hardware, commands and limits are in the linked receipt.

The relevant accounting observation is **32 introspection calls for the 16 completed operations, plus two for the duplicate and two for status**. Each explicit owner-client action creates a fresh SDK session. Budget account-provider work separately from settled operation credits and transport attempts; setting the scenario's retry multiplier to two would confuse different units. The measurement supplies no applicable provider price, WAN bytes, idle connection cost, native Windows resource cost or equivalent Rust workload. Keep the existing conditional calculator inputs unchanged until those quantities are measured; this sample does not justify a language rewrite or a production cost-per-operation claim.

## Conditional scenario calculator

`model.py` is not an invoice, forecast, merchant quote or proof of how many computers a provider can host. It does not use historical localhost status-tool throughput as SLO-rated gateway capacity.

```sh
python3 finance/model.py
python3 finance/model.py --users 100000 --free-ops 4000 --conversion 0.02 \
  --assumed-rated-rps 50 --assumed-egress-usd-per-gb 0.05
```

The default result leaves the contribution calculation unset because production-equivalent SLO-rated throughput per instance and applicable network charges are unknown. The `--assumed-*` flags enable what-if arithmetic only. Even a completed scenario leaves database/broker/log bills, security, high availability, support, acquisition, tax and other obligations unverified. Source: [calculation and missing-input fields](model.py).

### Dated published inputs

These are the published inputs recorded on **14 November 2026**, retained without a fresh price/terms check in this reconciliation. The architecture's separate **18 November** Agent37 review records the same resource-rate arithmetic with its own limits.

- [Agent37 pricing](https://www.agent37.com/pricing): $0.80/vCPU, $0.70/GB RAM and $0.09/GB disk per 730-hour standard shared-host allocation. A continuously allocated 2-vCPU/4-GB RAM/4-GB disk scenario is **$4.76 per month** before additional charges. Published resource rates establish neither guaranteed throughput nor a complete workload bill.
- [Paddle fee reference](https://www.paddle.com/paddle-101): **5% + $0.50** standard illustration, with separate treatment/custom fees below $10. The hypothetical $2 top-up has no verified merchant eligibility or applicable quote here.
- [Desktop Commander pricing](https://desktopcommander.app/pricing/): the recorded advertised allowance was 10,000 free calls/month and $20/month unlimited Pro calls. This dated vendor claim does not measure DeviceBridge costs or establish a current sales comparison; a 4,000-credit hypothesis alone demonstrated no volume advantage.

### Hypothetical controls and accounting interpretation

- A maximum 4,000 free operations/account/month and a $2 top-up for 10,000 operations are **model hypotheses**, not implemented entitlements or approved offers.
- The default 1.05 internal attempts per modeled operation, 10x peak-to-average load, 70% usable gateway capacity and 50 KiB request/response volume are assumptions. None is calibrated by a small sequential read fixture.
- The $3,150 monthly fixed budget, $0.01/account overhead, $0.10/support per modeled payer, $5/million attempts database/audit allowance and 2% refund provision are hypothetical budget inputs. They are neither incurred costs nor measured support capacity.
- Directional ingress/egress must be measured and mapped to actual provider contracts. The model's combined traffic estimate and user-supplied network rate do not do that qualification.

Several existing output fields contain the word `reserve` (`refund_reserve_usd`, `support_reserve_usd`, `audit_and_db_reserve_usd`, `network_shadow_reserve_usd`). **The calculator subtracts these as assumed cost/provision allowances.** Its contribution is arithmetic after those modeled deductions, not actual operating profit or available founder cash. If an amount instead represents money merely held aside, treat it as a liquidity reserve: do not deduct it again as an expense. Distinguish expected refund costs from the cash maintained to fund them.

For interpreting any future actual receipts: subtract external expenses once to obtain operating contribution; subtract a separately retained cash reserve to show liquidity available before other obligations; value unpaid founder time separately to assess economic contribution. Do not subtract founder labor twice if it is already a paid expense, and do not treat operating contribution as a lawful personal payout. Seller, recipient, ownership, tax and payout facts remain unresolved, so founder personal cash is **UNKNOWN**. The [deferred review](../docs/commercial/DEFERRED_COMMERCIAL_REVIEW.md#2-which-usage-model-can-cover-operating-costs-without-unsafe-incentives) preserves the corrected historical sensitivity examples.

## Decision use

Use these assets to improve accounting invariants, measure the implemented private path, compare equivalent technical alternatives and revise conditional costs when evidence changes. Do not infer a sustainable business from lower modelled price, larger call count, a short latency sample or an unsigned working utility. Product value, willingness to pay, seller rights and service obligations stay deferred commercial questions; they do not create outreach assignments or block local runtime, security, reliability and performance work.
