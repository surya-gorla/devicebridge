# DeviceBridge Finance — evidenced inputs versus scenarios

This is a **scenario calculator**, NOT an invoice, forecast, merchant quote, or proof that Agent37 can host any given number of computers. It does **not** use the unrealistically fast localhost status-tool numbers as true SLO-rated gateway capacity.

Run:

```sh
python3 -m unittest discover -s finance -p 'test_*.py'
python3 finance/model.py
python3 finance/model.py --users 100000 --free-ops 4000 --conversion 0.02 \
  --assumed-rated-rps 50 --assumed-egress-usd-per-gb 0.05
```

Default result intentionally has **no calculated operating contribution** because two essential inputs remain unknown: genuinely measured, production-equivalent, SLO-rated throughput per Agent37 instance, and applicable network transfer charges. The `--assumed-*` flags allow explicitly labeled what-if modeling only.

## Published reference inputs (verified 2026-11-14)

- [Agent37 pricing](https://www.agent37.com/pricing): Standard shared-host 730-hour allocation at $0.80/vCPU, $0.70/GB RAM, $0.09/GB disk. A 2-vCPU/4-GB RAM/4-GB disk always-on resource allocation is **$4.76 per month** before further charges. Published compute price says **nothing** about guaranteed throughput; model/tool usage and other services may cost extra.
- [Paddle fees](https://www.paddle.com/paddle-101): standard illustration **5% + $0.50**, with separate treatment/custom fees for checkout transactions below $10; **$2 top-ups require merchant eligibility and a quote**. Do not silently assume the standard fee is the actual contracted fee.
- [Desktop Commander pricing](https://desktopcommander.app/pricing/): incumbent currently advertises 10,000 free calls/month and $20/month unlimited Pro calls. Thus a 4,000 free allowance is not a volume advantage and cannot carry our marketing strategy.

## Hypothetical scenario controls

- 4,000 **maximum free** operations per account/month; typical usage varies and is editable.
- $2 top-up grants an **illustrative** 10,000 operations, pending market validation and billing terms.
- Default internal attempts 1.05 per customer operation; retries are **not** extra billable credits.
- 10x peak-to-average and 70% nominal usable gateway capacity are **assumptions** until verified under true client traffic.
- Bandwidth volume is estimated from request+response traffic per operation; real ingress and egress must be measured separately and mapped to Agent37 contracts.
- $3150/month fixed operating budget; $0.01/account; $0.10/support per paying buyer; $5/million attempts database/audit reserve; 2% refund provision are **internal hypothetical budgets**. Customer acquisition, real support time, high-availability spares, taxes, provider minimums, security costs and chargebacks may be higher.

Even after supplying rated RPS and a hypothetical network rate, the reported contribution is **before other unmodeled costs**, not net company profit. Separate financial approval is required to publish a commercial promise.

## Product decision gate

Do not launch solely as a lower-price or higher-call-count Desktop Commander clone. Validate a differentiated user benefit—reliable recoverable jobs, strict local permissions, auditable changes and team approval workflows—and user willingness to pay. Technology cost advantage is not a durable moat if the incumbent can copy pricing or the AI platforms provide native computer access.
