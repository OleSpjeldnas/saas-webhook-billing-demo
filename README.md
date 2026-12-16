# SaaS Webhook Billing & Entitlement Engine

> **Controlled-Environment Demonstration**  
> This repository and live staging sandbox are a synthetic engineering demonstration built to show resilient multi-tenant SaaS webhook architecture, failure recovery, and automated testing. No real client production deployments, live billing credentials, or customer records are used.

- **Live Interactive Staging UI:** https://olespjeldnas.github.io/saas-webhook-billing-demo/
- **90-Second Walkthrough Script:** [`WALKTHROUGH_90S.md`](./WALKTHROUGH_90S.md)
- **OpenAPI 3.1 Contract:** [`openapi.yaml`](./openapi.yaml)

---

## Buyer Problem Solved

Multi-tenant SaaS applications routinely suffer silent billing and entitlement desynchronization when payment webhooks:
1. **Arrive duplicated** (payment provider retries double-apply credits or seat changes),
2. **Arrive out of order** (a delayed `invoice.paid` re-enables a subscription that was already canceled),
3. **Are forged or replayed** (missing constant-time HMAC-SHA256 verification or replay-window checks), or
4. **Hit transient downstream 5xx failures** (dropped webhook events silently lose paid upgrades).

## Working Implementation

Zero-dependency Node.js (`>=18`) ES-module implementation where the browser staging UI executes the exact same engine (`src/engine.mjs` + `src/crypto.mjs`) as the REST API server (`src/server.mjs`):

- **HMAC-SHA256 + Replay Window (`src/crypto.mjs`):** Constant-time signature verification (`t=<unix>,v1=<hex>`) with configurable 300-second replay window; bit-for-bit verified against `node:crypto`.
- **Idempotency Ledger (`src/engine.mjs`):** Tracks every `delivery_id` across direct applies, retry scheduling, and DLQ parking so repeated deliveries never double-mutate tenant state.
- **Monotonic Event-Version Ordering:** Rejects stale out-of-order events (`event_version <= last_event_version`) with `ignored_stale_version` and full audit trail visibility.
- **Exponential Backoff Retry Queue + Dead-Letter Queue (DLQ):** Transient downstream `503` failures schedule exponential backoffs (`1s` -> `2s` across `3` total attempts), park in DLQ after exhaustion, and support safe manual replay (`POST /queues/dlq/:dlqId/replay`) that still enforces monotonic version safety.
- **Multi-Tenant State Isolation + Append-Only Audit Log + OpenAPI 3.1 Contract (`openapi.yaml`).**

## Architecture

```mermaid
flowchart LR
    A[Billing Provider Webhook] --> B[HMAC-SHA256 + 300s Replay Check]
    B -->|Invalid / Stale| C[HTTP 401 Fail-Closed + Audit]
    B -->|Valid| D[Schema & Idempotency Ledger]
    D -->|Duplicate delivery_id| E[HTTP 200 Deduplicated]
    D -->|New delivery_id| F[Monotonic event_version Gate]
    F -->|Stale version| G[HTTP 200 Ignored Stale]
    F -->|Newer version| H[Downstream Entitlement Adapter]
    H -->|HTTP 200| I[Isolated Tenant State + Audit]
    H -->|HTTP 503| J[Exponential Backoff Retry Queue]
    J -->|Max Retries Exhausted| K[Dead-Letter Queue]
    K -->|Operator Manual Replay| F
```

## Quickstart & Reproducible Verification

Requires Node.js `>=18` (zero `npm install` needed):

```bash
# Run full unit, HTTP integration, and sanitization test suites (<2s)
npm test

# Execute all 5 deterministic webhook scenarios via CLI
npm run demo

# Start the local HTTP REST API server on http://127.0.0.1:8787
npm start
```

## Measurable Proof Metrics (Controlled-Environment Run)

| Invariant / Metric | Verified Result |
|---|---|
| Duplicate delivery storm (3x identical `delivery_id`) | Applied once, 2 duplicates suppressed (`0` double mutations) |
| Out-of-order race (`subscription.canceled` v4 before `invoice.paid` v3) | Stale `v3` ignored; canceled tenant stays revoked |
| Forged HMAC + 15-minute replay attack | Both rejected fail-closed (`HTTP 401`), `0` state changes |
| Transient downstream `503` outage | 3 exponential backoff attempts -> DLQ -> clean manual replay |
| Independent event-replay state drift check | **`0` tenant state drift** |
| Local & CI test runtime | `< 2s`, zero external dependencies |
