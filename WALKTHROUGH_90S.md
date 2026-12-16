# 90-Second Guided Walkthrough Script — SaaS Webhook Billing & Entitlement Engine

> **Notice:** This is a **Controlled-Environment Demonstration** using synthetic tenant IDs (`tenant-alpha`, `tenant-bravo`, `tenant-charlie`). No production client data or live payment credentials are used.

- **Live Interactive Staging UI:** `https://olespjeldnas.github.io/saas-webhook-billing-demo/`
- **Public Source & CI Repo:** `https://github.com/OleSpjeldnas/saas-webhook-billing-demo`

---

## Timecoded Walkthrough (90 Seconds)

### `0:00 – 0:15` | Buyer Problem
- **Say / Show:** "Multi-tenant SaaS teams frequently hit silent revenue leakage and broken customer entitlements when billing webhooks arrive duplicated, out of order, forged, or during a brief downstream 503 outage."
- **Action:** Open the live staging URL and point to the 3 isolated tenants (`tenant-alpha`, `tenant-bravo`, `tenant-charlie`) and the **Controlled-Environment Demonstration** banner. Click **Run 90s Guided Walkthrough** (accelerated ~16s auto-play across 6 steps, or use **Next Step** to pace manually with the 90s voiceover).

### `0:15 – 0:35` | Working Implementation (Signed Upgrade + Idempotency)
- **Say / Show:** "The staging UI runs the exact same shared ES module engine (`src/engine.mjs` and `src/crypto.mjs`) that powers the zero-dependency Node.js REST API and OpenAPI 3.1 contract."
- **Observe Step 1 & Step 2:**
  - `tenant-alpha` receives a valid HMAC-SHA256 signed `subscription.updated` (`v2`) webhook -> plan upgrades `starter` (10 seats) to `growth` (25 seats, `sso_saml`, `audit_export`).
  - A 3x duplicate delivery storm hits the endpoint with the same `delivery_id` -> applied once, 2 duplicates suppressed in the **Idempotency Ledger**.

### `0:35 – 0:65` | Failure, Race & Attack Handling
- **Observe Step 3 (Out-of-Order Race):** `tenant-bravo` receives `subscription.canceled` (`v4`) before a delayed `invoice.paid` (`v3`). Monotonic `event_version` ordering rejects stale `v3` (`ignored_stale_version`) so canceled access is never reopened.
- **Observe Step 4 (Security Fail-Closed):** A tampered Enterprise upgrade payload with a forged HMAC plus a 15-minute-old replay attack both fail closed with HTTP `401` before touching state.
- **Observe Step 5 (503 Outage -> Exponential Backoff -> DLQ Replay):** Downstream provisioning fails 3x with HTTP `503` for `tenant-charlie`. The worker schedules exponential backoffs (`1s` -> `2s` across 3 total attempts), parks the event in the **Dead-Letter Queue**, and cleanly restores Enterprise entitlements once downstream recovers and the operator clicks **Replay DLQ**.

### `0:65 – 0:90` | Measurable Result & Reproducible Tests
- **Show Metrics Strip:** Deduplication rate (`>= 25%` under duplicate storm), `2` forged/replay attacks blocked, sub-millisecond `p95` processing latency, `1` DLQ event recovered, and **`0` tenant state drift** verified by independent event replay.
- **Close:** Run `npm test` locally (or inspect the green GitHub Actions CI run) to reproduce the full unit, HTTP integration, and sanitization test suites in under 2 seconds.
