/**
 * Controlled-Environment Demonstration
 * Unit tests for BillingWebhookEngine and HMAC-SHA256 verification.
 */

import test from "node:test";
import assert from "node:assert/strict";
import nodeCrypto from "node:crypto";
import {
  bytesToHex,
  computeHmacSha256Hex,
  hmacSha256BytesFallback,
  signWebhookPayload,
} from "../src/crypto.mjs";
import { BillingWebhookEngine } from "../src/engine.mjs";
import { runScenario } from "../src/scenarios.mjs";

test("pure-JS HMAC-SHA256 fallback matches Web Crypto and node:crypto bit-for-bit", async () => {
  const secret = "whsec_test_verification_key_01";
  const payload = "1760000000.{\"delivery_id\":\"del_1\",\"tenant_id\":\"tenant-alpha\"}";
  const expectedNode = nodeCrypto.createHmac("sha256", secret).update(payload).digest("hex");
  const webCryptoHex = await computeHmacSha256Hex(secret, payload);
  const fallbackHex = bytesToHex(hmacSha256BytesFallback(secret, payload));

  assert.equal(webCryptoHex, expectedNode);
  assert.equal(fallbackHex, expectedNode);
});

test("rejects forged HMAC signatures and expired replay timestamps with 401", async () => {
  const nowMs = 1_760_000_000_000;
  const engine = new BillingWebhookEngine({ clockMs: () => nowMs });
  const rawBody = JSON.stringify({
    delivery_id: "del_attack_01",
    event_type: "subscription.updated",
    tenant_id: "tenant-alpha",
    subscription_id: "sub_alpha_01",
    event_version: 2,
    plan: "enterprise",
    seat_limit: 500,
  });

  const forged = await engine.receiveWebhook({
    rawBody,
    signatureHeader: `t=${Math.floor(nowMs / 1000)},v1=${"f".repeat(64)}`,
  });
  assert.equal(forged.statusCode, 401);
  assert.equal(forged.reason, "invalid_hmac_signature");

  const staleTs = Math.floor(nowMs / 1000) - 600;
  const staleSig = await signWebhookPayload({
    secret: engine.webhookSecret,
    rawBody,
    timestampSec: staleTs,
  });
  const stale = await engine.receiveWebhook({ rawBody, signatureHeader: staleSig });
  assert.equal(stale.statusCode, 401);
  assert.equal(stale.reason, "replay_window_exceeded");

  assert.equal(engine.tenants.get("tenant-alpha").plan, "starter");
  assert.equal(engine.getMetrics().rejected_forged_total, 2);
  assert.equal(engine.getMetrics().state_drift_count, 0);
});

test("idempotency ledger deduplicates repeated delivery_id without double-applying state", async () => {
  const nowMs = 1_760_000_100_000;
  const engine = new BillingWebhookEngine({ clockMs: () => nowMs });
  const out = await runScenario(engine, "duplicate_storm");

  assert.equal(out.steps.length, 3);
  assert.equal(out.steps[0].response.status, "applied");
  assert.equal(out.steps[1].response.status, "deduplicated");
  assert.equal(out.steps[2].response.status, "deduplicated");
  assert.equal(engine.getMetrics().applied, 1);
  assert.equal(engine.getMetrics().deduplicated, 2);
  assert.equal(engine.tenants.get("tenant-alpha").seat_limit, 30);
  assert.equal(engine.getMetrics().state_drift_count, 0);
});

test("monotonic event_version ignores delayed invoice.paid after subscription.canceled", async () => {
  const nowMs = 1_760_000_200_000;
  const engine = new BillingWebhookEngine({ clockMs: () => nowMs });
  const out = await runScenario(engine, "out_of_order_race");

  assert.equal(out.steps[0].response.status, "applied");
  assert.equal(out.steps[1].response.status, "ignored_stale_version");

  const bravo = engine.tenants.get("tenant-bravo");
  assert.equal(bravo.status, "canceled");
  assert.equal(bravo.plan, "free");
  assert.equal(bravo.last_event_version, 4);
  assert.equal(engine.getMetrics().stale_ignored, 1);
  assert.equal(engine.getMetrics().state_drift_count, 0);
});

test("transient 503 enters exponential backoff retry queue, exhausts to DLQ, and recovers on manual replay", async () => {
  let nowMs = 1_760_000_300_000;
  const engine = new BillingWebhookEngine({
    clockMs: () => nowMs,
    maxRetryAttempts: 3,
    baseBackoffMs: 1000,
  });

  engine.setDownstreamHealth(false, "503 Simulated Outage");
  const payload = {
    delivery_id: "del_charlie_503_002",
    event_type: "subscription.updated",
    tenant_id: "tenant-charlie",
    subscription_id: "sub_charlie_01",
    event_version: 2,
    plan: "enterprise",
    seat_limit: 100,
  };
  const rawBody = JSON.stringify(payload);
  const sig = await signWebhookPayload({
    secret: engine.webhookSecret,
    rawBody,
    timestampSec: Math.floor(nowMs / 1000),
  });

  const initial = await engine.receiveWebhook({ rawBody, signatureHeader: sig });
  assert.equal(initial.statusCode, 202);
  assert.equal(initial.status, "queued_for_retry");
  assert.equal(engine.retryQueue.length, 1);

  // Duplicate delivery while queued must deduplicate cleanly instead of double-queuing
  const dupWhileQueued = await engine.receiveWebhook({ rawBody, signatureHeader: sig });
  assert.equal(dupWhileQueued.status, "deduplicated");
  assert.equal(engine.retryQueue.length, 1);

  // Advance clock by 1000ms -> attempt #2 fails, backoff doubles to 2000ms
  nowMs += 1000;
  const pass1 = await engine.processRetryQueue();
  assert.equal(pass1.processed_count, 1);
  assert.equal(pass1.results[0].outcome, "retry_rescheduled");
  assert.equal(pass1.results[0].next_backoff_ms, 2000);

  // Advance clock by 2000ms -> attempt #3 fails and moves to DLQ
  nowMs += 2000;
  const pass2 = await engine.processRetryQueue();
  assert.equal(pass2.results[0].outcome, "dlq_parked");
  assert.equal(engine.retryQueue.length, 0);
  assert.equal(engine.dlq.length, 1);

  const dlqId = engine.dlq[0].dlq_id;
  // Replaying while downstream is still unhealthy returns 503
  const failedReplay = await engine.replayDlqItem(dlqId);
  assert.equal(failedReplay.statusCode, 503);

  // Restore downstream and replay cleanly
  engine.setDownstreamHealth(true);
  const recovered = await engine.replayDlqItem(dlqId);
  assert.equal(recovered.statusCode, 200);
  assert.equal(recovered.status, "applied_after_dlq_replay");
  assert.equal(engine.tenants.get("tenant-charlie").plan, "enterprise");
  assert.equal(engine.tenants.get("tenant-charlie").seat_limit, 100);
  assert.equal(engine.getMetrics().dlq_replayed, 1);
  assert.equal(engine.getMetrics().dlq_pending, 0);
  assert.equal(engine.getMetrics().state_drift_count, 0);
});

test("multi-tenant isolation keeps sibling tenants unaffected by updates", async () => {
  const engine = new BillingWebhookEngine();
  await runScenario(engine, "normal_upgrade");

  assert.equal(engine.tenants.get("tenant-alpha").plan, "growth");
  assert.equal(engine.tenants.get("tenant-bravo").plan, "growth");
  assert.equal(engine.tenants.get("tenant-bravo").last_event_version, 2);
  assert.equal(engine.tenants.get("tenant-charlie").plan, "starter");
  assert.equal(engine.tenants.get("tenant-charlie").last_event_version, 1);
});
