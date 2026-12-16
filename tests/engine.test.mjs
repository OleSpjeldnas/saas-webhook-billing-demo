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

test("rejects non-string plan values such as array coercion", async () => {
  const engine = new BillingWebhookEngine();
  const payload = {
    delivery_id: "del_invalid_plan_array",
    event_type: "subscription.updated",
    tenant_id: "tenant-alpha",
    subscription_id: "sub_alpha_01",
    event_version: 2,
    plan: ["growth"],
  };
  const rawBody = JSON.stringify(payload);
  const sig = await signWebhookPayload({
    secret: engine.webhookSecret,
    rawBody,
    timestampSec: Math.floor(Date.now() / 1000),
  });
  const res = await engine.receiveWebhook({ rawBody, signatureHeader: sig });
  assert.equal(res.statusCode, 400);
  assert.equal(res.status, "rejected");
  assert.equal(engine.tenants.get("tenant-alpha").plan, "starter");
});

test("concurrent identical deliveries and concurrent DLQ replays apply strictly once", async () => {
  let downstreamCalls = 0;
  let releaseDownstream;
  const barrier = new Promise((resolve) => {
    releaseDownstream = resolve;
  });
  const engine = new BillingWebhookEngine({
    downstreamHook: async () => {
      downstreamCalls += 1;
      await barrier;
      return { ok: true, statusCode: 200 };
    },
  });
  const payload = {
    delivery_id: "del_concurrent_001",
    event_type: "subscription.updated",
    tenant_id: "tenant-alpha",
    subscription_id: "sub_alpha_01",
    event_version: 2,
    plan: "growth",
  };
  const rawBody = JSON.stringify(payload);
  const sig = await signWebhookPayload({
    secret: engine.webhookSecret,
    rawBody,
    timestampSec: Math.floor(Date.now() / 1000),
  });

  const p1 = engine.receiveWebhook({ rawBody, signatureHeader: sig });
  const p2 = engine.receiveWebhook({ rawBody, signatureHeader: sig });
  releaseDownstream();
  const [r1, r2] = await Promise.all([p1, p2]);
  assert.equal(downstreamCalls, 1);
  assert.deepEqual([r1.status, r2.status].sort(), ["applied", "deduplicated"]);
  assert.equal(engine.getMetrics().state_drift_count, 0);

  // Concurrent DLQ replay test
  let failDownstream = true;
  let dlqCalls = 0;
  let releaseDlq;
  const dlqBarrier = new Promise((resolve) => {
    releaseDlq = resolve;
  });
  const dlqEngine = new BillingWebhookEngine({
    downstreamHook: async () => {
      if (failDownstream) {
        return { ok: false, statusCode: 503, error: "503 outage" };
      }
      dlqCalls += 1;
      await dlqBarrier;
      return { ok: true, statusCode: 200 };
    },
  });
  const dlqPayload = {
    delivery_id: "del_concurrent_dlq_001",
    event_type: "subscription.updated",
    tenant_id: "tenant-charlie",
    subscription_id: "sub_charlie_01",
    event_version: 2,
    plan: "enterprise",
  };
  const dlqRaw = JSON.stringify(dlqPayload);
  const dlqSig = await signWebhookPayload({
    secret: dlqEngine.webhookSecret,
    rawBody: dlqRaw,
    timestampSec: Math.floor(Date.now() / 1000),
  });
  await dlqEngine.receiveWebhook({ rawBody: dlqRaw, signatureHeader: dlqSig });
  await dlqEngine.processRetryQueue({ forceAll: true });
  await dlqEngine.processRetryQueue({ forceAll: true });
  assert.equal(dlqEngine.dlq.length, 1);
  const dlqId = dlqEngine.dlq[0].dlq_id;

  failDownstream = false;
  const rp1 = dlqEngine.replayDlqItem(dlqId);
  const rp2 = dlqEngine.replayDlqItem(dlqId);
  releaseDlq();
  const [dr1, dr2] = await Promise.all([rp1, rp2]);
  assert.equal(dlqCalls, 1);
  assert.deepEqual([dr1.status, dr2.status].sort(), ["already_replayed", "applied_after_dlq_replay"]);
  assert.equal(dlqEngine.getMetrics().state_drift_count, 0);
});

test("delayed event from superseded subscription cannot restore canceled replacement entitlements", async () => {
  const engine = new BillingWebhookEngine();
  const nowSec = Math.floor(Date.now() / 1000);

  // Tenant upgrades to a replacement subscription (v3) then cancels it (v4)
  const replacePayload = {
    delivery_id: "del_alpha_sub02_v3",
    event_type: "subscription.created",
    tenant_id: "tenant-alpha",
    subscription_id: "sub_alpha_02",
    event_version: 3,
    plan: "growth",
  };
  const cancelPayload = {
    delivery_id: "del_alpha_sub02_v4",
    event_type: "subscription.canceled",
    tenant_id: "tenant-alpha",
    subscription_id: "sub_alpha_02",
    event_version: 4,
  };
  const delayedOldSubPayload = {
    delivery_id: "del_alpha_old_sub01_v2",
    event_type: "invoice.paid",
    tenant_id: "tenant-alpha",
    subscription_id: "sub_alpha_01",
    event_version: 2,
    plan: "growth",
    seat_limit: 25,
  };

  for (const p of [replacePayload, cancelPayload]) {
    const rawBody = JSON.stringify(p);
    const sig = await signWebhookPayload({ secret: engine.webhookSecret, rawBody, timestampSec: nowSec });
    const res = await engine.receiveWebhook({ rawBody, signatureHeader: sig, nowSec });
    assert.equal(res.status, "applied");
  }

  const rawDelayed = JSON.stringify(delayedOldSubPayload);
  const sigDelayed = await signWebhookPayload({ secret: engine.webhookSecret, rawBody: rawDelayed, timestampSec: nowSec });
  const staleRes = await engine.receiveWebhook({ rawBody: rawDelayed, signatureHeader: sigDelayed, nowSec });
  assert.equal(staleRes.statusCode, 200);
  assert.equal(staleRes.status, "ignored_stale_version");
  assert.equal(engine.tenants.get("tenant-alpha").status, "canceled");
  assert.equal(engine.tenants.get("tenant-alpha").plan, "free");
  assert.equal(engine.tenants.get("tenant-alpha").subscription_id, "sub_alpha_02");
  assert.equal(engine.getMetrics().state_drift_count, 0);
});
