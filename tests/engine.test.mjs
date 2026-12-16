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
    seat_limit: 25,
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
    seat_limit: 25,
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
    seat_limit: 100,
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
  assert.equal(dr1.statusCode, 200);
  assert.equal(dr2.statusCode, 200);
  assert.equal(dr1.status, "applied_after_dlq_replay");
  assert.equal(dr2.status, "applied_after_dlq_replay");
  assert.equal(dlqEngine.getMetrics().dlq_replayed, 1);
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
    seat_limit: 25,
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

test("non-cancellation events require complete snapshot and yield order-independent final entitlements", async () => {
  const nowSec = 1_760_000_500;
  const engineA = new BillingWebhookEngine({ clockMs: () => nowSec * 1000 });
  const engineB = new BillingWebhookEngine({ clockMs: () => nowSec * 1000 });

  // Partial invoice.paid missing seat_limit or plan must fail closed with 400
  const partialRaw = JSON.stringify({
    delivery_id: "del_partial_v3",
    event_type: "invoice.paid",
    tenant_id: "tenant-alpha",
    subscription_id: "sub_alpha_01",
    event_version: 3,
  });
  const partialSig = await signWebhookPayload({
    secret: engineA.webhookSecret,
    rawBody: partialRaw,
    timestampSec: nowSec,
  });
  const partialRes = await engineA.receiveWebhook({
    rawBody: partialRaw,
    signatureHeader: partialSig,
    nowSec,
  });
  assert.equal(partialRes.statusCode, 400);
  assert.equal(partialRes.status, "rejected");

  const v2 = {
    delivery_id: "del_order_v2",
    event_type: "subscription.updated",
    tenant_id: "tenant-alpha",
    subscription_id: "sub_alpha_01",
    event_version: 2,
    plan: "growth",
    seat_limit: 25,
  };
  const v3 = {
    delivery_id: "del_order_v3",
    event_type: "invoice.paid",
    tenant_id: "tenant-alpha",
    subscription_id: "sub_alpha_01",
    event_version: 3,
    plan: "enterprise",
    seat_limit: 120,
  };

  // Engine A receives [v2, v3]; Engine B receives [v3, v2]
  for (const ev of [v2, v3]) {
    const raw = JSON.stringify(ev);
    const sig = await signWebhookPayload({ secret: engineA.webhookSecret, rawBody: raw, timestampSec: nowSec });
    await engineA.receiveWebhook({ rawBody: raw, signatureHeader: sig, nowSec });
  }
  for (const ev of [v3, v2]) {
    const raw = JSON.stringify(ev);
    const sig = await signWebhookPayload({ secret: engineB.webhookSecret, rawBody: raw, timestampSec: nowSec });
    await engineB.receiveWebhook({ rawBody: raw, signatureHeader: sig, nowSec });
  }

  const tA = engineA.tenants.get("tenant-alpha");
  const tB = engineB.tenants.get("tenant-alpha");
  assert.equal(tA.plan, "enterprise");
  assert.equal(tB.plan, "enterprise");
  assert.equal(tA.seat_limit, 120);
  assert.equal(tB.seat_limit, 120);
  assert.deepEqual(tA.entitlements, tB.entitlements);
  assert.equal(tA.last_event_version, 3);
  assert.equal(tB.last_event_version, 3);
  assert.equal(engineA.getMetrics().state_drift_count, 0);
  assert.equal(engineB.getMetrics().state_drift_count, 0);
});

test("thrown downstreamHook error converts to 503 retry/DLQ without dropping queued siblings", async () => {
  const nowSec = 1_760_000_600;
  let shouldThrow = true;
  const engine = new BillingWebhookEngine({
    clockMs: () => nowSec * 1000,
    maxRetryAttempts: 2,
    downstreamHook: async () => {
      if (shouldThrow) {
        throw new Error("ECONNRESET downstream socket hangup");
      }
      return { ok: true, statusCode: 200 };
    },
  });

  const p1 = {
    delivery_id: "del_throw_alpha",
    event_type: "subscription.updated",
    tenant_id: "tenant-alpha",
    subscription_id: "sub_alpha_01",
    event_version: 2,
    plan: "growth",
    seat_limit: 25,
  };
  const p2 = {
    delivery_id: "del_throw_charlie",
    event_type: "subscription.updated",
    tenant_id: "tenant-charlie",
    subscription_id: "sub_charlie_01",
    event_version: 2,
    plan: "enterprise",
    seat_limit: 100,
  };

  for (const p of [p1, p2]) {
    const raw = JSON.stringify(p);
    const sig = await signWebhookPayload({ secret: engine.webhookSecret, rawBody: raw, timestampSec: nowSec });
    const res = await engine.receiveWebhook({ rawBody: raw, signatureHeader: sig, nowSec });
    assert.equal(res.statusCode, 202);
    assert.equal(res.status, "queued_for_retry");
  }
  assert.equal(engine.retryQueue.length, 2);

  // Retry pass while hook still throws parks BOTH jobs cleanly into DLQ (neither dropped)
  const retryPass = await engine.processRetryQueue({ forceAll: true });
  assert.equal(retryPass.processed_count, 2);
  assert.equal(engine.retryQueue.length, 0);
  assert.equal(engine.dlq.length, 2);

  // Recover downstream and replay both
  shouldThrow = false;
  for (const item of [...engine.dlq]) {
    const replay = await engine.replayDlqItem(item.dlq_id);
    assert.equal(replay.statusCode, 200);
    assert.equal(replay.status, "applied_after_dlq_replay");
  }
  assert.equal(engine.tenants.get("tenant-alpha").plan, "growth");
  assert.equal(engine.tenants.get("tenant-charlie").plan, "enterprise");
  assert.equal(engine.getMetrics().state_drift_count, 0);
});

test("concurrent DLQ replays during an outage both receive 503 replay_failed (never false 200)", async () => {
  let replayCalls = 0;
  let releaseBarrier;
  const barrier = new Promise((resolve) => {
    releaseBarrier = resolve;
  });
  let inReplayPhase = false;
  const engine = new BillingWebhookEngine({
    maxRetryAttempts: 2,
    downstreamHook: async () => {
      if (inReplayPhase) {
        replayCalls += 1;
        await barrier;
      }
      return { ok: false, statusCode: 503, error: "503 persistent outage" };
    },
  });

  const raw = JSON.stringify({
    delivery_id: "del_dlq_fail_race",
    event_type: "subscription.updated",
    tenant_id: "tenant-charlie",
    subscription_id: "sub_charlie_01",
    event_version: 2,
    plan: "enterprise",
    seat_limit: 100,
  });
  const sig = await signWebhookPayload({
    secret: engine.webhookSecret,
    rawBody: raw,
    timestampSec: Math.floor(Date.now() / 1000),
  });
  await engine.receiveWebhook({ rawBody: raw, signatureHeader: sig });
  await engine.processRetryQueue({ forceAll: true });
  assert.equal(engine.dlq.length, 1);
  const dlqId = engine.dlq[0].dlq_id;

  inReplayPhase = true;
  const r1 = engine.replayDlqItem(dlqId);
  const r2 = engine.replayDlqItem(dlqId);
  releaseBarrier();
  const [res1, res2] = await Promise.all([r1, r2]);

  assert.equal(replayCalls, 1);
  assert.equal(res1.statusCode, 503);
  assert.equal(res2.statusCode, 503);
  assert.equal(res1.status, "replay_failed");
  assert.equal(res2.status, "replay_failed");
  assert.equal(engine.dlq[0].status, "pending_manual_replay");
  assert.equal(engine.getMetrics().dlq_replayed, 0);
});

test("reset() epoch guard aborts pre-reset in-flight webhook so it cannot mutate post-reset state", async () => {
  const nowSec = 1_760_000_700;
  let releaseBlocked;
  const blockedPromise = new Promise((resolve) => {
    releaseBlocked = resolve;
  });
  let firstCall = true;
  const engine = new BillingWebhookEngine({
    clockMs: () => nowSec * 1000,
    downstreamHook: async () => {
      if (firstCall) {
        firstCall = false;
        await blockedPromise;
      }
      return { ok: true, statusCode: 200 };
    },
  });

  const v2Raw = JSON.stringify({
    delivery_id: "del_prereset_v2",
    event_type: "subscription.updated",
    tenant_id: "tenant-alpha",
    subscription_id: "sub_alpha_01",
    event_version: 2,
    plan: "growth",
    seat_limit: 25,
  });
  const v2Sig = await signWebhookPayload({
    secret: engine.webhookSecret,
    rawBody: v2Raw,
    timestampSec: nowSec,
  });

  // Start pre-reset v2 webhook which blocks inside downstreamHook
  const preResetPromise = engine.receiveWebhook({
    rawBody: v2Raw,
    signatureHeader: v2Sig,
    nowSec,
  });

  // Allow v2 to enter downstreamHook, then reset engine and apply post-reset v4
  await new Promise((resolve) => setTimeout(resolve, 10));
  engine.reset();

  const v4Raw = JSON.stringify({
    delivery_id: "del_postreset_v4",
    event_type: "subscription.updated",
    tenant_id: "tenant-alpha",
    subscription_id: "sub_alpha_01",
    event_version: 4,
    plan: "enterprise",
    seat_limit: 150,
  });
  const v4Sig = await signWebhookPayload({
    secret: engine.webhookSecret,
    rawBody: v4Raw,
    timestampSec: nowSec,
  });
  const postRes = await engine.receiveWebhook({
    rawBody: v4Raw,
    signatureHeader: v4Sig,
    nowSec,
  });
  assert.equal(postRes.status, "applied");

  // Release the blocked pre-reset v2 call
  releaseBlocked();
  const staleRes = await preResetPromise;
  assert.equal(staleRes.statusCode, 409);
  assert.equal(staleRes.status, "aborted_by_reset");

  // Post-reset tenant state must remain intact at v4 enterprise (150 seats)
  const alpha = engine.tenants.get("tenant-alpha");
  assert.equal(alpha.last_event_version, 4);
  assert.equal(alpha.plan, "enterprise");
  assert.equal(alpha.seat_limit, 150);
  assert.equal(engine.idempotencyLedger.has("del_prereset_v2"), false);
  assert.equal(engine.getMetrics().state_drift_count, 0);
});

test("multi-subscription supersession converges identically across all 24 arrival permutations", async () => {
  const nowSec = 1_760_000_800;
  const events = [
    {
      delivery_id: "del_perm_b_v2",
      event_type: "subscription.created",
      tenant_id: "tenant-alpha",
      subscription_id: "sub_alpha_B",
      event_version: 2,
      plan: "growth",
      seat_limit: 25,
    },
    {
      delivery_id: "del_perm_c_v3",
      event_type: "subscription.created",
      tenant_id: "tenant-alpha",
      subscription_id: "sub_alpha_C",
      event_version: 3,
      plan: "enterprise",
      seat_limit: 100,
    },
    {
      delivery_id: "del_perm_c_v4",
      event_type: "subscription.canceled",
      tenant_id: "tenant-alpha",
      subscription_id: "sub_alpha_C",
      event_version: 4,
    },
    {
      delivery_id: "del_perm_b_v5",
      event_type: "invoice.paid",
      tenant_id: "tenant-alpha",
      subscription_id: "sub_alpha_B",
      event_version: 5,
      plan: "growth",
      seat_limit: 25,
    },
  ];

  function permute(arr) {
    if (arr.length <= 1) return [arr];
    const out = [];
    for (let i = 0; i < arr.length; i += 1) {
      const rest = [...arr.slice(0, i), ...arr.slice(i + 1)];
      for (const p of permute(rest)) out.push([arr[i], ...p]);
    }
    return out;
  }

  const allPerms = permute(events);
  assert.equal(allPerms.length, 24);

  for (const order of allPerms) {
    const downstreamEvents = [];
    const observedRevisions = [];
    let consumerState = null;
    const eng = new BillingWebhookEngine({
      clockMs: () => nowSec * 1000,
      downstreamHook: async (nextTenantState) => {
        downstreamEvents.push(structuredClone(nextTenantState));
        observedRevisions.push(nextTenantState.state_revision);
        consumerState = structuredClone(nextTenantState);
        return { ok: true, statusCode: 200 };
      },
    });
    let prevStoredVersion = eng.tenants.get("tenant-alpha").last_event_version;
    for (const ev of order) {
      const rawBody = JSON.stringify(ev);
      const signatureHeader = await signWebhookPayload({
        secret: eng.webhookSecret,
        rawBody,
        timestampSec: nowSec,
      });
      const res = await eng.receiveWebhook({ rawBody, signatureHeader, nowSec });
      assert.equal(res.statusCode, 200);
      const currentStoredVersion = eng.tenants.get("tenant-alpha").last_event_version;
      assert.ok(
        currentStoredVersion >= prevStoredVersion,
        `Stored version regressed ${prevStoredVersion} -> ${currentStoredVersion} for order ${order.map((e) => e.event_version).join(",")}`,
      );
      prevStoredVersion = currentStoredVersion;
    }
    assert.ok(downstreamEvents.length >= 1);
    // Verify strictly increasing state_revision OUTSIDE downstreamHook (so engine try/catch cannot mask assertion failures)
    assert.ok(observedRevisions[0] > 0);
    for (let i = 1; i < observedRevisions.length; i += 1) {
      assert.ok(
        observedRevisions[i] > observedRevisions[i - 1],
        `Downstream state_revision not strictly increasing: ${observedRevisions[i - 1]} -> ${observedRevisions[i]} for order ${order.map((e) => e.event_version).join(",")}`,
      );
    }
    const finalState = eng.tenants.get("tenant-alpha");
    assert.equal(finalState.subscription_id, "sub_alpha_C");
    assert.equal(finalState.status, "canceled");
    assert.equal(finalState.plan, "free");
    assert.equal(finalState.seat_limit, 3);
    assert.equal(finalState.last_event_version, 5);
    assert.deepEqual(finalState.entitlements, ["core_api"]);
    assert.equal(eng.getMetrics().state_drift_count, 0);
    // Strict-revision downstream consumer converges to exact canonical entitlements on all 24 permutations
    assert.equal(consumerState.subscription_id, "sub_alpha_C");
    assert.equal(consumerState.status, "canceled");
    assert.equal(consumerState.plan, "free");
    assert.equal(consumerState.seat_limit, 3);
    assert.equal(consumerState.state_revision, finalState.state_revision);
  }

  // Also verify all 24 permutations with a transient 503 on the very first downstream hook call + retry recovery
  for (const order of allPerms) {
    let firstCall = true;
    const attemptedRevisions = [];
    const appliedRevisions = [];
    let consumerState = null;
    const eng = new BillingWebhookEngine({
      clockMs: () => nowSec * 1000,
      downstreamHook: async (nextTenantState) => {
        attemptedRevisions.push(nextTenantState.state_revision);
        if (firstCall) {
          firstCall = false;
          return { ok: false, statusCode: 503, error: "Injected transient 503" };
        }
        appliedRevisions.push(nextTenantState.state_revision);
        consumerState = structuredClone(nextTenantState);
        return { ok: true, statusCode: 200 };
      },
    });
    let prevStoredVersion = eng.tenants.get("tenant-alpha").last_event_version;
    for (const ev of order) {
      const rawBody = JSON.stringify(ev);
      const signatureHeader = await signWebhookPayload({
        secret: eng.webhookSecret,
        rawBody,
        timestampSec: nowSec,
      });
      const res = await eng.receiveWebhook({ rawBody, signatureHeader, nowSec });
      assert.ok(res.statusCode === 200 || res.statusCode === 202);
      const currentStoredVersion = eng.tenants.get("tenant-alpha").last_event_version;
      assert.ok(
        currentStoredVersion >= prevStoredVersion,
        `503-injected stored version regressed ${prevStoredVersion} -> ${currentStoredVersion} for order ${order.map((e) => e.event_version).join(",")}`,
      );
      prevStoredVersion = currentStoredVersion;
    }
    const retryRes = await eng.processRetryQueue({ forceAll: true });
    assert.equal(retryRes.remaining_retry_count, 0);
    const postRetryVersion = eng.tenants.get("tenant-alpha").last_event_version;
    assert.ok(
      postRetryVersion >= prevStoredVersion,
      `Post-retry stored version regressed ${prevStoredVersion} -> ${postRetryVersion} for order ${order.map((e) => e.event_version).join(",")}`,
    );
    // Verify strictly increasing attempted and applied revisions OUTSIDE downstreamHook
    assert.ok(attemptedRevisions.length >= 2 && attemptedRevisions[0] > 0);
    for (let i = 1; i < attemptedRevisions.length; i += 1) {
      assert.ok(
        attemptedRevisions[i] > attemptedRevisions[i - 1],
        `503-injected attempted state_revision not strictly increasing: ${attemptedRevisions[i - 1]} -> ${attemptedRevisions[i]} for order ${order.map((e) => e.event_version).join(",")}`,
      );
    }
    assert.ok(appliedRevisions.length >= 1 && appliedRevisions[0] > 0);
    for (let i = 1; i < appliedRevisions.length; i += 1) {
      assert.ok(
        appliedRevisions[i] > appliedRevisions[i - 1],
        `503-injected applied state_revision not strictly increasing: ${appliedRevisions[i - 1]} -> ${appliedRevisions[i]} for order ${order.map((e) => e.event_version).join(",")}`,
      );
    }
    const finalState = eng.tenants.get("tenant-alpha");
    assert.equal(finalState.subscription_id, "sub_alpha_C");
    assert.equal(finalState.status, "canceled");
    assert.equal(finalState.plan, "free");
    assert.equal(finalState.seat_limit, 3);
    assert.equal(finalState.last_event_version, 5);
    assert.equal(eng.getMetrics().state_drift_count, 0);
    assert.equal(consumerState.subscription_id, "sub_alpha_C");
    assert.equal(consumerState.status, "canceled");
    assert.equal(consumerState.plan, "free");
    assert.equal(consumerState.seat_limit, 3);
  }
});

test("same-version Unicode-equivalent delivery_ids converge deterministically independent of arrival order", async () => {
  const nowSec = 1_760_000_850;
  const evNfd = {
    delivery_id: "del_e\u0301",
    event_type: "subscription.updated",
    tenant_id: "tenant-alpha",
    subscription_id: "sub_alpha_01",
    event_version: 3,
    plan: "growth",
    seat_limit: 25,
  };
  const evNfc = {
    delivery_id: "del_\u00e9",
    event_type: "subscription.updated",
    tenant_id: "tenant-alpha",
    subscription_id: "sub_alpha_01",
    event_version: 3,
    plan: "enterprise",
    seat_limit: 120,
  };

  async function runOrder(order) {
    const eng = new BillingWebhookEngine({ clockMs: () => nowSec * 1000 });
    let prevVersion = eng.tenants.get("tenant-alpha").last_event_version;
    for (const ev of order) {
      const rawBody = JSON.stringify(ev);
      const signatureHeader = await signWebhookPayload({
        secret: eng.webhookSecret,
        rawBody,
        timestampSec: nowSec,
      });
      const res = await eng.receiveWebhook({ rawBody, signatureHeader, nowSec });
      assert.equal(res.statusCode, 200);
      const nextVersion = eng.tenants.get("tenant-alpha").last_event_version;
      assert.ok(nextVersion >= prevVersion);
      prevVersion = nextVersion;
    }
    assert.equal(eng.getMetrics().state_drift_count, 0);
    return eng.tenants.get("tenant-alpha");
  }

  const stateA = await runOrder([evNfd, evNfc]);
  const stateB = await runOrder([evNfc, evNfd]);
  assert.equal(stateA.plan, stateB.plan);
  assert.equal(stateA.seat_limit, stateB.seat_limit);
  assert.equal(stateA.last_event_version, 3);
  assert.equal(stateB.last_event_version, 3);
  assert.equal(stateA.plan, "growth");
  assert.equal(stateA.seat_limit, 25);
});

test("runScenario() aborts cleanly when engine.reset() fires before first signWebhookPayload resolves", async () => {
  const { DEMO_SCENARIOS, runScenario } = await import("../src/scenarios.mjs");
  for (const { id: scenarioId } of DEMO_SCENARIOS) {
    const eng = new BillingWebhookEngine();
    const pending = runScenario(eng, scenarioId);
    eng.reset();
    const res = await pending;
    assert.equal(res.aborted, true, `${scenarioId} should abort when reset() fires immediately`);
    assert.equal(eng.getMetrics().total_received, 0, `${scenarioId} must not record post-reset webhooks`);
    assert.equal(eng.tenants.get("tenant-alpha").plan, "starter");
    assert.equal(eng.tenants.get("tenant-alpha").seat_limit, 10);
    assert.equal(eng.tenants.get("tenant-alpha").last_event_version, 1);
    assert.equal(eng.retryQueue.length, 0);
    assert.equal(eng.dlq.length, 0);
    assert.equal(eng.getMetrics().state_drift_count, 0);
  }
});
