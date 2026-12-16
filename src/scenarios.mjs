/**
 * Controlled-Environment Demonstration
 * Reusable realistic multi-tenant SaaS webhook scenarios used by CLI, tests, and browser UI.
 */

import { signWebhookPayload } from "./crypto.mjs";

export const DEMO_SCENARIOS = Object.freeze([
  {
    id: "normal_upgrade",
    title: "1. Normal Plan Upgrade",
    badge: "Happy Path",
    summary:
      "Signed HMAC webhook upgrades tenant-alpha from Starter (10 seats) to Growth (25 seats, SSO SAML + Audit Export).",
  },
  {
    id: "duplicate_storm",
    title: "2. Duplicate Delivery Storm (3x)",
    badge: "Idempotency",
    summary:
      "Simulates payment provider retrying the identical delivery_id 3 times. Applied once; 2 duplicates suppressed by ledger.",
  },
  {
    id: "out_of_order_race",
    title: "3. Out-of-Order Race (v4 before v3)",
    badge: "Monotonic Order",
    summary:
      "tenant-bravo receives subscription.canceled (v4) before a delayed invoice.paid (v3). Late v3 is ignored; canceled access stays revoked.",
  },
  {
    id: "security_attack",
    title: "4. Forged HMAC & Expired Replay",
    badge: "Security Fail-Closed",
    summary:
      "Injects a tampered payload with bad HMAC plus a 15-minute-old replay attack. Both fail closed with HTTP 401 before touching state.",
  },
  {
    id: "downstream_503_dlq",
    title: "5. Downstream 503 -> Backoff -> DLQ -> Replay",
    badge: "Fault Recovery",
    summary:
      "Downstream provisioning fails with 503 for tenant-charlie Enterprise upgrade. Schedules exponential backoffs (1s then 2s across 3 total attempts), parks in DLQ, then recovers cleanly via manual replay.",
  },
]);

export async function runScenario(engine, scenarioId, options = {}) {
  const startEpoch = engine._epoch;
  const nowSec = Math.floor(engine.clockMs() / 1000);
  const steps = [];
  const isAborted = () => engine._epoch !== startEpoch;
  const abortedResult = () => ({
    scenario_id: scenarioId,
    aborted: true,
    status: "aborted_by_reset",
    steps,
    metrics: engine.getMetrics(),
  });

  if (scenarioId === "normal_upgrade") {
    const payload = {
      delivery_id: "del_alpha_upgrade_002",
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
      timestampSec: nowSec,
    });
    if (isAborted()) return abortedResult();
    const res = await engine.receiveWebhook({
      rawBody,
      signatureHeader: sig,
      nowSec,
      expectedEpoch: startEpoch,
    });
    if (isAborted() || res.status === "aborted_by_reset") return abortedResult();
    steps.push({ label: "POST /webhooks/billing (tenant-alpha v2 upgrade)", response: res });
  } else if (scenarioId === "duplicate_storm") {
    const payload = {
      delivery_id: "del_alpha_invoice_dup_003",
      event_type: "invoice.paid",
      tenant_id: "tenant-alpha",
      subscription_id: "sub_alpha_01",
      event_version: 3,
      plan: "growth",
      seat_limit: 30,
    };
    const rawBody = JSON.stringify(payload);
    const sig = await signWebhookPayload({
      secret: engine.webhookSecret,
      rawBody,
      timestampSec: nowSec,
    });
    if (isAborted()) return abortedResult();
    for (let i = 1; i <= 3; i += 1) {
      if (isAborted()) return abortedResult();
      const res = await engine.receiveWebhook({
        rawBody,
        signatureHeader: sig,
        nowSec,
        expectedEpoch: startEpoch,
      });
      if (isAborted() || res.status === "aborted_by_reset") return abortedResult();
      steps.push({ label: `Delivery attempt #${i} (same delivery_id)`, response: res });
    }
  } else if (scenarioId === "out_of_order_race") {
    const cancelPayload = {
      delivery_id: "del_bravo_cancel_004",
      event_type: "subscription.canceled",
      tenant_id: "tenant-bravo",
      subscription_id: "sub_bravo_01",
      event_version: 4,
    };
    const rawCancel = JSON.stringify(cancelPayload);
    const sigCancel = await signWebhookPayload({
      secret: engine.webhookSecret,
      rawBody: rawCancel,
      timestampSec: nowSec,
    });
    if (isAborted()) return abortedResult();
    const res1 = await engine.receiveWebhook({
      rawBody: rawCancel,
      signatureHeader: sigCancel,
      nowSec,
      expectedEpoch: startEpoch,
    });
    if (isAborted() || res1.status === "aborted_by_reset") return abortedResult();
    steps.push({ label: "1) subscription.canceled (v4) arrives first", response: res1 });

    const latePaidPayload = {
      delivery_id: "del_bravo_late_paid_003",
      event_type: "invoice.paid",
      tenant_id: "tenant-bravo",
      subscription_id: "sub_bravo_01",
      event_version: 3,
      plan: "growth",
      seat_limit: 25,
    };
    const rawLate = JSON.stringify(latePaidPayload);
    const sigLate = await signWebhookPayload({
      secret: engine.webhookSecret,
      rawBody: rawLate,
      timestampSec: nowSec,
    });
    if (isAborted()) return abortedResult();
    const res2 = await engine.receiveWebhook({
      rawBody: rawLate,
      signatureHeader: sigLate,
      nowSec,
      expectedEpoch: startEpoch,
    });
    if (isAborted() || res2.status === "aborted_by_reset") return abortedResult();
    steps.push({ label: "2) Delayed invoice.paid (v3) arrives out-of-order", response: res2 });
  } else if (scenarioId === "security_attack") {
    const forgedPayload = {
      delivery_id: "del_forged_enterprise_999",
      event_type: "subscription.updated",
      tenant_id: "tenant-alpha",
      subscription_id: "sub_alpha_01",
      event_version: 99,
      plan: "enterprise",
      seat_limit: 999,
    };
    const rawForged = JSON.stringify(forgedPayload);
    const badSig = `t=${nowSec},v1=${"a".repeat(64)}`;
    if (isAborted()) return abortedResult();
    const res1 = await engine.receiveWebhook({
      rawBody: rawForged,
      signatureHeader: badSig,
      nowSec,
      expectedEpoch: startEpoch,
    });
    if (isAborted() || res1.status === "aborted_by_reset") return abortedResult();
    steps.push({ label: "1) Tampered payload with forged HMAC", response: res1 });

    const staleTs = nowSec - 900; // 15 minutes old (> 300s replay window)
    const staleSig = await signWebhookPayload({
      secret: engine.webhookSecret,
      rawBody: rawForged,
      timestampSec: staleTs,
    });
    if (isAborted()) return abortedResult();
    const res2 = await engine.receiveWebhook({
      rawBody: rawForged,
      signatureHeader: staleSig,
      nowSec,
      expectedEpoch: startEpoch,
    });
    if (isAborted() || res2.status === "aborted_by_reset") return abortedResult();
    steps.push({ label: "2) Valid HMAC but 15-minute-old replay timestamp", response: res2 });
  } else if (scenarioId === "downstream_503_dlq") {
    if (isAborted()) return abortedResult();
    engine.setDownstreamHealth(
      false,
      "503 Service Unavailable: Entitlement provisioning adapter unreachable",
    );
    const payload = {
      delivery_id: "del_charlie_ent_002",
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
      timestampSec: nowSec,
    });
    if (isAborted()) return abortedResult();
    const res1 = await engine.receiveWebhook({
      rawBody,
      signatureHeader: sig,
      nowSec,
      expectedEpoch: startEpoch,
    });
    if (isAborted() || res1.status === "aborted_by_reset") return abortedResult();
    steps.push({ label: "1) Initial webhook hits downstream 503 -> Retry Queue", response: res1 });

    const retry1 = await engine.processRetryQueue({ forceAll: true, expectedEpoch: startEpoch });
    if (isAborted() || retry1.aborted_by_reset) return abortedResult();
    steps.push({ label: "2) Retry attempt #2 (backoff 2000ms) -> still 503", response: retry1 });

    const retry2 = await engine.processRetryQueue({ forceAll: true, expectedEpoch: startEpoch });
    if (isAborted() || retry2.aborted_by_reset) return abortedResult();
    steps.push({ label: "3) Retry attempt #3 exhausted -> Moved to DLQ", response: retry2 });

    if (options.autoRecover !== false) {
      if (isAborted()) return abortedResult();
      engine.setDownstreamHealth(true);
      const pendingDlq = engine.dlq.find(
        (d) => d.delivery_id === payload.delivery_id && d.status === "pending_manual_replay",
      );
      if (pendingDlq) {
        const replayed = await engine.replayDlqItem(pendingDlq.dlq_id, { expectedEpoch: startEpoch });
        if (isAborted() || replayed.status === "aborted_by_reset") return abortedResult();
        steps.push({
          label: `4) Downstream restored -> Manual DLQ replay (${pendingDlq.dlq_id})`,
          response: replayed,
        });
      }
    }
  } else {
    throw new Error(`Unknown scenario: ${scenarioId}`);
  }

  if (isAborted()) return abortedResult();
  return {
    scenario_id: scenarioId,
    steps,
    metrics: engine.getMetrics(),
  };
}
