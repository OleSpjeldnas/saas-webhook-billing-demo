/**
 * Controlled-Environment Demonstration
 * End-to-end HTTP REST API integration tests against src/server.mjs.
 */

import test from "node:test";
import assert from "node:assert/strict";
import { signWebhookPayload } from "../src/crypto.mjs";
import { createWebhookServer } from "../src/server.mjs";

async function startTestServer() {
  const { server, engine } = createWebhookServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;
  return {
    baseUrl,
    engine,
    close: () => new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

test("HTTP API handles health, signed webhook, dedup, DLQ replay, and metrics", async () => {
  const ctx = await startTestServer();
  try {
    const healthRes = await fetch(`${ctx.baseUrl}/health`);
    assert.equal(healthRes.status, 200);
    const healthJson = await healthRes.json();
    assert.equal(healthJson.status, "ok");
    assert.equal(healthJson.environment, "Controlled-Environment Demonstration");

    // 1. Valid signed webhook upgrade
    const upgradeBody = JSON.stringify({
      delivery_id: "del_http_alpha_002",
      event_type: "subscription.updated",
      tenant_id: "tenant-alpha",
      subscription_id: "sub_alpha_01",
      event_version: 2,
      plan: "growth",
      seat_limit: 25,
    });
    const sig = await signWebhookPayload({
      secret: ctx.engine.webhookSecret,
      rawBody: upgradeBody,
    });

    const res1 = await fetch(`${ctx.baseUrl}/webhooks/billing`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Webhook-Signature": sig,
      },
      body: upgradeBody,
    });
    assert.equal(res1.status, 200);
    const json1 = await res1.json();
    assert.equal(json1.status, "applied");
    assert.equal(json1.tenant.plan, "growth");

    // 2. Duplicate delivery over HTTP -> deduplicated
    const res2 = await fetch(`${ctx.baseUrl}/webhooks/billing`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Webhook-Signature": sig,
      },
      body: upgradeBody,
    });
    assert.equal(res2.status, 200);
    const json2 = await res2.json();
    assert.equal(json2.status, "deduplicated");

    // 3. Forged signature over HTTP -> 401
    const resForged = await fetch(`${ctx.baseUrl}/webhooks/billing`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Webhook-Signature": `t=${Math.floor(Date.now() / 1000)},v1=${"0".repeat(64)}`,
      },
      body: upgradeBody,
    });
    assert.equal(resForged.status, 401);

    // 4. Toggle downstream 503, enqueue retry, exhaust to DLQ, restore, replay
    const downRes = await fetch(`${ctx.baseUrl}/admin/downstream`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ healthy: false, reason: "503 HTTP test outage" }),
    });
    assert.equal(downRes.status, 200);

    const charlieBody = JSON.stringify({
      delivery_id: "del_http_charlie_002",
      event_type: "subscription.updated",
      tenant_id: "tenant-charlie",
      subscription_id: "sub_charlie_01",
      event_version: 2,
      plan: "enterprise",
      seat_limit: 100,
    });
    const charlieSig = await signWebhookPayload({
      secret: ctx.engine.webhookSecret,
      rawBody: charlieBody,
    });
    const queuedRes = await fetch(`${ctx.baseUrl}/webhooks/billing`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Webhook-Signature": charlieSig,
      },
      body: charlieBody,
    });
    assert.equal(queuedRes.status, 202);

    // Exhaust retries via HTTP endpoint
    await fetch(`${ctx.baseUrl}/queues/retry/process`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ force_all: true }),
    });
    await fetch(`${ctx.baseUrl}/queues/retry/process`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ force_all: true }),
    });

    const dlqRes = await fetch(`${ctx.baseUrl}/queues/dlq`);
    const dlqJson = await dlqRes.json();
    assert.equal(dlqJson.dlq.length, 1);

    // Restore downstream and replay via HTTP
    await fetch(`${ctx.baseUrl}/admin/downstream`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ healthy: true }),
    });
    const replayRes = await fetch(`${ctx.baseUrl}/queues/dlq/${dlqJson.dlq[0].dlq_id}/replay`, {
      method: "POST",
    });
    assert.equal(replayRes.status, 200);
    const replayJson = await replayRes.json();
    assert.equal(replayJson.status, "applied_after_dlq_replay");

    // Verify metrics endpoint
    const metricsRes = await fetch(`${ctx.baseUrl}/metrics`);
    const metricsJson = await metricsRes.json();
    assert.equal(metricsJson.metrics.state_drift_count, 0);
    assert.equal(metricsJson.metrics.dlq_replayed, 1);
    assert.equal(metricsJson.metrics.deduplicated, 1);
    assert.equal(metricsJson.metrics.rejected_forged_total, 1);
  } finally {
    await ctx.close();
  }
});
