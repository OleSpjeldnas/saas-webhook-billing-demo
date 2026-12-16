/**
 * Controlled-Environment Demonstration
 * Zero-dependency Node.js (>=18) HTTP REST API Server for SaaS Billing Webhooks.
 */

import http from "node:http";
import { fileURLToPath } from "node:url";
import { BillingWebhookEngine } from "./engine.mjs";

const MAX_BODY_BYTES = 128 * 1024;

function sendJson(res, statusCode, body) {
  const payload = JSON.stringify(body, null, 2);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload),
    "X-Demo-Environment": "Controlled-Environment Demonstration",
  });
  res.end(payload);
}

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;
    req.on("data", (chunk) => {
      totalBytes += chunk.length;
      if (totalBytes > MAX_BODY_BYTES) {
        reject(Object.assign(new Error("Payload exceeds maximum allowed size"), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

export function createWebhookServer(options = {}) {
  const engine = options.engine || new BillingWebhookEngine(options);

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
      const pathname = url.pathname;
      const method = req.method || "GET";

      if (method === "GET" && pathname === "/health") {
        return sendJson(res, 200, {
          status: "ok",
          environment: "Controlled-Environment Demonstration",
          downstream_healthy: engine.downstreamHealthy,
        });
      }

      if (method === "POST" && pathname === "/webhooks/billing") {
        const rawBody = await readRawBody(req);
        const signatureHeader = req.headers["x-webhook-signature"] || "";
        const result = await engine.receiveWebhook({ rawBody, signatureHeader });
        return sendJson(res, result.statusCode || 200, result);
      }

      if (method === "GET" && pathname === "/tenants") {
        return sendJson(res, 200, { tenants: engine.getSnapshot().tenants });
      }

      if (method === "GET" && pathname.startsWith("/tenants/")) {
        const tenantId = decodeURIComponent(pathname.slice("/tenants/".length));
        const tenant = engine.tenants.get(tenantId);
        if (!tenant) {
          return sendJson(res, 404, { status: "not_found", tenant_id: tenantId });
        }
        return sendJson(res, 200, { tenant });
      }

      if (method === "GET" && pathname === "/ledger/idempotency") {
        return sendJson(res, 200, { entries: engine.getSnapshot().idempotency_ledger });
      }

      if (method === "GET" && pathname === "/queues/retry") {
        return sendJson(res, 200, { retry_queue: engine.getSnapshot().retry_queue });
      }

      if (method === "POST" && pathname === "/queues/retry/process") {
        const rawBody = await readRawBody(req);
        const body = rawBody.trim() ? JSON.parse(rawBody) : {};
        const result = await engine.processRetryQueue({ forceAll: Boolean(body.force_all) });
        return sendJson(res, 200, result);
      }

      if (method === "GET" && pathname === "/queues/dlq") {
        return sendJson(res, 200, { dlq: engine.getSnapshot().dlq });
      }

      const replayMatch = pathname.match(/^\/queues\/dlq\/([^/]+)\/replay$/);
      if (method === "POST" && replayMatch) {
        const dlqId = decodeURIComponent(replayMatch[1]);
        const result = await engine.replayDlqItem(dlqId);
        return sendJson(res, result.statusCode || 200, result);
      }

      if (method === "GET" && pathname === "/audit") {
        return sendJson(res, 200, { audit_log: engine.getSnapshot().audit_log });
      }

      if (method === "GET" && pathname === "/metrics") {
        return sendJson(res, 200, { metrics: engine.getMetrics() });
      }

      if (method === "POST" && pathname === "/admin/downstream") {
        const rawBody = await readRawBody(req);
        const body = rawBody.trim() ? JSON.parse(rawBody) : {};
        if (typeof body.healthy !== "boolean") {
          return sendJson(res, 400, { status: "rejected", reason: "Field healthy (boolean) is required" });
        }
        const status = engine.setDownstreamHealth(body.healthy, body.reason);
        return sendJson(res, 200, status);
      }

      return sendJson(res, 404, { status: "not_found", path: pathname });
    } catch (err) {
      const code = err?.statusCode || (err instanceof SyntaxError ? 400 : 500);
      return sendJson(res, code, {
        status: "error",
        message: err?.message || "Internal server error",
      });
    }
  });

  return { server, engine };
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  const port = Number(process.env.PORT || 8787);
  const host = process.env.HOST || "127.0.0.1";
  const secret = process.env.WEBHOOK_SECRET || "whsec_demo_controlled_env_key_2026";
  const { server } = createWebhookServer({ webhookSecret: secret });
  server.listen(port, host, () => {
    console.log(
      `[Controlled-Environment Demonstration] SaaS Billing Webhook API listening on http://${host}:${port}`,
    );
  });
}
