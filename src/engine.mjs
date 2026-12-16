/**
 * Controlled-Environment Demonstration
 * Shared Multi-Tenant SaaS Billing & Entitlement Webhook Engine.
 * Runs identically in Node.js HTTP server and live browser staging UI.
 */

import { verifyWebhookSignature } from "./crypto.mjs";

export const PLAN_CATALOG = Object.freeze({
  free: { seat_limit: 3, entitlements: ["core_api"] },
  starter: { seat_limit: 10, entitlements: ["core_api", "webhooks_basic"] },
  growth: {
    seat_limit: 25,
    entitlements: ["core_api", "webhooks_basic", "audit_export", "sso_saml"],
  },
  enterprise: {
    seat_limit: 100,
    entitlements: [
      "core_api",
      "webhooks_basic",
      "audit_export",
      "sso_saml",
      "dedicated_sla",
      "custom_retention",
    ],
  },
});

const SUPPORTED_EVENT_TYPES = new Set([
  "subscription.created",
  "subscription.updated",
  "invoice.paid",
  "invoice.payment_failed",
  "subscription.canceled",
]);

function clone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

function nowPerfMs() {
  if (typeof performance !== "undefined" && typeof performance.now === "function") {
    return performance.now();
  }
  return Date.now();
}

export class BillingWebhookEngine {
  constructor(options = {}) {
    this.webhookSecret = options.webhookSecret || "whsec_demo_controlled_env_key_2026";
    this.replayWindowSec = options.replayWindowSec ?? 300;
    this.maxRetryAttempts = options.maxRetryAttempts ?? 3;
    this.baseBackoffMs = options.baseBackoffMs ?? 1000;
    this.clockMs = options.clockMs || (() => Date.now());
    this.downstreamHealthy = options.downstreamHealthy ?? true;
    this.downstreamFailureReason = "503 Service Unavailable: Entitlement provisioning adapter timeout";
    this.downstreamHook = options.downstreamHook || null;

    this.tenants = new Map();
    this.seededTenants = new Map();
    this.canonicalTenantEvents = new Map();
    this.idempotencyLedger = new Map();
    this.inFlightDeliveries = new Set();
    this.inFlightDlqReplays = new Map();
    this.supersededSubscriptions = new Map();
    this.tenantStateRevisions = new Map();
    this._tenantLocks = new Map();
    this._retryLock = Promise.resolve();
    this._epoch = 0;
    this.retryQueue = [];
    this.dlq = [];
    this.auditLog = [];
    this.latenciesMs = [];
    this.appliedEventHistory = [];

    this.counters = {
      total_received: 0,
      applied: 0,
      deduplicated: 0,
      stale_ignored: 0,
      rejected_signature: 0,
      rejected_replay_window: 0,
      rejected_invalid_payload: 0,
      queued_for_retry: 0,
      retried_recovered: 0,
      dlq_parked: 0,
      dlq_replayed: 0,
    };

    this._seedDefaultTenants();
  }

  _seedDefaultTenants() {
    const seeded = [
      {
        tenant_id: "tenant-alpha",
        subscription_id: "sub_alpha_01",
        plan: "starter",
        status: "active",
        last_event_version: 1,
      },
      {
        tenant_id: "tenant-bravo",
        subscription_id: "sub_bravo_01",
        plan: "growth",
        status: "active",
        last_event_version: 2,
      },
      {
        tenant_id: "tenant-charlie",
        subscription_id: "sub_charlie_01",
        plan: "starter",
        status: "active",
        last_event_version: 1,
      },
    ];
    const ts = new Date(this.clockMs()).toISOString();
    this.seededTenants.clear();
    this.tenantStateRevisions.clear();
    for (const item of seeded) {
      const catalog = PLAN_CATALOG[item.plan];
      const baseState = {
        tenant_id: item.tenant_id,
        subscription_id: item.subscription_id,
        plan: item.plan,
        seat_limit: catalog.seat_limit,
        entitlements: [...catalog.entitlements],
        status: item.status,
        last_event_version: item.last_event_version,
        state_revision: 0,
        last_event_type: "seeded.initial",
        updated_at: ts,
      };
      this.seededTenants.set(item.tenant_id, clone(baseState));
      this.tenants.set(item.tenant_id, clone(baseState));
      this.tenantStateRevisions.set(item.tenant_id, 0);
    }
  }

  reset() {
    this._epoch += 1;
    this.tenants.clear();
    this.seededTenants.clear();
    this.canonicalTenantEvents.clear();
    this.idempotencyLedger.clear();
    this.inFlightDeliveries.clear();
    this.inFlightDlqReplays.clear();
    this.supersededSubscriptions.clear();
    this.tenantStateRevisions.clear();
    this._tenantLocks.clear();
    this._retryLock = Promise.resolve();
    this.retryQueue = [];
    this.dlq = [];
    this.auditLog = [];
    this.latenciesMs = [];
    this.appliedEventHistory = [];
    this.downstreamHealthy = true;
    for (const key of Object.keys(this.counters)) {
      this.counters[key] = 0;
    }
    this._seedDefaultTenants();
  }

  _withTenantLock(tenantId, fn) {
    const lockEpoch = this._epoch;
    const prev = this._tenantLocks.get(tenantId) || Promise.resolve();
    let release;
    const gate = new Promise((resolve) => {
      release = resolve;
    });
    const tail = prev.then(() => gate);
    this._tenantLocks.set(tenantId, tail);
    return prev.then(async () => {
      try {
        return await fn();
      } finally {
        release();
        if (lockEpoch === this._epoch && this._tenantLocks.get(tenantId) === tail) {
          this._tenantLocks.delete(tenantId);
        }
      }
    });
  }

  setDownstreamHealth(healthy, reason) {
    this.downstreamHealthy = Boolean(healthy);
    if (reason) {
      this.downstreamFailureReason = String(reason);
    }
    this._recordAudit({
      action: "downstream_health_changed",
      outcome: this.downstreamHealthy ? "healthy" : "degraded_503",
      detail: this.downstreamHealthy
        ? "Downstream entitlement provisioning adapter restored (HTTP 200)"
        : this.downstreamFailureReason,
    });
    return {
      downstream_healthy: this.downstreamHealthy,
      reason: this.downstreamHealthy ? "OK" : this.downstreamFailureReason,
    };
  }

  _recordAudit(entry) {
    const record = {
      audit_id: `aud_${String(this.auditLog.length + 1).padStart(4, "0")}`,
      timestamp: new Date(this.clockMs()).toISOString(),
      ...entry,
    };
    this.auditLog.push(record);
    return record;
  }

  _validatePayload(payload) {
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      return "Payload must be a JSON object";
    }
    const requiredStrings = ["delivery_id", "event_type", "tenant_id", "subscription_id"];
    for (const field of requiredStrings) {
      if (typeof payload[field] !== "string" || !payload[field].trim()) {
        return `Missing or invalid field: ${field}`;
      }
    }
    if (!SUPPORTED_EVENT_TYPES.has(payload.event_type)) {
      return `Unsupported event_type: ${payload.event_type}`;
    }
    if (!Number.isInteger(payload.event_version) || payload.event_version < 1) {
      return "Field event_version must be a positive integer";
    }
    if (payload.event_type !== "subscription.canceled") {
      if (typeof payload.plan !== "string" || !Object.prototype.hasOwnProperty.call(PLAN_CATALOG, payload.plan)) {
        return `Missing or unknown plan for ${payload.event_type}: ${payload.plan}`;
      }
      if (!Number.isInteger(payload.seat_limit) || payload.seat_limit < 0 || payload.seat_limit > 10000) {
        return `Field seat_limit must be an integer between 0 and 10000 for ${payload.event_type}`;
      }
    } else {
      if (
        payload.plan !== undefined &&
        (typeof payload.plan !== "string" || !Object.prototype.hasOwnProperty.call(PLAN_CATALOG, payload.plan))
      ) {
        return `Unknown plan: ${payload.plan}`;
      }
      if (
        payload.seat_limit !== undefined &&
        (!Number.isInteger(payload.seat_limit) || payload.seat_limit < 0 || payload.seat_limit > 10000)
      ) {
        return "Field seat_limit must be an integer between 0 and 10000";
      }
    }
    return null;
  }

  _computeNextTenantState(_currentTenant, event, nowIso) {
    // Full-snapshot state derivation: next entitlements depend strictly on the incoming event,
    // guaranteeing arrival-order independence under monotonic event_version ordering.
    if (event.event_type === "subscription.canceled") {
      return {
        tenant_id: event.tenant_id,
        subscription_id: event.subscription_id,
        plan: "free",
        seat_limit: PLAN_CATALOG.free.seat_limit,
        entitlements: [...PLAN_CATALOG.free.entitlements],
        status: "canceled",
        last_event_version: event.event_version,
        last_event_type: event.event_type,
        updated_at: nowIso,
      };
    }

    const catalog = PLAN_CATALOG[event.plan];
    const status = event.event_type === "invoice.payment_failed" ? "past_due" : "active";
    return {
      tenant_id: event.tenant_id,
      subscription_id: event.subscription_id,
      plan: event.plan,
      seat_limit: event.seat_limit,
      entitlements: [...catalog.entitlements],
      status,
      last_event_version: event.event_version,
      last_event_type: event.event_type,
      updated_at: nowIso,
    };
  }

  async _invokeDownstream(nextTenantState, event) {
    if (this.downstreamHook) {
      try {
        const res = await this.downstreamHook(nextTenantState, event);
        if (res && typeof res === "object") {
          return res;
        }
        return { ok: false, statusCode: 503, error: "Downstream hook returned invalid response" };
      } catch (err) {
        return {
          ok: false,
          statusCode: 503,
          error: err instanceof Error ? err.message : String(err),
        };
      }
    }
    if (!this.downstreamHealthy) {
      return { ok: false, statusCode: 503, error: this.downstreamFailureReason };
    }
    return { ok: true, statusCode: 200 };
  }

  _entitlementStatesEqual(a, b) {
    if (!a || !b) {
      return a === b;
    }
    return (
      a.tenant_id === b.tenant_id &&
      a.subscription_id === b.subscription_id &&
      a.plan === b.plan &&
      a.seat_limit === b.seat_limit &&
      a.status === b.status &&
      a.last_event_type === b.last_event_type &&
      JSON.stringify(a.entitlements) === JSON.stringify(b.entitlements)
    );
  }

  _tenantStatesEqual(a, b) {
    if (!a || !b) {
      return a === b;
    }
    return this._entitlementStatesEqual(a, b) && a.last_event_version === b.last_event_version;
  }

  _nextTenantRevision(tenantId) {
    const nextRev = (this.tenantStateRevisions.get(tenantId) || 0) + 1;
    this.tenantStateRevisions.set(tenantId, nextRev);
    return nextRev;
  }

  _compareDeliveryIds(a, b) {
    const sa = String(a);
    const sb = String(b);
    if (sa < sb) return -1;
    if (sa > sb) return 1;
    return 0;
  }

  _foldTenantEvents(tenantId, events, fallbackNowIso = "") {
    let current = this.seededTenants.has(tenantId) ? clone(this.seededTenants.get(tenantId)) : null;
    let maxSeenVersion = current ? current.last_event_version : 0;
    const superseded = new Set();
    const sorted = [...events].sort(
      (a, b) => a.event_version - b.event_version || this._compareDeliveryIds(a.delivery_id, b.delivery_id),
    );
    const ignoredReasonByDelivery = new Map();

    for (const ev of sorted) {
      if (ev.event_version > maxSeenVersion) {
        maxSeenVersion = ev.event_version;
      }
      const isSuperseded = superseded.has(ev.subscription_id);
      const isStale = Boolean(current && ev.event_version <= current.last_event_version);
      if (isSuperseded || isStale) {
        ignoredReasonByDelivery.set(ev.delivery_id, isSuperseded ? "superseded" : "stale");
        continue;
      }
      if (current && current.subscription_id !== ev.subscription_id) {
        superseded.add(current.subscription_id);
      }
      current = this._computeNextTenantState(current, ev, ev._recorded_at || fallbackNowIso);
    }

    if (current && maxSeenVersion > current.last_event_version) {
      current = { ...current, last_event_version: maxSeenVersion };
    }

    return { state: current, superseded, ignoredReasonByDelivery };
  }

  async _applyEventCore(event, sourceTag, opEpoch = this._epoch) {
    if (opEpoch !== this._epoch) {
      return {
        applied: false,
        retryable: false,
        abortedByReset: true,
        result: {
          statusCode: 409,
          status: "aborted_by_reset",
          delivery_id: event.delivery_id,
          tenant_id: event.tenant_id,
        },
      };
    }
    const existing = this.tenants.get(event.tenant_id) || null;
    const nowIso = new Date(this.clockMs()).toISOString();
    const tenantEvents = this.canonicalTenantEvents.get(event.tenant_id) || new Map();
    const candidateEvent = { ...clone(event), _recorded_at: nowIso };
    const candidateEvents = [...tenantEvents.values(), candidateEvent];
    const folded = this._foldTenantEvents(event.tenant_id, candidateEvents, nowIso);
    const entitlementsChanged = !this._entitlementStatesEqual(existing, folded.state);
    const versionAdvanced = Boolean(
      folded.state && (!existing || folded.state.last_event_version > existing.last_event_version),
    );
    const eventWasIgnored = folded.ignoredReasonByDelivery.has(event.delivery_id);
    const shouldApply = entitlementsChanged || (versionAdvanced && !eventWasIgnored);

    if (!shouldApply) {
      const prevVersion = existing ? existing.last_event_version : 0;
      if (!this.canonicalTenantEvents.has(event.tenant_id)) {
        this.canonicalTenantEvents.set(event.tenant_id, new Map());
      }
      this.canonicalTenantEvents.get(event.tenant_id).set(event.delivery_id, candidateEvent);
      this.supersededSubscriptions.set(event.tenant_id, folded.superseded);
      if (existing && folded.state && folded.state.last_event_version > existing.last_event_version) {
        const updatedExisting = { ...existing, last_event_version: folded.state.last_event_version };
        this.tenants.set(event.tenant_id, updatedExisting);
      }
      const preservedTenant = this.tenants.get(event.tenant_id) || existing;
      this.counters.stale_ignored += 1;

      const ignoreKind = folded.ignoredReasonByDelivery.get(event.delivery_id) || "stale";
      const isSupersededSub = ignoreKind === "superseded" || folded.superseded.has(event.subscription_id);
      const reasonDetail = isSupersededSub
        ? `Superseded subscription ${event.subscription_id} (v${event.event_version}) rejected after tenant transitioned to ${preservedTenant?.subscription_id} (v${prevVersion}, ${preservedTenant?.status}); state preserved`
        : `Incoming v${event.event_version} <= current v${prevVersion} (${preservedTenant?.status ?? "none"}); state preserved`;
      const result = {
        statusCode: 200,
        status: "ignored_stale_version",
        delivery_id: event.delivery_id,
        tenant_id: event.tenant_id,
        incoming_version: event.event_version,
        current_version: prevVersion,
        tenant: preservedTenant ? clone(preservedTenant) : null,
      };
      this.idempotencyLedger.set(event.delivery_id, {
        delivery_id: event.delivery_id,
        tenant_id: event.tenant_id,
        event_type: event.event_type,
        event_version: event.event_version,
        status: "ignored_stale_version",
        first_seen_at: this.idempotencyLedger.get(event.delivery_id)?.first_seen_at || nowIso,
        updated_at: nowIso,
        response: result,
      });
      this._recordAudit({
        action: "webhook_stale_ignored",
        delivery_id: event.delivery_id,
        tenant_id: event.tenant_id,
        event_type: event.event_type,
        event_version: event.event_version,
        outcome: "ignored_stale_version",
        detail: reasonDetail,
      });
      return { applied: false, retryable: false, result };
    }

    const nextRevision = this._nextTenantRevision(event.tenant_id);
    const nextState = { ...folded.state, state_revision: nextRevision };
    const downstream = await this._invokeDownstream(nextState, event);
    if (opEpoch !== this._epoch) {
      return {
        applied: false,
        retryable: false,
        abortedByReset: true,
        result: {
          statusCode: 409,
          status: "aborted_by_reset",
          delivery_id: event.delivery_id,
          tenant_id: event.tenant_id,
        },
      };
    }
    if (!downstream.ok) {
      return {
        applied: false,
        retryable: true,
        error: downstream.error || "Downstream 503 failure",
        statusCode: downstream.statusCode || 503,
      };
    }

    if (!this.canonicalTenantEvents.has(event.tenant_id)) {
      this.canonicalTenantEvents.set(event.tenant_id, new Map());
    }
    this.canonicalTenantEvents.get(event.tenant_id).set(event.delivery_id, candidateEvent);
    this.supersededSubscriptions.set(event.tenant_id, folded.superseded);

    this.tenants.set(event.tenant_id, nextState);
    this.appliedEventHistory.push({
      delivery_id: event.delivery_id,
      tenant_id: event.tenant_id,
      subscription_id: event.subscription_id,
      event_type: event.event_type,
      event_version: event.event_version,
      plan: event.plan,
      seat_limit: event.seat_limit,
      source: sourceTag,
    });

    const outcomeStatus =
      sourceTag === "retry"
        ? "applied_after_retry"
        : sourceTag === "dlq_replay"
          ? "applied_after_dlq_replay"
          : "applied";

    if (sourceTag === "direct") {
      this.counters.applied += 1;
    } else if (sourceTag === "retry") {
      this.counters.applied += 1;
      this.counters.retried_recovered += 1;
    } else if (sourceTag === "dlq_replay") {
      this.counters.applied += 1;
      this.counters.dlq_replayed += 1;
    }

    const result = {
      statusCode: 200,
      status: outcomeStatus,
      delivery_id: event.delivery_id,
      tenant_id: event.tenant_id,
      event_version: event.event_version,
      tenant: clone(nextState),
    };

    const existingLedger = this.idempotencyLedger.get(event.delivery_id);
    this.idempotencyLedger.set(event.delivery_id, {
      delivery_id: event.delivery_id,
      tenant_id: event.tenant_id,
      event_type: event.event_type,
      event_version: event.event_version,
      status: outcomeStatus,
      first_seen_at: existingLedger?.first_seen_at || nowIso,
      updated_at: nowIso,
      response: result,
    });

    this._recordAudit({
      action: `webhook_${outcomeStatus}`,
      delivery_id: event.delivery_id,
      tenant_id: event.tenant_id,
      event_type: event.event_type,
      event_version: event.event_version,
      outcome: outcomeStatus,
      detail: `Tenant ${event.tenant_id} -> plan=${nextState.plan}, seats=${nextState.seat_limit}, status=${nextState.status}, v${nextState.last_event_version}`,
    });

    return { applied: true, retryable: false, result };
  }

  async receiveWebhook({ rawBody, signatureHeader, nowSec, expectedEpoch }) {
    const startPerf = nowPerfMs();
    const opEpoch = Number.isInteger(expectedEpoch) ? expectedEpoch : this._epoch;
    if (opEpoch !== this._epoch) {
      return { statusCode: 409, status: "aborted_by_reset" };
    }
    this.counters.total_received += 1;

    const currentSec = Number.isFinite(nowSec) ? nowSec : Math.floor(this.clockMs() / 1000);
    const sigCheck = await verifyWebhookSignature({
      secret: this.webhookSecret,
      rawBody,
      signatureHeader,
      nowSec: currentSec,
      toleranceSec: this.replayWindowSec,
    });
    if (opEpoch !== this._epoch) {
      return { statusCode: 409, status: "aborted_by_reset" };
    }

    if (!sigCheck.valid) {
      if (sigCheck.reason === "replay_window_exceeded") {
        this.counters.rejected_replay_window += 1;
      } else {
        this.counters.rejected_signature += 1;
      }
      this._recordAudit({
        action: "webhook_rejected_security",
        outcome: sigCheck.reason,
        detail:
          sigCheck.reason === "replay_window_exceeded"
            ? `Signature timestamp age ${sigCheck.ageSec}s exceeds ${sigCheck.toleranceSec}s replay window`
            : `Webhook signature verification failed (${sigCheck.reason})`,
      });
      this._recordLatency(startPerf);
      return {
        statusCode: 401,
        status: "rejected",
        reason: sigCheck.reason,
      };
    }

    let payload;
    try {
      payload = JSON.parse(rawBody);
    } catch {
      this.counters.rejected_invalid_payload += 1;
      this._recordAudit({
        action: "webhook_rejected_payload",
        outcome: "invalid_json",
        detail: "Raw body is not valid JSON",
      });
      this._recordLatency(startPerf);
      return {
        statusCode: 400,
        status: "rejected",
        reason: "invalid_json",
      };
    }

    const validationError = this._validatePayload(payload);
    if (validationError) {
      this.counters.rejected_invalid_payload += 1;
      this._recordAudit({
        action: "webhook_rejected_payload",
        delivery_id: payload?.delivery_id || "unknown",
        outcome: "schema_validation_failed",
        detail: validationError,
      });
      this._recordLatency(startPerf);
      return {
        statusCode: 400,
        status: "rejected",
        reason: validationError,
      };
    }

    if (this.idempotencyLedger.has(payload.delivery_id) || this.inFlightDeliveries.has(payload.delivery_id)) {
      const prior = this.idempotencyLedger.get(payload.delivery_id);
      const priorStatus = prior ? prior.status : "in_flight";
      this.counters.deduplicated += 1;
      this._recordAudit({
        action: "webhook_deduplicated",
        delivery_id: payload.delivery_id,
        tenant_id: payload.tenant_id,
        event_type: payload.event_type,
        event_version: payload.event_version,
        outcome: "deduplicated",
        detail: `Duplicate delivery ignored; returning cached status (${priorStatus})`,
      });
      this._recordLatency(startPerf);
      return {
        statusCode: 200,
        status: "deduplicated",
        deduplicated: true,
        original_status: priorStatus,
        delivery_id: payload.delivery_id,
        tenant_id: payload.tenant_id,
      };
    }

    this.inFlightDeliveries.add(payload.delivery_id);
    try {
      return await this._withTenantLock(payload.tenant_id, async () => {
        if (opEpoch !== this._epoch) {
          return {
            statusCode: 409,
            status: "aborted_by_reset",
            delivery_id: payload.delivery_id,
            tenant_id: payload.tenant_id,
          };
        }
        if (this.idempotencyLedger.has(payload.delivery_id)) {
          const prior = this.idempotencyLedger.get(payload.delivery_id);
          this.counters.deduplicated += 1;
          this._recordAudit({
            action: "webhook_deduplicated",
            delivery_id: payload.delivery_id,
            tenant_id: payload.tenant_id,
            event_type: payload.event_type,
            event_version: payload.event_version,
            outcome: "deduplicated",
            detail: `Duplicate delivery ignored; returning cached status (${prior.status})`,
          });
          this._recordLatency(startPerf);
          return {
            statusCode: 200,
            status: "deduplicated",
            deduplicated: true,
            original_status: prior.status,
            delivery_id: payload.delivery_id,
            tenant_id: payload.tenant_id,
          };
        }

        const attempt = await this._applyEventCore(payload, "direct", opEpoch);
        if (attempt.abortedByReset || opEpoch !== this._epoch) {
          return {
            statusCode: 409,
            status: "aborted_by_reset",
            delivery_id: payload.delivery_id,
            tenant_id: payload.tenant_id,
          };
        }
        if (attempt.retryable) {
          const nowMs = this.clockMs();
          const backoffMs = this.baseBackoffMs;
          const retryJob = {
            retry_id: `rty_${String(this.counters.queued_for_retry + 1).padStart(4, "0")}`,
            delivery_id: payload.delivery_id,
            tenant_id: payload.tenant_id,
            attempt: 1,
            max_attempts: this.maxRetryAttempts,
            backoff_ms: backoffMs,
            next_retry_at_ms: nowMs + backoffMs,
            next_retry_at: new Date(nowMs + backoffMs).toISOString(),
            last_error: attempt.error,
            payload: clone(payload),
          };
          this.retryQueue.push(retryJob);
          this.counters.queued_for_retry += 1;

          const queuedResult = {
            statusCode: 202,
            status: "queued_for_retry",
            delivery_id: payload.delivery_id,
            tenant_id: payload.tenant_id,
            retry_id: retryJob.retry_id,
            attempt: 1,
            next_retry_ms: backoffMs,
            error: attempt.error,
          };
          this.idempotencyLedger.set(payload.delivery_id, {
            delivery_id: payload.delivery_id,
            tenant_id: payload.tenant_id,
            event_type: payload.event_type,
            event_version: payload.event_version,
            status: "queued_for_retry",
            first_seen_at: new Date(nowMs).toISOString(),
            updated_at: new Date(nowMs).toISOString(),
            response: queuedResult,
          });
          this._recordAudit({
            action: "webhook_retry_scheduled",
            delivery_id: payload.delivery_id,
            tenant_id: payload.tenant_id,
            event_type: payload.event_type,
            event_version: payload.event_version,
            outcome: "queued_for_retry",
            detail: `Attempt 1/${this.maxRetryAttempts} failed (${attempt.error}); scheduled backoff ${backoffMs}ms`,
          });
          this._recordLatency(startPerf);
          return queuedResult;
        }

        this._recordLatency(startPerf);
        return attempt.result;
      });
    } finally {
      if (opEpoch === this._epoch) {
        this.inFlightDeliveries.delete(payload.delivery_id);
      }
    }
  }

  async processRetryQueue({ forceAll = false, nowMs, expectedEpoch } = {}) {
    const opEpoch = Number.isInteger(expectedEpoch) ? expectedEpoch : this._epoch;
    if (opEpoch !== this._epoch) {
      return {
        aborted_by_reset: true,
        processed_count: 0,
        remaining_retry_count: this.retryQueue.length,
        dlq_pending_count: this.dlq.filter((d) => d.status === "pending_manual_replay").length,
        results: [],
      };
    }
    const runPass = async () => {
      if (opEpoch !== this._epoch) {
        return {
          aborted_by_reset: true,
          processed_count: 0,
          remaining_retry_count: this.retryQueue.length,
          dlq_pending_count: this.dlq.filter((d) => d.status === "pending_manual_replay").length,
          results: [],
        };
      }
      const currentMs = Number.isFinite(nowMs) ? nowMs : this.clockMs();
      const jobsSnapshot = [...this.retryQueue];
      this.retryQueue = [];
      const remaining = [];
      const processed = [];
      let idx = 0;

      try {
        for (; idx < jobsSnapshot.length; idx += 1) {
          if (opEpoch !== this._epoch) {
            return {
              aborted_by_reset: true,
              processed_count: processed.length,
              remaining_retry_count: this.retryQueue.length,
              dlq_pending_count: this.dlq.filter((d) => d.status === "pending_manual_replay").length,
              results: processed,
            };
          }
          const job = jobsSnapshot[idx];
          if (!forceAll && job.next_retry_at_ms > currentMs) {
            remaining.push(job);
            continue;
          }

          const nextAttemptNum = job.attempt + 1;
          const attempt = await this._withTenantLock(job.tenant_id, () =>
            this._applyEventCore(job.payload, "retry", opEpoch),
          );
          if (attempt.abortedByReset || opEpoch !== this._epoch) {
            return {
              aborted_by_reset: true,
              processed_count: processed.length,
              remaining_retry_count: this.retryQueue.length,
              dlq_pending_count: this.dlq.filter((d) => d.status === "pending_manual_replay").length,
              results: processed,
            };
          }
          if (!attempt.retryable) {
            processed.push({
              retry_id: job.retry_id,
              delivery_id: job.delivery_id,
              outcome: attempt.result.status,
              attempts_used: nextAttemptNum,
            });
            continue;
          }

          if (nextAttemptNum >= job.max_attempts) {
            const dlqItem = {
              dlq_id: `dlq_${String(this.dlq.length + 1).padStart(4, "0")}`,
              delivery_id: job.delivery_id,
              tenant_id: job.tenant_id,
              attempts_exhausted: nextAttemptNum,
              last_error: attempt.error,
              parked_at: new Date(currentMs).toISOString(),
              status: "pending_manual_replay",
              payload: clone(job.payload),
            };
            this.dlq.push(dlqItem);
            this.counters.dlq_parked += 1;

            const existingLedger = this.idempotencyLedger.get(job.delivery_id);
            if (existingLedger) {
              existingLedger.status = "dlq_parked";
              existingLedger.updated_at = dlqItem.parked_at;
            }
            this._recordAudit({
              action: "webhook_moved_to_dlq",
              delivery_id: job.delivery_id,
              tenant_id: job.tenant_id,
              event_type: job.payload.event_type,
              event_version: job.payload.event_version,
              outcome: "dlq_parked",
              detail: `Exhausted ${nextAttemptNum}/${job.max_attempts} attempts (${attempt.error}); moved to ${dlqItem.dlq_id}`,
            });
            processed.push({
              retry_id: job.retry_id,
              delivery_id: job.delivery_id,
              outcome: "dlq_parked",
              dlq_id: dlqItem.dlq_id,
              attempts_used: nextAttemptNum,
            });
          } else {
            const nextBackoffMs = this.baseBackoffMs * Math.pow(2, nextAttemptNum - 1);
            job.attempt = nextAttemptNum;
            job.backoff_ms = nextBackoffMs;
            job.next_retry_at_ms = currentMs + nextBackoffMs;
            job.next_retry_at = new Date(job.next_retry_at_ms).toISOString();
            job.last_error = attempt.error;
            remaining.push(job);
            this._recordAudit({
              action: "webhook_retry_rescheduled",
              delivery_id: job.delivery_id,
              tenant_id: job.tenant_id,
              event_type: job.payload.event_type,
              event_version: job.payload.event_version,
              outcome: "retry_rescheduled",
              detail: `Attempt ${nextAttemptNum}/${job.max_attempts} failed (${attempt.error}); exponential backoff ${nextBackoffMs}ms`,
            });
            processed.push({
              retry_id: job.retry_id,
              delivery_id: job.delivery_id,
              outcome: "retry_rescheduled",
              attempt: nextAttemptNum,
              next_backoff_ms: nextBackoffMs,
            });
          }
        }
      } finally {
        if (opEpoch === this._epoch) {
          const unprocessed = jobsSnapshot.slice(idx);
          this.retryQueue = [...remaining, ...unprocessed, ...this.retryQueue];
        }
      }

      return {
        processed_count: processed.length,
        remaining_retry_count: this.retryQueue.length,
        dlq_pending_count: this.dlq.filter((d) => d.status === "pending_manual_replay").length,
        results: processed,
      };
    };

    const nextPass = this._retryLock.then(runPass, runPass);
    this._retryLock = nextPass.then(
      () => undefined,
      () => undefined,
    );
    return nextPass;
  }

  async replayDlqItem(dlqId, { expectedEpoch } = {}) {
    const opEpoch = Number.isInteger(expectedEpoch) ? expectedEpoch : this._epoch;
    if (opEpoch !== this._epoch) {
      return { statusCode: 409, status: "aborted_by_reset", dlq_id: dlqId };
    }
    const item = this.dlq.find((entry) => entry.dlq_id === dlqId);
    if (!item) {
      return { statusCode: 404, status: "not_found", reason: `DLQ item ${dlqId} not found` };
    }
    if (this.inFlightDlqReplays.has(dlqId)) {
      const sharedResult = await this.inFlightDlqReplays.get(dlqId);
      return clone(sharedResult);
    }
    if (item.status === "replayed") {
      return {
        statusCode: 200,
        status: "already_replayed",
        dlq_id: dlqId,
        delivery_id: item.delivery_id,
      };
    }

    const replayPromise = (async () => {
      try {
        return await this._withTenantLock(item.tenant_id, async () => {
          if (opEpoch !== this._epoch) {
            return {
              statusCode: 409,
              status: "aborted_by_reset",
              dlq_id: dlqId,
              delivery_id: item.delivery_id,
            };
          }
          if (item.status === "replayed") {
            return {
              statusCode: 200,
              status: "already_replayed",
              dlq_id: dlqId,
              delivery_id: item.delivery_id,
            };
          }

          const attempt = await this._applyEventCore(item.payload, "dlq_replay", opEpoch);
          if (attempt.abortedByReset || opEpoch !== this._epoch) {
            return {
              statusCode: 409,
              status: "aborted_by_reset",
              dlq_id: dlqId,
              delivery_id: item.delivery_id,
            };
          }
          if (attempt.retryable) {
            this._recordAudit({
              action: "dlq_replay_failed",
              delivery_id: item.delivery_id,
              tenant_id: item.tenant_id,
              outcome: "downstream_still_unavailable",
              detail: `Manual replay of ${dlqId} blocked: ${attempt.error}`,
            });
            return {
              statusCode: 503,
              status: "replay_failed",
              dlq_id: dlqId,
              reason: attempt.error,
            };
          }

          item.status = "replayed";
          item.replayed_at = new Date(this.clockMs()).toISOString();
          return {
            statusCode: 200,
            status: attempt.result.status,
            dlq_id: dlqId,
            delivery_id: item.delivery_id,
            tenant: attempt.result.tenant,
          };
        });
      } finally {
        if (opEpoch === this._epoch) {
          this.inFlightDlqReplays.delete(dlqId);
        }
      }
    })();

    this.inFlightDlqReplays.set(dlqId, replayPromise);
    return clone(await replayPromise);
  }

  _recordLatency(startPerf) {
    const elapsed = Math.max(0.05, Number((nowPerfMs() - startPerf).toFixed(2)));
    this.latenciesMs.push(elapsed);
  }

  verifyInvariants() {
    // Independently fold seeded baseline + canonical accepted event set per tenant to verify arrival-order-independent zero drift.
    let driftCount = 0;
    const seenDeliveries = new Set();
    for (const ev of this.appliedEventHistory) {
      if (seenDeliveries.has(ev.delivery_id)) {
        driftCount += 1;
      }
      seenDeliveries.add(ev.delivery_id);
    }

    const allTenantIds = new Set([
      ...this.seededTenants.keys(),
      ...this.tenants.keys(),
      ...this.canonicalTenantEvents.keys(),
    ]);
    for (const tenantId of allTenantIds) {
      const events = [...(this.canonicalTenantEvents.get(tenantId)?.values() || [])];
      const expected = this._foldTenantEvents(tenantId, events, "").state;
      const live = this.tenants.get(tenantId) || null;
      if (!this._tenantStatesEqual(live, expected)) {
        driftCount += 1;
      }
    }
    return { state_drift_count: driftCount, checked_tenants: this.tenants.size };
  }

  getMetrics() {
    const sorted = [...this.latenciesMs].sort((a, b) => a - b);
    const p95Index = sorted.length > 0 ? Math.min(sorted.length - 1, Math.ceil(sorted.length * 0.95) - 1) : 0;
    const p95LatencyMs = sorted.length > 0 ? sorted[p95Index] : 0;
    const validDeliveries = this.counters.applied + this.counters.deduplicated + this.counters.stale_ignored;
    const dedupRatePct =
      validDeliveries > 0 ? Number(((this.counters.deduplicated / validDeliveries) * 100).toFixed(1)) : 0;
    const invariant = this.verifyInvariants();

    return {
      ...this.counters,
      rejected_forged_total: this.counters.rejected_signature + this.counters.rejected_replay_window,
      retry_queue_depth: this.retryQueue.length,
      dlq_pending: this.dlq.filter((d) => d.status === "pending_manual_replay").length,
      dedup_rate_pct: dedupRatePct,
      p95_latency_ms: p95LatencyMs,
      state_drift_count: invariant.state_drift_count,
      downstream_healthy: this.downstreamHealthy,
    };
  }

  getSnapshot() {
    return {
      tenants: Array.from(this.tenants.values()).map(clone),
      idempotency_ledger: Array.from(this.idempotencyLedger.values()).map((entry) => ({
        delivery_id: entry.delivery_id,
        tenant_id: entry.tenant_id,
        event_type: entry.event_type,
        event_version: entry.event_version,
        status: entry.status,
        first_seen_at: entry.first_seen_at,
        updated_at: entry.updated_at,
      })),
      retry_queue: this.retryQueue.map(clone),
      dlq: this.dlq.map(clone),
      audit_log: this.auditLog.map(clone),
      metrics: this.getMetrics(),
    };
  }
}
