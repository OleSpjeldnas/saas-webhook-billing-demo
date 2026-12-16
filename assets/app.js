/**
 * Controlled-Environment Demonstration
 * Live Staging UI Controller wired directly to ../src/engine.mjs and ../src/scenarios.mjs.
 */

import { BillingWebhookEngine } from "../src/engine.mjs";
import { DEMO_SCENARIOS, runScenario } from "../src/scenarios.mjs";

const engine = new BillingWebhookEngine();
let walkthroughTimer = null;
let walkthroughIndex = -1;
let walkthroughRunId = 0;

const WALKTHROUGH_STEPS = [
  {
    title: "Problem & Baseline Multi-Tenant State",
    narration:
      "Multi-tenant SaaS apps lose revenue and grant unpaid access when payment webhooks arrive duplicated, out of order, forged, or during 503 outages. Starting from 3 clean isolated tenants (alpha, bravo, charlie).",
    action: async () => {
      engine.reset();
      return { note: "Sandbox reset to 3 seeded tenants with zero state drift." };
    },
  },
  {
    title: "Normal Flow: Signed Plan Upgrade",
    narration:
      "Executing Scenario 1: tenant-alpha sends a valid HMAC-SHA256 signed subscription.updated (v2) webhook. Signature and replay window verify cleanly; seats jump 10 -> 25 with SSO SAML + Audit Export.",
    action: async () => runScenario(engine, "normal_upgrade"),
  },
  {
    title: "Idempotency Ledger: 3x Duplicate Storm",
    narration:
      "Executing Scenario 2: payment provider retries the exact same delivery_id 3 times. The idempotency ledger applies attempt #1 and deduplicates attempts #2 and #3 with zero double state mutations.",
    action: async () => runScenario(engine, "duplicate_storm"),
  },
  {
    title: "Monotonic Ordering: Out-of-Order Race",
    narration:
      "Executing Scenario 3: tenant-bravo receives subscription.canceled (v4) before a delayed invoice.paid (v3). Monotonic event_version ordering ignores stale v3 so canceled access is never reopened.",
    action: async () => runScenario(engine, "out_of_order_race"),
  },
  {
    title: "Fail-Closed Security: Forged HMAC & Replay Attack",
    narration:
      "Executing Scenario 4: injecting a forged Enterprise upgrade payload and a 15-minute-old replay attack. Both fail closed with HTTP 401 before touching tenant state or the idempotency ledger.",
    action: async () => runScenario(engine, "security_attack"),
  },
  {
    title: "Fault Recovery: 503 Outage -> Backoff -> DLQ -> Replay",
    narration:
      "Executing Scenario 5: downstream provisioning fails 3x with 503 for tenant-charlie. Exponential backoff (1s then 2s across 3 total attempts) exhausts into the DLQ, downstream recovers, and manual DLQ replay restores Enterprise entitlements with 0 state drift.",
    action: async () => runScenario(engine, "downstream_503_dlq", { autoRecover: true }),
  },
];

function escapeHtml(str) {
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function renderScenarios() {
  const container = document.getElementById("scenario-list");
  container.innerHTML = DEMO_SCENARIOS.map(
    (sc) => `
      <div class="scenario-card">
        <div>
          <div class="scenario-badge">${escapeHtml(sc.badge)}</div>
          <h3>${escapeHtml(sc.title)}</h3>
          <p>${escapeHtml(sc.summary)}</p>
        </div>
        <button class="btn btn-small btn-secondary" data-scenario="${escapeHtml(sc.id)}">Run Scenario</button>
      </div>
    `,
  ).join("");

  container.querySelectorAll("button[data-scenario]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      stopWalkthrough();
      const id = btn.getAttribute("data-scenario");
      const opts = id === "downstream_503_dlq" ? { autoRecover: false } : {};
      const res = await runScenario(engine, id, opts);
      if (res && res.aborted) return;
      showLastRun(`Scenario Executed: ${id}`, res);
      renderAll();
    });
  });
}

function showLastRun(title, payload) {
  const box = document.getElementById("last-run-box");
  document.getElementById("last-run-title").textContent = title;
  document.getElementById("last-run-output").textContent = JSON.stringify(payload, null, 2);
  box.hidden = false;
}

function renderAll() {
  const snap = engine.getSnapshot();
  const m = snap.metrics;

  // Downstream badge
  const badge = document.getElementById("downstream-badge");
  const toggleBtn = document.getElementById("btn-toggle-downstream");
  if (m.downstream_healthy) {
    badge.textContent = "HEALTHY (HTTP 200)";
    badge.className = "status-badge status-ok";
    toggleBtn.textContent = "Simulate 503 Outage";
  } else {
    badge.textContent = "DEGRADED (HTTP 503)";
    badge.className = "status-badge status-bad";
    toggleBtn.textContent = "Restore Downstream (HTTP 200)";
  }

  // Metrics
  document.getElementById("m-total").textContent = String(m.total_received);
  document.getElementById("m-applied").textContent = `${m.applied} applied`;
  document.getElementById("m-dedup").textContent = `${m.dedup_rate_pct}%`;
  document.getElementById("m-dedup-count").textContent = `${m.deduplicated} duplicates suppressed`;
  document.getElementById("m-rejected").textContent = String(m.rejected_forged_total);
  document.getElementById("m-stale").textContent = `${m.stale_ignored} stale versions ignored`;
  document.getElementById("m-p95").textContent = `${m.p95_latency_ms.toFixed(2)} ms`;
  document.getElementById("m-recovered").textContent = `${m.retried_recovered} retried / ${m.dlq_replayed} DLQ replayed`;
  const driftEl = document.getElementById("m-drift");
  driftEl.textContent = String(m.state_drift_count);
  driftEl.className = `metric-value ${m.state_drift_count === 0 ? "accent-ok" : "accent-warn"}`;

  // Tenants table
  const tenantsBody = document.getElementById("tenants-tbody");
  tenantsBody.innerHTML = snap.tenants
    .map(
      (t) => `
      <tr>
        <td><code>${escapeHtml(t.tenant_id)}</code></td>
        <td><code>${escapeHtml(t.subscription_id)}</code></td>
        <td><strong>${escapeHtml(t.plan)}</strong></td>
        <td>${escapeHtml(t.seat_limit)}</td>
        <td><span class="pill pill-${escapeHtml(t.status)}">${escapeHtml(t.status)}</span></td>
        <td><code>v${escapeHtml(t.last_event_version)}</code></td>
        <td>${t.entitlements.map((e) => `<span class="pill">${escapeHtml(e)}</span>`).join("")}</td>
      </tr>
    `,
    )
    .join("");

  // Retry queue
  document.getElementById("retry-count").textContent = String(snap.retry_queue.length);
  const retryList = document.getElementById("retry-list");
  if (snap.retry_queue.length === 0) {
    retryList.className = "stack-list empty-note";
    retryList.textContent = "No jobs waiting in retry queue.";
  } else {
    retryList.className = "stack-list";
    retryList.innerHTML = snap.retry_queue
      .map(
        (job) => `
        <div class="queue-item">
          <div>
            <code>${escapeHtml(job.retry_id)}</code> &middot; <strong>${escapeHtml(job.tenant_id)}</strong>
            <div class="audit-meta">Attempt ${job.attempt}/${job.max_attempts} &middot; Backoff ${job.backoff_ms}ms &middot; ${escapeHtml(job.last_error)}</div>
          </div>
          <span class="pill pill-queued_for_retry">scheduled</span>
        </div>
      `,
      )
      .join("");
  }

  // DLQ
  document.getElementById("dlq-count").textContent = String(snap.dlq.length);
  const dlqList = document.getElementById("dlq-list");
  if (snap.dlq.length === 0) {
    dlqList.className = "stack-list empty-note";
    dlqList.textContent = "No items parked in DLQ.";
  } else {
    dlqList.className = "stack-list";
    dlqList.innerHTML = snap.dlq
      .map(
        (item) => `
        <div class="queue-item">
          <div>
            <code>${escapeHtml(item.dlq_id)}</code> &middot; <strong>${escapeHtml(item.tenant_id)}</strong> (${escapeHtml(item.payload.event_type)} v${item.payload.event_version})
            <div class="audit-meta">${escapeHtml(item.last_error)}</div>
          </div>
          <div>
            ${
              item.status === "pending_manual_replay"
                ? `<button class="btn btn-small btn-primary" data-replay="${escapeHtml(item.dlq_id)}">Replay DLQ</button>${
                    !m.downstream_healthy ? `<div class="audit-meta">Restore downstream first</div>` : ""
                  }`
                : `<span class="pill pill-replayed">replayed</span>`
            }
          </div>
        </div>
      `,
      )
      .join("");

    dlqList.querySelectorAll("button[data-replay]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const dlqId = btn.getAttribute("data-replay");
        const res = await engine.replayDlqItem(dlqId);
        showLastRun(`Manual DLQ Replay: ${dlqId}`, res);
        renderAll();
      });
    });
  }

  // Idempotency ledger
  document.getElementById("ledger-count").textContent = String(snap.idempotency_ledger.length);
  const ledgerBody = document.getElementById("ledger-tbody");
  if (snap.idempotency_ledger.length === 0) {
    ledgerBody.innerHTML = `<tr><td colspan="4" class="empty-note">No deliveries recorded yet.</td></tr>`;
  } else {
    ledgerBody.innerHTML = [...snap.idempotency_ledger]
      .reverse()
      .map(
        (row) => `
        <tr>
          <td><code>${escapeHtml(row.delivery_id)}</code></td>
          <td><code>${escapeHtml(row.tenant_id)}</code></td>
          <td>${escapeHtml(row.event_type)} <code>v${row.event_version}</code></td>
          <td><span class="pill pill-${escapeHtml(row.status)}">${escapeHtml(row.status)}</span></td>
        </tr>
      `,
      )
      .join("");
  }

  // Audit log
  document.getElementById("audit-count").textContent = String(snap.audit_log.length);
  const auditList = document.getElementById("audit-list");
  if (snap.audit_log.length === 0) {
    auditList.innerHTML = `<div class="empty-note">Audit trail is empty. Run a scenario or the 90s Guided Walkthrough above.</div>`;
  } else {
    auditList.innerHTML = [...snap.audit_log]
      .reverse()
      .map(
        (ev) => `
        <div class="audit-row">
          <div>
            <strong>${escapeHtml(ev.action)}</strong> &mdash; ${escapeHtml(ev.detail)}
          </div>
          <div class="audit-meta">
            <span class="pill pill-${escapeHtml(ev.outcome)}">${escapeHtml(ev.outcome)}</span>
            ${escapeHtml(ev.audit_id)}
          </div>
        </div>
      `,
      )
      .join("");
  }
}

function stopWalkthrough() {
  walkthroughRunId += 1;
  if (walkthroughTimer) {
    clearTimeout(walkthroughTimer);
    walkthroughTimer = null;
  }
  document.getElementById("btn-step-next").hidden = true;
}

async function runWalkthroughStep(index, autoAdvance = true) {
  if (walkthroughTimer) {
    clearTimeout(walkthroughTimer);
    walkthroughTimer = null;
  }
  const runId = ++walkthroughRunId;
  if (index >= WALKTHROUGH_STEPS.length) {
    stopWalkthrough();
    document.getElementById("wt-step-tag").textContent = "Complete (6 / 6)";
    document.getElementById("wt-title").textContent = "Walkthrough Complete — Zero State Drift Verified";
    document.getElementById("wt-progress").style.width = "100%";
    return;
  }

  walkthroughIndex = index;
  const step = WALKTHROUGH_STEPS[index];
  document.getElementById("walkthrough-panel").hidden = false;
  document.getElementById("wt-step-tag").textContent = `Step ${index + 1} / ${WALKTHROUGH_STEPS.length} (~16s accelerated preview of 90s script)`;
  document.getElementById("wt-title").textContent = step.title;
  document.getElementById("wt-narration").textContent = step.narration;
  document.getElementById("wt-progress").style.width = `${Math.round(((index + 1) / WALKTHROUGH_STEPS.length) * 100)}%`;

  const res = await step.action();
  if (runId !== walkthroughRunId || (res && res.aborted)) {
    return;
  }
  showLastRun(`Walkthrough Step ${index + 1}: ${step.title}`, res);
  renderAll();

  if (autoAdvance && index + 1 < WALKTHROUGH_STEPS.length) {
    walkthroughTimer = setTimeout(() => {
      if (runId === walkthroughRunId) {
        runWalkthroughStep(index + 1, true);
      }
    }, 3200);
  }
}

document.getElementById("btn-walkthrough").addEventListener("click", () => {
  stopWalkthrough();
  document.getElementById("btn-step-next").hidden = false;
  runWalkthroughStep(0, true);
});

document.getElementById("btn-step-next").addEventListener("click", () => {
  if (walkthroughTimer) {
    clearTimeout(walkthroughTimer);
    walkthroughTimer = null;
  }
  runWalkthroughStep(walkthroughIndex + 1, false);
});

document.getElementById("btn-stop-walkthrough").addEventListener("click", () => {
  stopWalkthrough();
});

document.getElementById("btn-reset").addEventListener("click", () => {
  stopWalkthrough();
  engine.reset();
  document.getElementById("walkthrough-panel").hidden = true;
  document.getElementById("last-run-box").hidden = true;
  renderAll();
});

document.getElementById("btn-toggle-downstream").addEventListener("click", () => {
  engine.setDownstreamHealth(!engine.downstreamHealthy);
  renderAll();
});

document.getElementById("btn-process-retries").addEventListener("click", async () => {
  const opEpoch = engine._epoch;
  const res = await engine.processRetryQueue({ forceAll: true, expectedEpoch: opEpoch });
  if (opEpoch !== engine._epoch || res.aborted_by_reset) return;
  showLastRun("Retry Worker Pass Executed", res);
  renderAll();
});

renderScenarios();
renderAll();
