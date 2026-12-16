/**
 * Controlled-Environment Demonstration
 * CLI runner executing all 5 SaaS webhook reliability scenarios deterministically.
 */

import { BillingWebhookEngine } from "./engine.mjs";
import { DEMO_SCENARIOS, runScenario } from "./scenarios.mjs";

async function main() {
  const engine = new BillingWebhookEngine();
  console.log("=== Controlled-Environment Demonstration: SaaS Billing Webhook Engine ===");
  for (const sc of DEMO_SCENARIOS) {
    const out = await runScenario(engine, sc.id, { autoRecover: true });
    console.log(`\n[${sc.title}]`);
    for (const step of out.steps) {
      console.log(`  - ${step.label}: ${JSON.stringify(step.response.status || step.response)}`);
    }
  }
  console.log("\n=== Final Verified Metrics ===");
  console.log(JSON.stringify(engine.getMetrics(), null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
