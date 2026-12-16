/**
 * Controlled-Environment Demonstration
 * Automated Upwork ToS Hygiene & Sanitization Guard Test.
 * Verifies zero off-platform contact leaks and mandatory Controlled-Environment Demonstration labeling.
 */

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function walkFiles(dir) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === ".git" || entry.name === "node_modules") continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkFiles(full));
    } else {
      results.push(full);
    }
  }
  return results;
}

const JS_HWS = " \\t\\f\\v\\u00a0\\u1680\\u2000-\\u200a\\u202f\\u205f\\u3000\\ufeff";
const BARE_LABEL_PREFIX = "(?:(?<=<!--)|(?<![A-Za-z0-9_])(?<![A-Za-z0-9_]-)(?<!--))";

const FORBIDDEN_PATTERNS = [
  { name: "email_address", regex: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g },
  { name: "mail_link", regex: new RegExp(["mail", "to:"].join(""), "gi") },
  { name: "tel_link", regex: new RegExp(["\\btel", ":"].join(""), "gi") },
  {
    name: "phone_number",
    regex: /(?:(?<![A-Za-z0-9])(?:\+|00)[1-9](?:[\s().-]*\d){6,14}(?![A-Za-z0-9])|(?<![A-Za-z0-9])(?:1[\s.-]?)?\(\d{3}\)[\s.-]?\d{3}[\s.-]?\d{4}(?![A-Za-z0-9])|(?<![A-Za-z0-9])(?:1[\s.-])?\d{3}[\s.-]\d{3}[\s.-]\d{4}(?![A-Za-z0-9])|(?<![A-Za-z0-9])1?[2-9]\d{2}[2-9]\d{6}(?![A-Za-z0-9]))/g,
  },
  {
    name: "booking_or_social_contact",
    regex: new RegExp(
      [
        ["cal", "endly"].join(""),
        ["cal", "\\.com/"].join(""),
        ["linked", "in\\.com"].join(""),
        ["twit", "ter\\.com"].join(""),
        ["https?://x", "\\.com/"].join(""),
        ["insta", "gram\\.com"].join(""),
        ["tik", "tok\\.com"].join(""),
        ["threads", "\\.net"].join(""),
        ["bsky", "\\.app"].join(""),
        ["whats", "app"].join(""),
        ["wa", "\\.me/"].join(""),
        ["t", "\\.me/"].join(""),
        ["signal", "\\.me/"].join(""),
        ["sk", "ype:"].join(""),
        ["tele", "gram"].join(""),
        ["dis", "cord\\.gg"].join(""),
        ["dis", "cord\\.com/invite"].join(""),
        ["slack", "\\.com/invite"].join(""),
        `(?<![A-Za-z0-9_])(?:${["dis", "cord"].join("")}|${["tele", "gram"].join("")}|${["twit", "ter"].join("")}|${["insta", "gram"].join("")}|${["tik", "tok"].join("")}|${["linked", "in"].join("")}|${["sk", "ype"].join("")}|${["th", "reads"].join("")}|${["blue", "sky"].join("")}|${["bs", "ky"].join("")}|${["sig", "nal"].join("")}|${["whats", "app"].join("")}|${["we", "chat"].join("")}|${["snap", "chat"].join("")}|${["sl", "ack"].join("")}|x|tg|ig|wa)\\s+(?:handle|username|user|id)\\s*:\\s*\\x40?[A-Za-z0-9_.-]{2,32}`,
        `${BARE_LABEL_PREFIX}(?:${["dis", "cord"].join("")}|${["tele", "gram"].join("")}|${["twit", "ter"].join("")}|${["insta", "gram"].join("")}|${["tik", "tok"].join("")}|${["linked", "in"].join("")}|${["sk", "ype"].join("")}|${["blue", "sky"].join("")}|${["bs", "ky"].join("")}|${["whats", "app"].join("")}|${["we", "chat"].join("")}|${["snap", "chat"].join("")}|tg|ig|wa)[${JS_HWS}]*:[${JS_HWS}]*\\x40?[A-Za-z0-9_.-]{2,32}`,
        `(?<![A-Za-z0-9_])(?:(?:chat|connect)\\s+with\\s+(?:me|us)|get\\s+in\\s+touch(?:\\s+with\\s+(?:me|us))?|send\\s+(?:me|us)\\s+a\\s+(?:message|dm|note)|(?:dm|contact)(?:\\s+(?:me|us))?|reach\\s+(?:me|us|out(?:\\s+to\\s+(?:me|us))?)|(?:message|msg|ping|chat|find|add|follow|text)\\s+(?:me|us))\\s+(?:directly\\s+)?(?:on|via|at)\\s+(?:${["dis", "cord"].join("")}|${["tele", "gram"].join("")}|${["twit", "ter"].join("")}|${["insta", "gram"].join("")}|${["tik", "tok"].join("")}|${["linked", "in"].join("")}|${["sk", "ype"].join("")}|${["th", "reads"].join("")}|${["blue", "sky"].join("")}|${["bs", "ky"].join("")}|${["sig", "nal"].join("")}|${["whats", "app"].join("")}|${["we", "chat"].join("")}|${["snap", "chat"].join("")}|${["sl", "ack"].join("")}|x|tg|ig|wa)\\s*:\\s*\\x40?[A-Za-z0-9_.-]{2,32}`,
      ].join("|"),
      "gi",
    ),
  },
  {
    name: "social_handle",
    regex: /(?<![A-Za-z0-9._/%+-])\x40(?!(?:media|keyframes|import|supports|layer|font-face|charset|page|dataclass|abstractmethod|property|staticmethod|classmethod)(?![A-Za-z0-9_.-]))[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,30}[A-Za-z0-9_])(?![A-Za-z0-9_])/gi,
  },
];

test("repository contains zero off-platform contact details", () => {
  const files = walkFiles(ROOT_DIR);
  const violations = [];

  for (const filePath of files) {
    const rel = path.relative(ROOT_DIR, filePath);
    const content = fs.readFileSync(filePath, "utf8");
    for (const rule of FORBIDDEN_PATTERNS) {
      rule.regex.lastIndex = 0;
      const matches = content.match(rule.regex);
      if (matches && matches.length > 0) {
        violations.push(`${rel}: matched ${rule.name} (${matches.slice(0, 3).join(", ")})`);
      }
    }
  }

  assert.deepEqual(violations, [], `Sanitization violations found:\n${violations.join("\n")}`);
});

test("required Controlled-Environment Demonstration label appears in README, UI, and walkthrough", () => {
  const requiredFiles = ["README.md", "index.html", "WALKTHROUGH_90S.md"];
  for (const rel of requiredFiles) {
    const content = fs.readFileSync(path.join(ROOT_DIR, rel), "utf8");
    assert.ok(
      content.includes("Controlled-Environment Demonstration"),
      `Missing 'Controlled-Environment Demonstration' label in ${rel}`,
    );
  }
});

test("social handle sanitizer catches dotted prefixes and platform-labeled handles without false positives", () => {
  const handleRule = FORBIDDEN_PATTERNS.find((r) => r.name === "social_handle");
  const socialRule = FORBIDDEN_PATTERNS.find((r) => r.name === "booking_or_social_contact");
  const at = String.fromCharCode(64);
  for (const sample of [
    `DM ${at}media.team`,
    `Reach ${at}page.ops`,
    `Ping (${at}ops.team-01).`,
    `${at}media_ops`,
  ]) {
    handleRule.regex.lastIndex = 0;
    assert.ok(handleRule.regex.test(sample), `Failed to detect standalone handle: ${sample}`);
  }
  for (const sample of [
    `X ${"handle"}: demo_ops`,
    `X\u00a0${"handle"}:\u00a0demo_ops`,
    `-${"dis" + "cord"} ${"handle"}: demo_ops`,
    `-${"dis" + "cord"} ${"handle"}:\ndemo_ops`,
    `<!--${"insta" + "gram"} ${"handle"}: demo_ops-->`,
    `${"dis" + "cord"} ${"handle"}:\ndemo_ops`,
    `${"insta" + "gram"} ${"handle"}:\r\n  demo_ops`,
    `${"th" + "reads"} ${"handle"}: demo_ops`,
    `${"th" + "reads"} ${"handle"}:\n  demo_ops`,
    `DM me on ${"th" + "reads"}: demo_ops`,
    `Message me on ${"sig" + "nal"}: demo_ops.01`,
    `DM me on ${"dis" + "cord"}:\ndemo_ops`,
    `Message me on ${"insta" + "gram"}:\r\n  demo_ops`,
    `Reach out via ${"sig" + "nal"}:\ndemo_ops.01`,
    `Reach out to me via ${"sig" + "nal"}: demo_ops.01`,
    `Chat with me on ${"sl" + "ack"}: demo_ops`,
    `Connect with me ${"on"} X: demo_ops`,
    `Get in touch via ${"sig" + "nal"}: demo_ops.01`,
    `Send me a message on ${"th" + "reads"}: demo_ops`,
    `--${"dis" + "cord"} ${"handle"}: demo_ops`,
    `--${"insta" + "gram"} ${"handle"}: demo_ops`,
    `--DM me on ${"sl" + "ack"}: demo_ops`,
    `${"sig" + "nal"} ${"handle"}: demo_ops.01`,
    `${"blue" + "sky"} ${"handle"}: demo_ops.bsky.social`,
    `${"sl" + "ack"} ${"handle"}: demo_ops`,
    `${"dis" + "cord"}: ops_lead_01`,
  ]) {
    socialRule.regex.lastIndex = 0;
    assert.ok(socialRule.regex.test(sample), `Failed to detect labeled social handle: ${sample}`);
  }
  for (const allowed of [
    `${at}media (max-width: 640px) {}`,
    `uses: actions/checkout${at}v4`,
    "overflow-x: auto;",
    "for t in threads:\n    t.start()",
    "for t in threads: t.start()",
    "threads: list[Thread] = []",
    ":root { --signal: red; }",
    `:root { --${"dis" + "cord"}: rgb(88 101 242); }`,
    ":root { --tg: 12px; }",
    `if ${"dis" + "cord"}:\n    print('ready')`,
    "foo-wa: bar",
    "data-tg: ok",
    "# Exit on signal: SIGTERM",
    "Set limits on x: min=0, max=1",
    "Average latency on threads: 10 ms",
    "Error message on threads: timeout",
  ]) {
    handleRule.regex.lastIndex = 0;
    socialRule.regex.lastIndex = 0;
    assert.equal(handleRule.regex.test(allowed), false, `False positive in social_handle: ${allowed}`);
    assert.equal(socialRule.regex.test(allowed), false, `False positive in social_contact: ${allowed}`);
  }
});
