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
        `(?<![A-Za-z0-9_])(?:${["dis", "cord"].join("")}|${["tele", "gram"].join("")}|${["twit", "ter"].join("")}|${["insta", "gram"].join("")}|${["tik", "tok"].join("")}|${["linked", "in"].join("")}|${["sk", "ype"].join("")}|tg|ig)(?:\\s+handle)?\\s*:\\s*[A-Za-z0-9_.-]{2,32}`,
      ].join("|"),
      "gi",
    ),
  },
  {
    name: "social_handle",
    regex: /(?<![A-Za-z0-9._/%+-])\x40(?!media(?![A-Za-z0-9_-])|keyframes(?![A-Za-z0-9_-])|import(?![A-Za-z0-9_-])|supports(?![A-Za-z0-9_-])|layer(?![A-Za-z0-9_-])|font-face(?![A-Za-z0-9_-])|charset(?![A-Za-z0-9_-])|page(?![A-Za-z0-9_-])|dataclass(?![A-Za-z0-9_-])|abstractmethod(?![A-Za-z0-9_-])|property(?![A-Za-z0-9_-])|staticmethod(?![A-Za-z0-9_-])|classmethod(?![A-Za-z0-9_-]))[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,30}[A-Za-z0-9_])(?![A-Za-z0-9_])/gi,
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
