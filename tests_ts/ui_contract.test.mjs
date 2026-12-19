import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";

const repoRoot = path.resolve(import.meta.dirname, "..");

test("web_ui HTML and CSS satisfy static isolation, [hidden], and unique ID contracts", () => {
  const html = fs.readFileSync(path.join(repoRoot, "toolfence", "web_ui", "index.html"), "utf8");
  const css = fs.readFileSync(path.join(repoRoot, "toolfence", "web_ui", "styles.css"), "utf8");
  const rt = fs.readFileSync(
    path.join(repoRoot, "toolfence", "web_ui", "runtime-config.js"),
    "utf8"
  );

  assert.match(css, /\[hidden\]\s*\{[^}]*display:\s*none\s*!important/i);
  assert.match(rt, /__TOOLFENCE_LIVE__\s*=\s*false/);
  assert.doesNotMatch(html, /https:\/\/fonts\.googleapis\.com/i);

  const idMatches = [...html.matchAll(/\bid\s*=\s*["']([^"']+)["']/g)].map((m) => m[1]);
  assert.equal(new Set(idMatches).size, idMatches.length, "Duplicate DOM IDs found in index.html");

  const tabs = [...html.matchAll(/data-view-target="([^"]+)"/g)].map((m) => m[1]);
  const panels = [...html.matchAll(/data-view-panel="([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual(tabs, ["audit", "pinning", "proxy", "firewall", "ledger"]);
  assert.deepEqual(panels, ["audit", "pinning", "proxy", "firewall", "ledger"]);
});
