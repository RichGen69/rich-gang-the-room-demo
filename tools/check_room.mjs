#!/usr/bin/env node
// Static + adversarial checks for the Room demo's single index.html.
// No browser, no network: extracts the inline script, syntax-checks
// it, and unit-tests the keepsake-import sanitizer against crafted
// world files (the 2026-12-24 audit found raw ledger HTML from an
// imported file reached innerHTML).
// Usage: node tools/check_room.mjs [path/to/index.html]
import { readFileSync } from "node:fs";
import vm from "node:vm";

const path = process.argv[2] || new URL("../index.html", import.meta.url).pathname;
const html = readFileSync(path, "utf8");
let failures = 0;
const check = (name, cond) => {
  console.log(`${cond ? "ok" : "FAIL"} ${name}`);
  if (!cond) failures++;
};

// --- document sanity ---
check("doctype", /^<!doctype html>/i.test(html.trim()));
check("lang + viewport + charset",
  /<html[^>]*lang=/.test(html) && html.includes("viewport") && html.includes("charset"));
check("title present", /<title>[^<]+<\/title>/.test(html));
const ids = [...html.matchAll(/ id="([^"]+)"/g)].map((m) => m[1]);
check("no duplicate element ids", new Set(ids).size === ids.length);
check("no http:// subresources (https/data only)",
  !/(?:src|href)="http:\/\//.test(html));

// --- script syntax ---
const scripts = [...html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
check("exactly one inline script", scripts.length === 1);
try { new vm.Script(scripts[0]); check("inline script parses", true); }
catch (e) { check(`inline script parses (${e.message})`, false); }

// --- sanitizer adversarial tests ---
const escLine = scripts[0].split("\n").find((l) => l.startsWith("function esc(s)"));
const escMatch = escLine ? [escLine] : null;
const block = scripts[0].match(/\/\* SANITIZE-BEGIN[\s\S]*?\/\* SANITIZE-END \*\//);
check("sanitizer block present", !!escMatch && !!block);
if (escMatch && block) {
  const ctx = {};
  vm.createContext(ctx);
  vm.runInContext(`${escMatch[0]}\n${block[0]}\nthis.sanitizeLedgerHtml=sanitizeLedgerHtml;this.sanitizeImportedWorld=sanitizeImportedWorld;`, ctx);

  const evil = ctx.sanitizeLedgerHtml(
    `<img src=x onerror=alert(1)><script>alert(2)<\/script>` +
    `<b>Bold</b><b onclick="x()">x</b> <span style='color:var(--good)'>(+5)</span>` +
    `<span style="color:red;background:url(javascript:x)">red</span>` +
    `<a href="javascript:alert(3)">link</a>`);
  check("ledger: img/script/handlers stripped",
    !/<img|<script|onerror|onclick|javascript:/i.test(evil));
  check("ledger: app's own <b> and good-span preserved",
    evil.includes("<b>Bold</b>") && evil.includes("<span style='color:var(--good)'>(+5)</span>"));
  check("ledger: foreign span style not preserved", !evil.includes("color:red"));

  const cur = { name: "Cur", mode: "spirit", rel: { cindy: 3 },
    emo: { cindy: { joy: 50, trust: 50, awe: 50, grief: 50 } } };
  const out = ctx.sanitizeImportedWorld({
    name: 42, mode: "hacked",
    rel: { cindy: "<svg onload=x>", mallory: 999 },
    emo: { cindy: { joy: 1e9, trust: "x", awe: -5, grief: NaN } },
    ledger: [{ html: "<svg onload=alert(1)>hi", when: "<b>now</b>" }, "junk", null],
    legend: -50, avatar: { name: "A".repeat(500), title: 7 },
    avatarLoc: "javascript:x", talked: { cindy: 1, mallory: 1 },
    hunts: { "ok-id": 1, "<script>": 1 },
    notifications: [{ title: "<i>t</i>", body: "b", when: "w", read: 1 }],
    history: [{ t: "x", avg: 9999, legend: 5, joy: 50 }],
    epIdx: -3,
  }, cur, ["cindy"], ["Ocean Drive"]);
  check("import: bad name/mode fall back", out.name === "Cur" && out.mode === "spirit");
  check("import: rel coerced, unknown ids dropped",
    out.rel.cindy === 3 && !("mallory" in out.rel));
  check("import: emo clamped/coerced",
    out.emo.cindy.joy === 100 && out.emo.cindy.trust === 50 &&
    out.emo.cindy.awe === 0 && out.emo.cindy.grief === 50);
  check("import: ledger sanitized, junk dropped",
    out.ledger.length === 1 && !out.ledger[0].html.includes("<svg"));
  check("import: legend/avatar/loc bounded",
    out.legend === 0 && out.avatar.name.length === 60 &&
    out.avatar.title === "" && out.avatarLoc === "Ocean Drive");
  check("import: talked/hunts filtered",
    out.talked.cindy === true && !("mallory" in out.talked) &&
    out.hunts["ok-id"] === true && Object.keys(out.hunts).length === 1);
  check("import: negative epIdx rejected", out.epIdx === null);

  const legit = ctx.sanitizeImportedWorld({
    name: "Richard", mode: "avatar", rel: { cindy: 42 },
    emo: { cindy: { joy: 80, trust: 70, awe: 60, grief: 10 } },
    ledger: [{ html: "<b>Cindy</b> warmed <span style='color:var(--good)'>(+5)</span>", when: "9:41 PM" }],
    legend: 123, avatar: { name: "Rich", title: "King", gift: "Thrones" },
    avatarLoc: "Ocean Drive", talked: { cindy: true }, hunts: {},
    notifications: [], history: [{ t: 1, avg: 10, legend: 5, joy: 60 }], epIdx: 2,
  }, cur, ["cindy"], ["Ocean Drive"]);
  check("import: legitimate export round-trips",
    legit.name === "Richard" && legit.mode === "avatar" &&
    legit.rel.cindy === 42 && legit.emo.cindy.joy === 80 &&
    legit.ledger[0].html.includes("<b>Cindy</b>") &&
    legit.legend === 123 && legit.epIdx === 2);
}

console.log(failures ? `check_room: ${failures} failure(s)` : "check_room: PASS");
process.exit(failures ? 1 : 0);
