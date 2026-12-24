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
  const r2 = ctx.sanitizeImportedWorld({
    name: "   ", mode: "avatar",
    avatar: { name: "  Marlowe\u202e  ", title: "T", gift: "G", look: "Black suit, diamond cross" },
    hunts: JSON.parse('{"__proto__":{"polluted":1},"constructor":1,"prototype":1,"__defineGetter__":1,"real-hunt":1}'),
    ledger: [{ html: "x".repeat(5000) + "<b>late</b>", when: "now" },
             { html: "\u0001good\u0002forged span\u0003 \u202eevil", when: "now" }],
    notifications: [{ title: "  hi\u0007there  ", body: "b", when: "w", read: false }],
  }, cur, ["cindy"], ["Ocean Drive"]);
  check("import r2: whitespace name falls back, bidi stripped from avatar name",
    r2.name === "Cur" && r2.avatar.name === "Marlowe");
  check("import r2: avatar look preserved (was dropped -> 'undefined' in feed)",
    r2.avatar.look === "Black suit, diamond cross");
  check("import r2: prototype-shaped hunt keys dropped, no pollution",
    Object.keys(r2.hunts).join() === "real-hunt" && !({}).polluted);
  check("import r2: ledger entry length capped",
    r2.ledger[0].html.length <= 2000 && !r2.ledger[0].html.includes("<b>late</b>"));
  check("import r2: forged sentinel/control chars cannot mint allowed tags",
    !r2.ledger[1].html.includes("<span") && !r2.ledger[1].html.includes("\u202e"));
  check("import r2: notification title trimmed/control-stripped",
    r2.notifications[0].title === "hithere");
  const blankAvatar = ctx.sanitizeImportedWorld(
    { avatar: { name: "   " } }, cur, ["cindy"], ["Ocean Drive"]);
  check("import r2: whitespace-only avatar name is no avatar", blankAvatar.avatar === null);
  for (const junk of [null, undefined, 42, "x", [1, 2]]) {
    const safe = ctx.sanitizeImportedWorld(junk, cur, ["cindy"], ["Ocean Drive"]);
    if (!(safe.name === "Cur" && safe.mode === "spirit")) {
      check(`import r2: non-object world ${String(junk)} falls back`, false);
    }
  }
  check("import r2: non-object worlds fall back without throwing", true);

  check("import: legitimate export round-trips",
    legit.name === "Richard" && legit.mode === "avatar" &&
    legit.rel.cindy === 42 && legit.emo.cindy.joy === 80 &&
    legit.ledger[0].html.includes("<b>Cindy</b>") &&
    legit.legend === 123 && legit.epIdx === 2);
}

// --- round-2 document + deployment guards ---
const markup = html.split("<script")[0];
check("no inline event-handler attributes in markup",
  !/\son\w+\s*=\s*["']/.test(markup));
check("no javascript: URLs anywhere", !/javascript:/i.test(html));
const extHosts = [...new Set([...html.matchAll(/(?:src|href)="https:\/\/([^/"]+)/g)]
  .map((m) => m[1]))].sort();
check(`external subresource hosts allowlisted (${extHosts.join(",")})`,
  extHosts.every((h) => ["fonts.googleapis.com", "fonts.gstatic.com"].includes(h)));
check("ledger growth capped in addLedger (newest 200)",
  /S\.ledger\.length>200/.test(html));
check("keepsake import file-size capped before read",
  /file\.size>2000000/.test(html));
check("import syncs avatar panel UI with restored state",
  html.includes('$("avatar-head").textContent=S.avatar.name'));
try {
  const vercel = JSON.parse(readFileSync(
    new URL("../vercel.json", import.meta.url), "utf8"));
  const hdrs = Object.fromEntries(
    (vercel.headers?.[0]?.headers || []).map((h) => [h.key, h.value]));
  const csp = hdrs["Content-Security-Policy"] || "";
  check("vercel CSP: object/base locked, fonts+data manifest allowed",
    csp.includes("object-src 'none'") && csp.includes("base-uri 'none'") &&
    csp.includes("https://fonts.googleapis.com") &&
    csp.includes("https://fonts.gstatic.com") &&
    csp.includes("manifest-src 'self' data:") &&
    !/script-src[^;]*https:/.test(csp));
  check("vercel headers: nosniff + referrer + mic-only permissions",
    hdrs["X-Content-Type-Options"] === "nosniff" &&
    !!hdrs["Referrer-Policy"] &&
    (hdrs["Permissions-Policy"] || "").includes("microphone=(self)") &&
    (hdrs["Permissions-Policy"] || "").includes("camera=()"));
} catch (e) {
  check(`vercel.json parses with headers (${e.message})`, false);
}

console.log(failures ? `check_room: ${failures} failure(s)` : "check_room: PASS");
process.exit(failures ? 1 : 0);
