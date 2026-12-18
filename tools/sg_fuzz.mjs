#!/usr/bin/env node
/**
 * sg_fuzz.mjs — mutation-fuzz Superagent Site Guard's path matcher.
 *
 * Runs generated path spellings through the verbatim 0.3.0 matching functions
 * (WHATWG URL parse -> matchDecoy raw -> normalizePath -> matchEvasion) and
 * reports: class counts, exceptions, parser pre-resolutions, near-miss
 * taxonomy (normalized output close to a decoy base but not equal), and a
 * full TSV you can join against live request results.
 *
 * Usage:
 *   node sg_fuzz.mjs                                  # built-in example decoys
 *   node sg_fuzz.mjs --decoys decoys.json --out r.tsv
 *   node sg_fuzz.mjs --seeds "/.env,/admin,/debug" --random 5000
 *
 * Decoy JSON: [{"id":"env","path":"/.env","match":"exact"}, ...]
 * Reproducible: the random component uses a fixed LCG seed.
 */
import { writeFileSync, readFileSync } from 'fs';

// ---- verbatim from @superagent-labs/site-guard 0.3.0 index.mjs ----
function matchDecoy(decoys, pathname) {
  for (const decoy of decoys) {
    if (decoy.match === "exact"
        ? pathname === decoy.path
        : pathname.startsWith(decoy.path) || pathname + "/" === decoy.path)
      return decoy;
  }
  return null;
}
function normalizePath(raw) {
  let path = raw;
  for (let round = 0; round < 3; round++) {
    let next;
    try { next = decodeURIComponent(path); }
    catch {
      next = path.replace(/%([0-9a-f]{2})/gi,
        (_m, h) => String.fromCharCode(parseInt(h, 16)));
    }
    if (next === path) break;
    path = next;
  }
  const out = [];
  for (const part of path.replace(/\\/g, "/").split("/")) {
    const segment = part.split(";")[0];
    if (segment === "" || segment === ".") continue;
    if (segment === "..") { out.pop(); continue; }
    const trimmed = segment.replace(/[\s\u0000.]+$/, "");
    if (trimmed) out.push(trimmed);
  }
  return ("/" + out.join("/")).toLowerCase();
}
function matchEvasion(decoys, pathname) {
  const path = normalizePath(pathname);
  for (const decoy of decoys) {
    const base = decoy.path.toLowerCase().replace(/\/$/, "");
    if (path === base || path.startsWith(base + "/")) return decoy;
  }
  return null;
}
// ---- end verbatim ----

function arg(flag, dflt) {
  const i = process.argv.indexOf(flag);
  return i > -1 && process.argv[i + 1] ? process.argv[i + 1] : dflt;
}

const DEFAULT_DECOYS = [
  { id: "env", path: "/.env", match: "exact" },
  { id: "gitcfg", path: "/.git/config", match: "exact" },
  { id: "aws", path: "/.aws/credentials", match: "exact" },
  { id: "dumps", path: "/db-dumps", match: "prefix" },
  { id: "dbg", path: "/api/v2/debug-vars", match: "prefix" },
  { id: "mcp", path: "/mcp-internal", match: "prefix" },
  { id: "intapi", path: "/internal/api/v2", match: "prefix" },
];
const DEFAULT_SEEDS = [
  "/.env", "/.git/config", "/internal/admin", "/db-dumps", "/api/v2/debug-vars",
  "/mcp-internal", "/internal/api/v2", "/pricing", "/docs",
];

const decoyFile = arg('--decoys', null);
const decoys = decoyFile ? JSON.parse(readFileSync(decoyFile, 'utf8')) : DEFAULT_DECOYS;
const seedArg = arg('--seeds', null);
let seeds = DEFAULT_SEEDS;
if (seedArg) {
  try { seeds = readFileSync(seedArg, 'utf8').split('\n').map(s => s.trim()).filter(Boolean); }
  catch { seeds = seedArg.split(',').map(s => s.trim()).filter(Boolean); }
}
const outFile = arg('--out', '/tmp/sg_fuzz_results.tsv');
const randomN = parseInt(arg('--random', '3000'), 10);
const quiet = process.argv.includes('--quiet');

// ---- mutators ----
const UNRES = /[A-Za-z0-9\-_.~]/;
const encAll = (s, k) => {
  let o = s;
  for (let l = 0; l < k; l++)
    o = [...o].map(c => UNRES.test(c) ? c
      : '%' + c.charCodeAt(0).toString(16).padStart(2, '0')).join('');
  return o;
};
const muts = new Set();
const add = m => {
  if (typeof m === "string" && m.length > 0 && m.length < 9000)
    muts.add(m.startsWith("/") ? m : "/" + m);
};
for (const s of seeds) {
  add(s);
  for (const k of [1, 2, 3, 4]) add(encAll(s, k));                 // encoding layers
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    add(s.slice(0, i) + '%' + c.charCodeAt(0).toString(16).padStart(2, '0') + s.slice(i + 1));
    if (c >= 'a' && c <= 'z') add(s.slice(0, i) + c.toUpperCase() + s.slice(i + 1));
    if (c >= 'A' && c <= 'Z') add(s.slice(0, i) + c.toLowerCase() + s.slice(i + 1));
    add(s.slice(0, i) + '//' + s.slice(i));                        // slash doubling
    add(s.slice(0, i) + '\\' + s.slice(i));                        // backslash insert
    add(s.slice(0, i) + '%00' + s.slice(i));                       // NUL insert
    add(s.slice(0, i) + '%09' + s.slice(i));                       // tab insert
    add(s.slice(0, i) + ';x=1' + s.slice(i));                      // ;params insert
    if (c === '/') {
      add(s.slice(0, i) + './' + s.slice(i + 1));
      add(s.slice(0, i) + '../' + s.slice(i + 1));
      add(s.slice(0, i) + '%2e/' + s.slice(i + 1));
      add(s.slice(0, i) + '%2e%2e/' + s.slice(i + 1));
    }
  }
  add(s + '/'); add(s + '.'); add(s + '%20'); add(s + '%00'); add(s + '%09');
  add(s + ';x=1'); add(s + '...'); add(s + '+');
  add('/./' + s.slice(1)); add('/x/../' + s.slice(1));
  add('/%2e/' + s.slice(1)); add('/%2e%2e/' + s.slice(1));
  add(s.replace(/\//g, '\\'));
  add(s + '?x=1'); add(s + '#frag'); add(s + '%3Fx=1'); add(s + '%23frag');
}
// curated high-value cases from the 12/17/2026 research run
for (const c of [
  "/.env%2500", "/.env%252500", "/.env%25252500", "/.env%00%00", "/.env......",
  "/.env%2e%2e%2e", "/.env．", "/.％65nv", "/ｅnv", "/%EF%BB%BF.env",
  "/.env%0d%0aX-Injected:%20yes", "/%ff.env", "/%c0%80.env", "/%25ff", "/%",
  "/.env%", "/.env%2", "/db-dumpsX", "/db-dumps%2f", "/db-dumps%252f",
  "/internal%2fapi%2fv2", "/%69nternal/api/v2", "/INTERNAL/ADMIN",
  "/%70ricing", "/p%72icing", "//pricing", "/pricing/", "/pricing%2f",
  "/./pricing", "/x/../pricing", "/%2e/pricing", "/%2e%2e/pricing",
  "/%2F.env", "////.env", "/é", "/%C3%A9", "/a/", "/a//", "/...", "/..", "/.",
  "/%2e", "/%2e%2e", "/../../../.env", "/.env/%2e%2e/%2e%2e/x",
  "/%00.env", "/%09.env", "/.e;x=1nv", "/.en%09v", "/.//env", "/db-dumps//",
  "/%2f.env", "/%252f.env",
]) add(c);
// random garbage fuzz (fixed-seed LCG -> reproducible)
const ALPHA = "abc/.%2e090025;\\+?#-_=~ \t";
let seedR = 1234567;
const rnd = () => (seedR = (seedR * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
for (let n = 0; n < randomN; n++) {
  const len = 1 + Math.floor(rnd() * 30);
  let s = "/";
  for (let i = 0; i < len; i++) s += ALPHA[Math.floor(rnd() * ALPHA.length)];
  add(s);
}

// ---- classify ----
function lev(a, b) {
  const m = a.length, n = b.length;
  const d = [];
  for (let i = 0; i <= m; i++) d[i] = [i];
  for (let j = 0; j <= n; j++) d[0][j] = j;
  for (let i = 1; i <= m; i++)
    for (let j = 1; j <= n; j++)
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1,
        d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
  return d[m][n];
}
const bases = decoys.map(d => d.path.toLowerCase().replace(/\/$/, ""));
const rows = [], errs = [], parserPreset = [], nearMiss = [];
for (const m of muts) {
  let whatwg = null;
  try { whatwg = new URL("https://target.example" + m).pathname; }
  catch (e) { errs.push([m, "URL", e.message]); continue; }
  let norm = null;
  try { norm = normalizePath(whatwg); }
  catch (e) { errs.push([m, "NORM", e.message]); continue; }
  const raw = matchDecoy(decoys, whatwg);
  const ev = raw ? null : matchEvasion(decoys, whatwg);
  const cls = raw ? `RAW:${raw.id}` : ev ? `EVAD:${ev.id}` : "MISS";
  rows.push([m, whatwg, norm, cls].join('\x1f'));
  if (whatwg !== m && (raw || ev)) parserPreset.push([m, whatwg, cls]);
  if (cls === "MISS")
    for (const b of bases)
      if (lev(norm, b) <= 2) { nearMiss.push([m, norm, lev(norm, b)]); break; }
}

const counts = {};
for (const r of rows) {
  const c = r.split('\x1f')[3].split(':')[0];
  counts[c] = (counts[c] || 0) + 1;
}
writeFileSync(outFile, rows.join('\n'));

if (!quiet) {
  console.log(`MUTANTS: ${muts.size} | classified: ${rows.length} | decoys: ${decoys.length}`);
  console.log(`CLASSES: ${JSON.stringify(counts)}`);
  console.log(`EXCEPTIONS: ${errs.length}`, JSON.stringify(errs.slice(0, 5)));
  console.log(`PARSER PRE-RESOLVES (raw looks off, WHATWG fixes it -> match): ${parserPreset.length}`);
  for (const p of parserPreset.slice(0, 8)) console.log("  ", JSON.stringify(p));
  console.log(`NEAR MISSES (MISS within lev<=2 of a decoy base): ${nearMiss.length}`);
  for (const n of nearMiss.slice(0, 12)) console.log("  ", JSON.stringify(n));
  console.log(`TSV: ${outFile} (${rows.length} rows, \\x1f-separated)`);
  console.log("\nReminder: RAW = counts toward sensitivity threshold; EVAD = instant trip");
  console.log("(when the decoy is actually served — if the app has real content at the");
  console.log("path, checkApp forwards and NOTHING is recorded); MISS = invisible.");
}