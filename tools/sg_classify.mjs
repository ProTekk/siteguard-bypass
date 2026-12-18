#!/usr/bin/env node
/**
 * sg_classify.mjs — predict Site Guard's matcher outcome for a list of paths.
 *
 * Feeds paths through the verbatim 0.3.0 matching functions (WHATWG URL parse
 * -> matchDecoy raw -> matchEvasion normalized) and prints:
 *   path <TAB> parser-changed? <TAB> normalized <TAB> RAW:<id> | EVAD:<id> | MISS
 *
 * Use it to build a prediction column for live differential tests (see
 * testbed/gh-fuzz.example.yml): run your fuzz requests, then classify the same
 * paths and join on path. Disagreements = platform/app behavior you've found.
 *
 * Usage:
 *   node sg_classify.mjs --decoys decoys.json paths.tsv
 *   (paths.tsv: one path per line, or "METHOD<TAB>path" — path column is used)
 *
 * Decoy JSON: [{"id":"env","path":"/.env","match":"exact"}, ...]
 * match: "exact" (path equality) or "prefix" (directory-style decoy).
 */
import { readFileSync } from 'fs';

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

const args = process.argv.slice(2);
const di = args.indexOf('--decoys');
const decoyFile = di > -1 && args[di + 1] ? args[di + 1] : null;
const inFile = args.find((x, i) => !x.startsWith('--') && i !== di + 1);
if (!decoyFile || !inFile) {
  console.error('usage: node sg_classify.mjs --decoys decoys.json paths.tsv');
  process.exit(1);
}
const decoys = JSON.parse(readFileSync(decoyFile, 'utf8'));

for (const line of readFileSync(inFile, 'utf8').split('\n')) {
  if (!line.trim()) continue;
  const fields = line.split('\t');
  const path = (fields.length > 1 ? fields[1] : fields[0]).trim();
  if (!path.startsWith('/')) { console.log(`${path}\tURL-ERR\t-\tno-leading-slash`); continue; }
  let whatwg;
  try { whatwg = new URL("https://target.example" + path).pathname; }
  catch (e) { console.log(`${path}\tURL-ERR\t${e.message}\t-`); continue; }
  const norm = normalizePath(whatwg);
  const raw = matchDecoy(decoys, whatwg);
  const ev = raw ? null : matchEvasion(decoys, whatwg);
  console.log([
    path,
    whatwg === path ? 'same' : 'PARSER-CHANGED',
    norm,
    raw ? `RAW:${raw.id}` : ev ? `EVAD:${ev.id}` : 'MISS',
  ].join('\t'));
}