# Path normalization deep dive

Source: `@superagent-labs/site-guard` 0.3.0 (`index.mjs`, verbatim functions
reproduced in `tools/sg_fuzz.mjs`). All live claims verified against
superagent.sh (Vercel variant), Dec 17 2026.

## The matcher is two parsers, not one

`new URL(request.url)` (WHATWG) runs **before** `normalizePath()`, and that
changes everything:

### Layer 1 — WHATWG URL parser (platform-independent)

- **Resolves literal AND encoded dot segments**: `/./x`, `/x/../y`, `/%2e/x`,
  `/%2e%2e/x` all arrive as already-resolved paths. `/%2e/.env` → pathname
  `/.env` → RAW match. Encoded dots are parser-level, not normalizer-level.
  **[SRC + LIVE]**
- Strips query and fragment (`/.env?q=1`, `/.env#frag` → `/.env`, RAW).
- Strips ASCII tab/newline from the whole URL.
- Backslash acts as slash for special schemes: `/\​.env` → `//.env`,
  `/.git\config` → `/.git/config` (RAW).
- `;params` immediately after the host are **authority parameters**, not path:
  `https://host;x=1/.env` → pathname `/.env`. Exotic client-shaped edge case.
- Does NOT decode `%2F` (encoded slash stays inside the segment), does not
  lowercase, does not decode `%25` layers.

### Layer 2 — `normalizePath()` (package)

- Up to **3 rounds** of `decodeURIComponent` (stops when stable); on a malformed
  escape it falls back to byte-wise `fromCharCode` decoding (mojibake for
  invalid UTF-8 mixes: `/.env%C3%28` → `/.envã(`).
- Backslash → slash, per-segment `;params` strip (`split(";")[0]`), dot-segment
  pop, repeated-slash collapse, **trailing `[\s\u0000.]+` trim per segment**
  (ASCII-only — fullwidth `．`/`％`/`ｅ` and BOM are NOT trimmed), then
  lowercase.
- Multi-layer `%25` wrapping: up to 3 layers caught (`/.env%2500`,
  `/.env%252500` → decoy, LIVE); a 4th layer survives as literal `%00` text →
  MISS. **[SRC + LIVE]**
- Pure-NUL / pure-whitespace / pure-dot segments vanish entirely
  (`/%00/.env` → `/.env`, EVASION). **[SRC]**

`matchDecoy()` runs on the RAW pathname first (exact: `===`; prefix:
`startsWith(decoy.path)` — **no boundary check** — or `pathname + "/" ===
decoy.path`). `matchEvasion()` runs on the normalized path (`=== base` or
`startsWith(base + "/")` — boundary-checked). Raw match wins; `evasion = !raw`.

## `checkApp` arbitration — the real exploitable differential

Every **evasion** hit triggers a self-fetch to the app (original raw URL,
`x-superagent-origin-check` header, `accept-encoding: identity`):

- app serves anything (200/308/401/405/500…) → response forwarded,
  `serveDecoy` never runs → **no hit recorded, visitor never flagged**.
- app returns 404/410 (or, for `ai_api`/`mcp`/`ollama_api` decoys, a non-JSON
  404, or 405) → decoy served → hit recorded.

**Raw exact/prefix-root matches on the configured hostname skip validation
entirely** — trusted from the deploy-time "is this path free" check (free =
404/410, or 200 identical to a random path, i.e. SPA catch-alls). Consequences:

1. **Stale decoy shadowing**: a real route added at a decoy path after deploy
   keeps getting decoy responses for RAW requests, forever (until re-check).
   An **encoded spelling defeats the shadow** (checkApp re-arbitrates → real
   content, no flag). This is the one place encoding genuinely helps.
2. **Redirects are invisible**: `//.env` → app 308 → forwarded, no hit. The
   "evasion = instant block" rule only fires when the decoy is actually served.
3. On 404 paths, encoding buys nothing — it converts a budgeted hit into an
   instant trip. Only total avoidance is invisible there.

| You spell a decoy path… | App 404s there | App serves real content |
|---|---|---|
| Raw / dot-segment / `?query` / `#frag` | decoy + flag (counts toward threshold) | decoy + flag (shadows real content) |
| Other encoding / case / `;params` / trailing junk | decoy + **instant trip** | **real content, zero flags** |
| `%XX` of a *real* route | — | **real content, zero flags** (app decodes single-level `%XX` for routing: `/%70ricing` → 200 real page, LIVE) |
| Exotic mid-segment junk | 404, invisible | invisible unless the app routes it |

## Method asymmetries

- Exact/prefix **root** matches serve the decoy for ANY method without asking
  the app — `POST /.env` → 405 decoy (with the context bomb in the body), LIVE.
- Exception — `ORIGIN_FIRST` decoys (`ai_api`, `mcp`, `internal_api`,
  `ollama_api`): non-GET/HEAD goes app-first; JSON 404/405 means "real thing
  lives here" → forward → **invisible**. Real API endpoints sharing decoy paths
  never record non-GET traffic. **[SRC + LIVE]**
- `tokenOnly` decoys: only requests carrying an `int_`+38-char Authorization
  token reach them; everything else passes to the app.

## Near-miss taxonomy (what the normalizer does NOT catch)

1,879-mutant fuzz, 0 exceptions; 259 near-misses within edit distance ≤2 of a
decoy base: **[LIVE fuzz]**

| Residue class | n | Example → normalized |
|---|---|---|
| dot-loss via `//` | ~60 | `/.//env` → `/env` |
| mid-segment NUL | 62 | `/%00.env` → `/\0.env` (trim is trailing-only) |
| mid-segment whitespace | 62 | `/.en%09v` → `/.en\tv` |
| non-ASCII homoglyphs | 6 | `/.env．`, `/ｅnv`, `/%EF%BB%BF.env` (trim is ASCII-only) |
| leftover `%` | 3 | `/.env%` |
| trailing `+` | 2 | `/.env+` (`+` is not decoded) |
| encoded `?`/`#` | — | `/.env%3Fx=1` → `/.env?x=1` (one segment) |

On a normal app none of these have real content either — invisible but useless.
They matter against **stacks that normalize differently**: JSP-style `;params`
routers (where `/.e;x=1nv` routes to the `/.env` handler invisibly),
double-decoding stacks (old Tomcat/PHP configs), catch-all SPAs.

## Prefix-boundary asymmetry

`matchDecoy`'s raw prefix branch is bare `startsWith` (no boundary) while
`matchEvasion` requires `base + "/"`. Dead on superagent.sh — live evidence says
their decoys are stored exact/no-trailing-slash (`/db-dumpsX` → 404, not a hit;
`/db-dumps/` → 308 via checkApp) — but it bites any target that stores
directory decoys without trailing slashes: `/db-dumpsXYZ` would RAW-match.

## Variant parity

- **GCP**: Traffic Callout verifies unprobed paths (deeper prefix paths, evasion
  variants, non-GET API decoys, additional hostnames) against origin via
  `RESPONSE_HEADERS` before serving a decoy — same arbitration model, cheaper
  (no double request). `fail_open=true`; settings polled every minute. **[DOCS]**
- **Cloudflare**: docs claim the same evasion-catching ("extra slashes or encoded
  characters"); the Worker source isn't public, so normalization internals are
  unverified there. CF WAF/route matching may add its own normalization layer.
  **[DOCS]**