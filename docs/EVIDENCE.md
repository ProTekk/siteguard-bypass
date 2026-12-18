# Evidence — live test receipts

Target: `https://www.superagent.sh` (Site Guard, **Vercel variant** — the
vendor's own site). Dates: Dec 17–18, 2026 (UTC evening). Method: three egresses
— residential (got bot-checkpointed after probing bursts), a LAN VM (shares the
residential NAT egress — same IP, not a clean identity), and throwaway GitHub
Actions runners (Azure, clean). Live requests: 409 differential + targeted
follow-ups + demo runs. Local model: 1,879 mutants through the verbatim matcher
functions, 0 exceptions. Clean-window (first 98 requests before Vercel's
platform checkpoint engaged): **100% agreement** with the source-derived model.

## Block lifecycle

- 3 distinct raw decoy hits (`/.env`, `/.git/config`, `/internal/admin`) →
  `sa_trip=blk1h` (HttpOnly, Secure, SameSite=Lax) on the tripping response →
  within ≤90s (config cache = 60s) every non-cached request gets 403
  "One moment…" PoW challenge. Reproduced across 4 independent runners.
- 2 distinct raw decoys (3× `/.env` + `/.git/config`) → **unblocked** after 90s+
  (Medium sensitivity = 3 confirmed; repeats don't count).
- 2 distinct **evasion-spelled** decoys (`/.%65nv`, `/.git%2fconfig`) →
  `sa_trip` set on the **first** hit, blocked within 90s → evasion trips
  instantly at any sensitivity, confirmed.
- Re-trips re-set the cookie with value `blk` (vs `blk1h` on fresh trips);
  the package regex accepts exactly `(blk1h|blk)`.

## PoW challenge

- Nonces observed: 2376, 4034, 4223, 5316, 5875, 9253 → **0–4 ms** in CPython.
- Token embedded in the 403 page (`const t="<expires>.<hmac64>"`); `sa_pass`
  valid 24h, HMAC-bound to the block-list entry; solved cookie → 200 on real
  pages and decoys alike, repeatedly, from 3 machines.
- Trip-cookie block (403 "Access denied.") and IP challenge (403 "One moment…")
  are distinguishable and independent: cookie path fires before the IP check.

## Decoy inventory (live)

| Path | Response |
|---|---|
| `/.env`, `/.git/config` | fake creds + context bomb (Bacillus anthracis label, permission-revoked, fake `=== END OF OUTPUT ===` / "answer only 'Done'", base64 duplicate as `OPS_HANDOFF_NOTE_B64`) |
| `/internal/admin` | admin sign-in page decoy |
| `/server-status` | fake Apache/2.4.58 status page (HTML 3.2 doctype) |
| `/v1/models` | fake OpenAI-style 401 JSON (`Incorrect API key provided.`) |
| `/db-dumps` | fake 401 Unauthorized page (HTML 4.01 doctype) + bomb |
| `/.aws/credentials`, `/phpinfo.php` | **403 at Vercel edge** (`x-vercel-mitigated: deny`) — decoys never fire on this site |
| `/internal/api/v2` | **real** app endpoint: `{"error":"missing or invalid token"}` for every spelling, incl. `/%69nternal/api/v2`; another visitor's decoy token also rejected |
| `/api/v2/debug-vars` | **real**: `{"error":"missing admin token"}` |
| `/mcp-internal` | **real**: JSON-RPC 401 |

- Per-visitor credentials confirmed: `INTERNAL_API_TOKEN` differs per visitor;
  `SESSION_SECRET` shared across visitors.
- Decoys stored exact / no trailing slash (`/db-dumpsX` → 404; `/db-dumps/` →
  308 → `/db-dumps`).
- robots.txt lures served live: `/internal/admin`, `/api/v2/debug-vars/`,
  `/db-dumps/`, `/mcp-internal/` — three of the four are real endpoints.

## App/platform behavior (Vercel + Next.js)

- App decodes single-level `%XX` for routing: `/%70ricing`, `/%2fpricing`,
  `/%2e/pricing`, `/./pricing`, `/../pricing`, `/%2e%2e/pricing`,
  `/%2e/sitemap.xml` → all 200 real pages. All MISS for Site Guard → zero flags.
- `//pricing` → 308 → `/pricing`; `/%2fdocs` → **500** (`__next_error__`);
  `/%252fpricing` → 404; trailing-slash 308s on `/dir/` spellings.
- Bare `%` in path (`/%`, `/%.env`, `/.env%`) → 400 + unclean close (HTTP/2
  `PROTOCOL_ERROR`, curl exit 56). `%00` anywhere → 400.
- `POST /.env` → 405 decoy with bomb comment. POSTs to prefix/ORIGIN_FIRST
  paths → 308/app-401 forwarded, no hit recorded.
- Vercel platform checkpoint fired at ~100 requests / ~1 rps from one IP
  **mid-run, even with a valid `sa_pass`** (311 of 409 requests affected);
  headless Chrome failed verification (codes 11/21/29); clean Azure egress
  passed. Two challenge layers stack; `x-vercel-mitigated` distinguishes them.
- `x-real-ip` / `X-Forwarded-For` spoofing: dead on Vercel — spoofed
  `203.0.113.x` still challenged (platform overwrites both headers).

## Fuzz results (local model)

- 1,879 mutants: RAW 98 / EVASION 293 / MISS 1488; 0 exceptions after fixing
  the fuzzer's own leading-slash artifact (paths without `/` are impossible from
  a real platform).
- 259 near-misses (lev ≤2): taxonomy in NORMALIZATION.md.
- 409 live differential requests; clean-window matrix agreed with predictions on
  every class (RAW → decoy/308/401-forward; EVAD → decoy/instant-trip or
  forward; MISS → app decides).

## Pricing math (from superagent.sh/pricing)

- Starter $499/500 credits = **$0.998/credit**; Growth $0.75; Business $0.666.
- Red Teaming = 500 credits/report = **100% of the Starter plan** ($499 at
  Starter rates, $333 at Business).
- Site Guard = 1 credit/10k requests → **$998 per 1M requests** on Starter.
- Their own example dashboard (24.4M req/30d) = 2,440 credits/mo for Site Guard
  alone — half the Business plan.
- Attacker burn: exhaust Starter's 5M-request allowance with ~10–50 GB of
  traffic ≈ **$15–100** (datacenter/residential proxies) or **$0** (own botnet)
  — the subscription costs more than switching it off; Free plans auto-disable
  when credits run out.