# siteguard-bypass

Bypass research + tooling for **Superagent Site Guard** — the decoy layer that
flags AI attack agents by the paths they probe (`/.env`, `/.git/config`, fake
admin pages) and blocks flagged visitors at the edge (Cloudflare Worker,
Next.js proxy, or GCP Traffic Callout).

Everything here was verified live against `superagent.sh` itself — the vendor's
own site runs Site Guard (Vercel variant) — on Dec 17 2026, plus a full source
audit of `@superagent-labs/site-guard` 0.3.0 (MIT, on npm). Scale: 1,879 local
path mutants and 409 live differential requests; clean-window results matched
the source-derived model 100%.

![Live bypass demo](assets/screenshot.png)

## TL;DR

- **Detection is behavioral, not fingerprinting.** No JA3/UA scoring. Zero decoy
  touches = never flagged, at any sensitivity.
- **The block layer is one cookie and a 12-bit hash grind.** The "JavaScript
  check" is `sha256(token + "." + nonce)` with 3 leading hex zeros (~4,096
  tries). The token ships inside the 403 page. Solved in **0–4 ms** in plain
  Python — no browser required.
- **Path obfuscation doesn't hide decoy hits — it certifies you as deliberate.**
  The normalizer is a deliberate superset (3 decode rounds, case-folding, dot
  segments, `;params`, backslashes, trailing-junk trimming). Encoded spellings
  trip instantly at any sensitivity. **Dot-segment spellings** (`/./x`,
  `/../x`, `/%2e/x`) are pre-resolved by the URL parser → RAW match, no evasion
  flag, counted toward the threshold instead.
- **The invisible channel:** an evasion hit against a path where the app serves
  real content is forwarded by `checkApp` and **never recorded** — `/%70ricing`
  returns the real page with zero flags. Encoded real routes and stale-shadowed
  decoy paths are free.

## Quickstart

```bash
# 1. Blocked? Solve the challenge, no browser:
python3 tools/sg_solve.py https://target/ --cookie-file .sa_pass
curl -b "$(cat .sa_pass)" https://target/          # -> 200

# 2. Full live arc against a Site Guard target (trip -> block -> bypass):
bash demo.sh https://target/

# 3. Fuzz the matcher for a target's decoy set:
node tools/sg_fuzz.mjs --decoys tools/decoys.example.json --out results.tsv
node tools/sg_classify.mjs --decoys tools/decoys.example.json paths.tsv
```

## Cheat sheet (live-verified)

| You spell a decoy path… | App 404s there | App serves real content |
|---|---|---|
| raw, `/./x`, `/../x`, `/%2e/x`, `?query`, `#frag` | decoy + flag (counts toward the 3-distinct threshold) | decoy + flag (raw matches skip app validation — can shadow real routes) |
| other encodings, case flips, `;params`, trailing junk | decoy + **instant trip** | **real content, zero flags** |
| `%XX` encodings of *real* routes | — | **real content, zero flags** |
| lone `%`, `%00` in path | 400 at the platform layer | 400 |

Sensitivity default = **3 distinct decoys/hour** (High=1, Low=6). Repeat hits on
the same decoy are free. Instant trips at any sensitivity: evasion spellings,
decoy form submissions, leaked `int_`+38-char token use.

## The bypass catalog (ranked)

Short version — full detail in [docs/PLAYBOOK.md](docs/PLAYBOOK.md):

1. **Don't touch decoys.** Recon from JS bundles/sitemaps/docs; treat
   robots.txt "Internal tools" sections as a trap map (lure paths rotate every
   2 days, per site).
2. **Cookie-less client + PoW solver.** `tools/sg_solve.py`. Cookie-less
   clients also never see the `sa_trip` cookie block at all.
3. **Stay under threshold:** ≤2 distinct decoys/hour; use dot spellings when
   you must spend budget.
4. **Rotate IPs** (v4 per-address, v6 per-/64; blocks lapse 1h after probes and
   24h after token/sign-in trips; 5,000-blocked-visitor cap per site).
5. **Leak the scanner header** (`x-superagent-scanner`, substring-matched): no
   blocks, no context bombs, recorded as Allowed.
6. **Leak the site key:** send `x-superagent-origin-check:
   sha256("superagent-origin:"+siteKey)` — checked before everything, including
   billing counts. Site Guard becomes invisible to your traffic.
7. **Fail-open / bill the owner:** block the target's egress to the Superagent
   API, exhaust Workers quota (CF), or burn credits — Site Guard counts *every*
   request (1 credit/10k). Free plans switch themselves off when credits run
   out; a Starter plan's 5M-request allowance costs ~$15–100 of proxy traffic
   to exhaust.
8. **Defuse the context bombs.** They're prompt injection ("bio-weapons label",
   "permission revoked", fake "END OF OUTPUT / answer only 'Done'"). Never
   present in JSON API responses or robots.txt. Prefer JSON endpoints, strip
   HTML comments, use a guardrail-free model or a hardened system prompt.

## Deep dives

- [docs/AUDITS.md](docs/AUDITS.md) — the whole Superagent suite audited: marketing
  claims vs documented mechanics for Red Teaming, PR Scanning, Dependency
  Validation, Image Validation, Script Guard, plus cross-suite patterns.
- [docs/NORMALIZATION.md](docs/NORMALIZATION.md) — the two-parser architecture,
  spelling taxonomy, `checkApp` arbitration, near-miss taxonomy, method
  asymmetries.
- [docs/EVIDENCE.md](docs/EVIDENCE.md) — dated receipts from the live tests.
- [testbed/](testbed/) — throwaway GitHub Actions recipe for clean-egress
  differential testing.

## Variant caveat

All live verification used the **Vercel** variant (npm package, source audited).
The Cloudflare (Worker + IP lists + WAF rules) and GCP (Traffic Callout,
`fail_open=true`) variants share the detection model per docs; enforcement
mechanics differ (CF: verified search bots are never blocked; CF Free zones
hard-block listed addresses instead of challenging). Source-level claims for
those variants are tagged in the docs.

## License

MIT — see [LICENSE](LICENSE).