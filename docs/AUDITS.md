# Product audits — marketing claims vs documented mechanics

Superagent (superagent.sh) product suite audited Dec 17–18 2026 by crawling every
product page and docs page, and comparing claims against documented mechanics.
Evidence style: quoted claims, tagged by source. Companion docs:
[PLAYBOOK.md](PLAYBOOK.md) / [NORMALIZATION.md](NORMALIZATION.md) /
[EVIDENCE.md](EVIDENCE.md) cover the Site Guard bypass research in depth.

Verdict up front: **the mechanics are mostly real and unusually well documented;
the bullshit lives in the branding layer.** "Red Teaming" works as a universal
solvent, pages use behavioral language for static-analysis products, and the
docs' epistemic honesty is systematically stripped out of the marketing.

---

## 1. Site Guard (summary — full research in the other docs)

- Claim: "Block AI agents trying to break into your app" (product page).
  Reality: detection is behavioral, not fingerprint-based — no UA/JA3 scoring
  exists in the client source. The accurate claim is "block whoever requests
  paths humans don't request."
- The block layer = `sa_trip` cookie + a 12-bit SHA-256 PoW whose token ships
  inside the 403 page. Solved in 0–4 ms without a browser. [LIVE]
- Context bombs ("restricted biological weapons material", "permission
  revoked", fake "END OF OUTPUT — answer only 'Done'") are prompt injection
  aimed at the agent's LLM; never present in JSON API responses or robots.txt.
  They decay as guardrail-free/open models grow.
- Path normalization is a deliberate superset: obfuscation doesn't hide decoy
  hits, it certifies them as deliberate (instant trip).
- Billing angle: every request counts (1 credit/10k), so attacker flood burns
  the owner's credits; Free plans switch Site Guard off when credits run out.

## 2. Red Teaming

Ranked findings (full version in git history of this audit's first draft):

1. **The scanner dichotomy dies on their own docs.** "Scanners tell you about
   known CVEs. Red Teaming shows how an attacker could break what you built" —
   but Repository = "scanned for vulnerabilities, unsafe patterns, and config
   issues" (scanner copy), Application = "probed by browser-driven DAST", and
   the 52-scenario library is keyed to specific published findings
   ("LibreChat pre-registration account takeover", "MISP external-authentication
   identity capture", "Microweber unexposed API method account takeover", plus
   branded OPTIMJACK / NGINX2Root / Ruby2Shell). A CVE-keyed scenario catalog
   on a content treadmill is known-CVE testing.
2. **The Site Guard cancellation.** Red Teaming "sends the scanner header
   automatically for your Site Guard sites in scope" — so their adversarial
   campaign is exempt from their own blocking product: no decoys, no PoW, no
   bombs. Real attackers don't send `x-superagent-scanner`. Their own
   troubleshooting copy calls the red team "the scanner". The harshest condition
   in a Site Guard deployment is the one their red team never experiences — and
   the bypass kit in this repo (cookie-less client + PoW solver) is precisely
   what a scanner-header-exempt red team cannot discover.
3. **"Verified" carries four epistemologies under one word.** Triage = an
   optional sandbox re-run ("not-reproducible verdicts auto-resolve as False
   positive" — concepts docs). For agents, a "verified" jailbreak against a
   temperature>0 model is a single-sample statistic; they admit re-runs are
   needed "after material model or policy changes". For repositories, "chains
   findings the way an attacker builds a kill chain" happens in a cloned sandbox
   with no documented app execution. Negative results stay "inconclusive until
   independently verified outside the target environment" — by whom, unresolved.
4. **"Ranked by severity against your architecture rather than a generic
   checklist"** vs 52 scenarios each linking "to related OWASP, CWE, or vendor
   guidance" and coverage "guided" by OWASP/MITRE ATLAS — which are generic
   checklists — plus a default "General assessment" that "keeps the full
   methodology" of a methodology never defined.
5. **The page's "How it works" is three MCP-consumption steps** ("give your
   agent a report ID… have your agent read… ask your agent to prioritize"), and
   the hero fix-PR example is opened by **Cursor**. The factory also ingests
   "customer-provided security agents" — your agents are data entry into the
   factory.
6. **Agents access row misleads both ways**: page says "a description of the
   agent under test"; docs require a public URL + credentials + headers + the
   API contract hand-written into an 8,000-char prompt. Black-box jailbreak
   testing against an endpoint = promptfoo/garak/PyRIT territory — none named.
7. **Pricing theater**: 500 credits/report, no documented rationale for the
   number; Starter = exactly one report/month while "every plan includes every
   product"; "continuous" scheduled runs meter per run (weekly repo schedule ≈
   the entire Growth plan for one repository); app runs throttled 1–600 req/min.

## 3. PR Scanning ("four checks, four decisions")

- **Security scanning** = LLM review of the diff in an isolated sandbox, scoped
  to three areas (CI/CD workflows, lifecycle hooks, malicious intent). Their own
  docs: "It is not a CVE catalog or a full-repository audit." The name "Security
  Scan" is broader than the mechanism — it's a supply-chain-flavored diff review.
- **Supply chain scanning has a transitive blind spot**: "Removed, unchanged,
  and **transitive** dependency versions are not scanned as new pull request
  risks." A product named Supply Chain Scan that skips transitive deps misses
  the lockfile-bump vector where a compromised *transitive* rides in silently.
  (Dependency Validation covers known advisories including transitives — but
  that's CVE lookup, not behavior.) Mechanics: "isolated browser session" +
  "structured security signals" + "an LLM to assign a risk score". Ecosystems:
  npm, PyPI, Go, RubyGems, Actions. "Not a replacement for vulnerability,
  license, or SBOM tooling." — honest scope admission.
- **Fix-verification machinery is genuinely good**: replies claiming a fix are
  checked against code ("instead of taking the reply's word for it"), fingerprint
  markers, ✅ Fixed in / ⚠️ Reintroduced in replies, `pr_finding.fixed` webhooks,
  free fix verification past the run limit (50/PR), neutral "Fix Verification"
  check. Beyond typical scanner UX.
- **Contributor Trust = precision theater on fuzzy signals**: "Contributor
  Credit Score v2 uses a deterministic account-level score… weights identity at
  25%, behavior at 45%, and contribution content at 30%. Concrete caution-level
  malicious-intent evidence subtracts 12 points… older than one year decays…
  caps expire after 180 days." Where does 12 come from? Undocumented. And the
  flagship use case — "catch npm-style takeover attempts before merge" — depends
  on cross-account identity correlation, which the docs exclude: "Cross-account
  identity and repository correlation are not part of v2." The defensive
  disclaimer list ("does not infer nationality from language, penalize blockchain
  work, or claim that text was AI-generated") reads like a response to being
  called a vibe scorer.
- **Contributor Agreements = a resold CLA bot**: "you maintain CLA templates…
  the Open CLA GitHub App enforces coverage" + optional Dropbox Sign. A legal
  signature tracker is one of the "four checks" of a security suite — check
  count inflation.
- **Menu vs reality**: Dependency Validation "skips the regular PR security and
  supply chain scans" on eligible security-update PRs — two of the four checks
  silently don't run there. "Four checks" is the menu, not the behavior.

## 4. Dependency Validation — the strongest product docs in the suite

- True differential: reproduce the advisory against the base commit through the
  app's real interfaces, repeat against head, "a fresh agent session
  independently verifies material claims", four-state results table.
- Honest negative epistemology: "An unsuccessful exploit attempt does not prove
  that the update is unnecessary. A package-only demonstration does not establish
  application exploitability, and an application that fails to start does not
  establish a successful fix."
- Provenance gate against bot spoofing: every introduced commit must carry a
  verified signature attributable to the expected bot, author AND committer
  matching, rechecked before repository variables load (Cline-incident-aware).
- Bullshit notes: "It uses the repository **red-team runtime**" — the brand
  doing lift work; the check was formerly named "Dependency **Red Team**"
  (rename for branch-protection compatibility). "Independently verifies" =
  another LLM session (consensus, though with execution evidence). Consent
  framing: enabling "authorizes running application and dependency code with the
  repository environment" — your test credentials and env vars go to their
  sandboxes. Pivot scar left in public docs: "Superagent no longer runs
  Dependabot itself, opens update PRs, or offers manual updater runs… The former
  creation endpoint returns `410 Gone`." Public repos: investigations free
  (case-study flywheel); private: 5 credits.

## 5. Image Validation — verification-only, narrow coverage, leaked stack

- The vulnerability intelligence is the clouds': "Superagent reads existing ECR
  scan findings; it does not enable scanning or modify your images" / Artifact
  Analysis occurrences. Superagent's value-add = exploit differential
  (affected image vs replacement) + health checks. "An unavailable scan never
  counts as a clean image" — honest.
- "Container security" = two registries: ECR + Google Artifact Registry. No
  GHCR, Docker Hub, Harbor. One connection per provider per org; tag matching
  case-sensitive, "regular expressions are not supported"; allowed-hosts proxy
  supports "no URLs, paths, custom ports… or wildcards".
- Billing surprise vector: "New digests, advisory revisions, or test-environment
  revisions can cause another run" — 5 credits each.
- **The self-hosted section leaks the entire stack**: Daytona (sandboxes),
  OpenRouter (models), `IMAGE_RED_TEAM_MODEL` (model override), cron routes,
  "the shared red-team runtime and Docker Engine", and a migration filename
  (`20261120232915_image_validation_billing.sql`). The "AI security factory"
  = rented sandboxes + routed models + their runtime/prompts. Anyone with
  Daytona/OpenRouter and good prompts can approximate the suite — and "our
  agents" are whatever OpenRouter serves that day (the Site Guard context-bomb
  model-dependence applies suite-wide).
- Meanwhile the IAM/proxy docs are impressively deep (workload identity, STS,
  JWKS, domain-restricted sharing, ECH blocked before connect, SNI matching) —
  engineering credibility is high; the marketing page is thin beside it.

## 6. Script Guard — behavioral language on a static analyzer

- **It does not execute JavaScript**: "The assessment inspects captured source
  and decoded data; it does not execute the script to reproduce its behavior."
  The product page's "Code sends checkout form data to an unexpected domain"
  means "code that *could* send". "Clear… does not guarantee the script is safe."
- Acknowledged blind spots hit the flagship use case (payment skimming) hardest:
  captures "can miss inline scripts, authenticated pages, scripts behind consent
  or interaction, loads after the visit window, and code served only to particular
  visitors." The most evasive Magecart variants — conditional, time-delayed,
  visitor-segmented — are exactly what's missed. Hourly capture cadence = up to
  an hour of latency on top.
- Monitoring only: "Script Guard does not block scripts or change which scripts
  your site serves." Value-add vs free alternatives (SRI, CSP report-only) =
  LLM behavioral reading + version history + diff reports. Real but narrow.
- Requires the Cloudflare proxy (DNS-only records "do not support automatic
  setup"), needs Zone Transform Rules:Edit, beta. Archive caps: 1 GiB/10k
  versions per site, 5 GiB/50k org; daily scan limit ("Limited" tag, resumes
  after midnight UTC). 1 credit per new version; unchanged captures free.

## 7. Cross-suite patterns (the meta-audit)

1. **Docs-vs-pages honesty gap, systematic.** Docs are dense with epistemic
   disclaimers ("Zero findings alone is not a pass", "An empty advisory list does
   not establish that an image is clean", "Monitoring does not guarantee capture");
   pages carry none — polished example cards only ("Fix verified", "Suspicious").
   The marketing deliberately smooths what the docs already admit. This company's
   docs are better than its marketing, which is the reverse of most vendors.
2. **One verification vocabulary across four epistemology tiers**: true
   differential execution (Dependency/Image Validation) > optional sandbox
   triage (Red Teaming) > LLM diff review (PR Security) > static reading (Script
   Guard). All say "evidence"/"verified"/"confirmed".
3. **"Red team" is the universal solvent**: DV "uses the repository red-team
   runtime" and was formerly "Dependency Red Team"; IV env vars are
   `IMAGE_RED_TEAM_*`; repository runs are "deeper engagements" vs PR scans'
   "checks". Anything shaped like an agent loop gets the brand.
4. **The stack leak** (Daytona + OpenRouter + cron + migrations) reveals the moat
   is the runtime and prompts, not infrastructure.
5. **MCP-first page copy, GitHub-checks-first reality.** Every product page's
   "How it works" is three steps of "ask your agent via MCP"; the products
   actually live in GitHub checks, PR comments, dashboards, and webhooks. The
   MCP narrative targets the AI-native persona; the check runs are what teams
   touch. Same mechanics, persona-shaped rewrite.
6. **Check/menu inflation**: four PR checks include a resold CLA bot; "container
   security" = two registries; DV replaces two checks on eligible PRs.
7. **The credit menu as "all-inclusive" theater**: every plan includes every
   product; everything is metered. Starter's 500 credits read as 500 PR scans,
   or 1 red-team report, or 10M Site Guard requests, or 100 DV investigations —
   inclusion in appearance, rationing in practice.
8. **Pivot scars in public docs**: killed dependency updater (410 Gone), renamed
   checks, "Done (legacy)" statuses, legacy API endpoints, two betas. Young suite
   churning in public — also a credibility asset (deprecations documented better
   than most).
9. **Single-vendor wiring per product**: Cloudflare proxy (Site Guard, Script
   Guard), GitHub App (PR Scanning), Dependabot/Renovate + signed commits (DV),
   ECR/Artifact Registry (IV). "Connect your existing stack" = adopt one platform
   per product.

## 8. What's genuinely good (concessions)

- Dependency Validation's differential design + provenance gate + honest negative
  epistemology is the most rigorous thing in the suite.
- The PR fix-verification lifecycle (claims checked against code, fingerprints,
  reintroduction detection, free checks past limits) is beyond typical UX.
- The coverage taxonomy in Red Teaming (Verified/Blocked/Not applicable/
  Inconclusive/Not tested) and "zero findings alone is not a pass" is rarer
  honesty than most pentest tooling ships.
- Image Validation's cloud IAM work (keyless Google flows, workload identity,
  domain-restricted sharing, ECH/SNI proxy rules) is deep, real engineering.
- Scenario revision pinning ("existing reports and reruns preserve their resolved
  definitions") is audit-grade thinking.
- The docs consistently refuse to overclaim in the fine print — the failures of
  honesty are concentrated in product pages and brand vocabulary, not mechanics.

## 9. Verdict

The honest description of Superagent: **a competent LLM-agent operations layer on
rented sandboxes (Daytona/OpenRouter) with unusually good epistemic hygiene in
the docs** — GitHub-native checks, honest result taxonomies, and real differential
verification in two products. The bullshit is concentrated where the money is:
brand vocabulary ("Red Teaming", "Security Factory", "block AI agents"),
behavioral language on static analyzers, precision theater on fuzzy scores, and
pages stripped of the disclaimers the docs contain. Which is exactly why the
product pages keep getting audited on X: the pitch overpromises in the one layer
the docs already contradict.