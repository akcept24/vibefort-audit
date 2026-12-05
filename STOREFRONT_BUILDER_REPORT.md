# STOREFRONT builder report

## Delivered

- Rebuilt index.html around Surface Scan Free, Expanded Scan ($29; form value remains Deep Scan), Full Audit (from $499), Fix Pack (from $299), Deep Audit ($1,499), and request-first Monitoring ($99/month).
- Added the Scan → Audit → Fix → Monitor sequence and the exact pilot figures: 153 raw findings, 37 confirmed, 5 real defects closed, 46 false alarms classified, 2,014 tests passed, and an approximately 40-minute cycle.
- Rewrote methodology.html with the engine's exact eleven surface groups. Code-audit claims are limited to Full Audit and Deep Audit. Dynamic access-control work is limited to the Deep Audit staging/RoE section.
- Added request-first Full Audit and Deep Audit intake validation and storage: github_url, test_accounts_ready, roe_consent, and fix_pack_interest. Existing clients can omit all four fields.
- Removed Full/Deep/Quick Audit from payment-price and payment-link bindings. Full/Deep briefs return pay_url: null; Stripe events therefore cannot bind to them. Internal Deep Scan and Monitoring names were retained.
- The storefront suppresses Monitoring's legacy self-serve payment link; Monitoring is request-first on the page.
- Surface Scan still renders score and findings inline without an email. The optional “email me a copy” field uses the existing scan API and sends a redacted summary when supplied.

## Files changed

- index.html
- methodology.html
- app.js
- server.py
- tests_site.py
- Dockerfile
- .gitignore
- STOREFRONT_BUILDER_REPORT.md

No new static site asset was created. Dockerfile was updated in this change for the non-root container requirement; its existing static COPY list remains complete.

## Pins

Added five pins:

- STOREFRONT-P1 — Deep Audit new-field storage round-trip.
- STOREFRONT-P2 — missing github_url / roe_consent returns 400.
- STOREFRONT-P3 — request-tier pay_url is null.
- STOREFRONT-P4 — Stripe cannot bind a request-only tier.
- STOREFRONT-P5 — legacy Deep Scan brief remains valid.

Adjusted four pre-existing pins:

- TIERDOWN-P1/P2: Full Audit and Deep Audit are no longer retired sale products; they are present as request-first products but absent from all Stripe maps. Quick Audit remains retired.
- AUD-P8: switched its obsolete Quick Audit fixture to Deep Scan so the pin continues to test attestation persistence against an accepted legacy tier.
- CRO-P6: replaced retired hero/teaser assertions with the required free-scan, four-phase, and pilot-evidence storefront assertions.
- FORM-P3: expanded the unchanged consent assertion to allow the optional scan-report email sent through the existing scan API.

## Verification

- python3 tests_exporter.py: **39/39 exporter checks pass**.
- python3 -m unittest tests_site: could not complete in this sandbox. It stops before the storefront pins at the pre-existing localhost bind in tests_site.py:4593 with PermissionError: [Errno 1] Operation not permitted. No catalog count is claimed rather than guessed. The requested target is 235/235 (230 baseline + 5 new pins) in an environment that permits localhost binding.
- python3 -m py_compile server.py: pass.
- Direct handler check: Full Audit without repository/RoE returned 400; a valid Full Audit stored and returned pay_url: null.

## Claim audit

Targeted grep of storefront and methodology pages finds IDOR, privilege, and authenticated testing only in the Deep Audit card/section and its Deep-Audit-only intake control. Dependency CVE, git-history secrets, and SAST occur only in Full Audit code-audit copy and the Deep Audit inclusion of Full Audit. The surface list contains exactly the eleven engine groups.

## SECURITY-STANDARD A–D accounting

### A. Secrets

Added the mandatory .gitignore patterns: .env*, vercel-env*.txt, *-ready.txt, *.pem, and *.key. A working-tree pattern scan found no obvious sk-, AWS access-key, GitHub token, Slack token, or private-key literals in text files. The explicitly excluded server.py literal-secrets area was not changed.

### B. Dependencies

This Python-standard-library service has no package manifest or lockfile and no npm dependency tree to audit; no dependency change was made in this wave. The storefront's dependency-CVE claim is correctly limited to the request-first code-audit service, not the surface engine.

### C. Code

New server handling is type-normalized, validates URLs/booleans, parameterizes the added SQLite insert, and keeps request-only tiers outside payment binding. No unsafe execution, user-controlled redirect, or new client-side HTML sink was introduced. The optional scan-email summary is sourced from the existing redacted UI finding shape.

### D. Infrastructure/configuration

Docker now creates and runs as an unprivileged shipaudit user. There are no GitHub Actions or Electron files in this repository to assess.

## Not done

No deploy, push, commit, Stripe-dashboard change, or server-literal-secret change was made. The complete site catalog could not run solely because this sandbox forbids localhost binding.

## Parent close-out (Muse, 2026-12-05)
- Claude review of final texts/numbers: FAIL (23 items) → 20 fixed verbatim
  or near-verbatim, 3 adjudicated no-change against primary sources
  ("Production was never touched" is the case file's own wording; security.txt/
  robots/source-map are real engine check group 5 per the code plan; the
  payment button is hidden in code for request-first tiers). Delta re-review
  FAIL (pilot-block arithmetic presentation) → reconciliation spelled out
  (37+14=51; 32 of 37 reclassified; 46 total false alarms) → final PASS.
- Deviations adjudicated: TIER_PRICES pruning ACCEPTED (request tiers can
  never bind; stray payments on deactivated links fall to the unmatched
  HQ-alert path — the safety property is preserved); the 4 adjusted pins are
  owner-ordered contract changes, listed above.
- Suites after all text fixes: site 235/235, exporter 39/39 (parent-run).
- Deploy prep: /data on the live volume chowned to 10001:10001 (DB,
  heartbeat, ledger; engine-inbox untouched) BEFORE the non-root image
  rolled, so the uid-10001 server can write from first boot.
