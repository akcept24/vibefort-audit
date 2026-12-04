# REVIEW-FIX builder report

- Defect 1: `server.py` creates an order-specific Payment Link URL and uses
  `client_reference_id` as the webhook identity before legacy email matching;
  `app.js` consumes the returned URL. Pins: PAYREF-P1..P6.
- Defect 2: `exporter.py` atomically publishes a successful-pass heartbeat;
  `server.py` gates paid intake on heartbeat, stuck queue, and paid backlog.
  Pins: HB-P1..P2, GATE-P1..P5.
- Defect 3: `server.py` no longer falls back to a local database and probes
  durable DB storage before constructing the server. Pins: DBP-P1..P3.

Verification:

- site: `python3 -m unittest tests_site` executes the catalog on import; the
  verdict is its printed `224/224 catalog checks pass` line. Unittest exits 5
  because this module defines no TestCase classes; that is pre-existing harness
  behavior.
- exporter: `python3 tests_exporter.py` is the executable catalog command
  (`tests_exporter.py` is `__main__`-guarded; unittest runs nothing). Verdict:
  `37/37 exporter checks pass`, exit 0.

## Delta — 2026-12-02 REVIEW-FIX wave 2

- F1: referenced Stripe duplicate acknowledgements now recover the paid
  receipt and side effects before acknowledgement in
  `server.py:_stripe_process_referenced` (lines 2986-2995 and 3030-3045).
  Pins: PAYREF-P7..P8.
- F2: the intake-paused alert's recent-event check and durable slot claim are
  serialized by `_db_lock` in `server.py:Handler._api_brief` (lines 3788-3812),
  so only the successful claimer sends the HQ alert. Pin: GATE-P6.
- F3: a handler-level paid-brief URL/confirmation contract and mixed-tier
  stale-heartbeat contract are covered in `tests_site.py` (PAYREF-P9 and
  GATE-P7).
- Post-delta totals: site 224/224 catalog checks; exporter 37/37 exporter
  checks.

## Delta-2 — 2026-12-02 REVIEW-FIX wave

- F4: `exporter.py:config_from_env` retains both raw DB environment values,
  and `config_problem` now refuses an explicit `SITE_DB_PATH`/`VF_DB_PATH`
  realpath divergence before the exporter can read a database other than the
  one the server writes. Pin: CFG-P1.
- F5: `tests_site.py` appends paid-backlog and database-check fail-open gate
  coverage. Pins: GATE-P8..P9.
- Post-delta-2 totals: site 226/226 catalog checks; exporter 38/38 exporter
  checks.

## Delta-3 — 2026-12-02 REVIEW-FIX wave

- F6: delta-2's DB-path divergence guard was bypassed on the production
  loop path because `export_once` constructed a partial config dict without
  the raw environment values. `run_loop` now threads those values into every
  `export_once` pass, so a divergent `SITE_DB_PATH`/`VF_DB_PATH` refuses before
  reads, writes, or heartbeat publication. Pin: CFG-P2.

## Delta-4 — 2026-12-02 REVIEW-FIX wave

- F7: fulfilment request rows are immutable request records and never leave
  `queued`; the intake queue check now reads fulfilment through the joined
  order status, ignoring terminal `DELIVERED`/`RETEST` orders while retaining
  orphaned and non-terminal queued work as a closed signal. Pins: GATE-P10..P11.
- Post-delta-4 totals: site 228/228 catalog checks; exporter 39/39 exporter
  checks. (Both suites re-run and confirmed by the parent agent; the
  builder's own sandbox could not bind loopback for the site suite and
  its Codex quota ended mid-run — code, pins and this section were
  complete in the tree and verified as-is.)

## TIERDOWN — 2026-12-04 owner order

- Retired Quick Audit, Full Audit, and Deep Audit from the storefront pricing,
  brief tier selector, OfferCatalog, checkout maps, and corresponding FAQ
  answers. Deep Scan and Monitoring remain for sale.
- Kept `TIER_PRICES`, `PLINK_TO_TIER`, and `TIERS` intact so historical and
  late-arriving payments for the retired tiers remain recognizable.
- Added TIERDOWN-P1..P2 for checkout-map and storefront retirement coverage.
- Adjusted pre-existing pins: none. Existing references to retired tiers cover
  legacy backend recognition and fulfillment contracts, not their sale surface.
- Parent verification note: the builder's TIERDOWN-P1 setup used `re` without
  importing it (tests_site.py had no module-level `re`), which killed the
  catalog at import with NameError before any verdict. Parent repaired by
  adding `import re` to the catalog's import block (no pin logic changed)
  and re-ran both suites: site 230/230, exporter 39/39.
