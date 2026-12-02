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

- `python3 -m unittest tests_exporter` — catalog executes on import; 37/37
  exporter checks passed.
- `python3 -m unittest tests_site` — 219 site catalog checks (205 baseline +
  14 REVIEW-FIX pins).
