# ai-risk-repo

Source for [airiskrepo.com](https://airiskrepo.com/): the Navigator (`index.html`) for browsing the [MIT AI Risk Repository](https://airisk.mit.edu/) (CC BY 4.0) by domain, control and framework, a searchable table (`table.html`), and a catalog of technical controls mapped to every risk.

## Data

| File | What it is |
|---|---|
| `csv.csv` | MIT AI Risk Database v4 (updated 2025-12-03), converted from `data/raw/mit-ai-risk.xlsx` |
| `data/controls.json` | 83 technical controls in 13 families, each cross-referenced to OWASP LLM Top 10 (2026 and 2025), OWASP Agentic Top 10 (2026), OWASP ML Top 10, OWASP AI Exchange, MITRE ATLAS, NIST AI RMF, NIST AI 600-1, ISO/IEC 42001 Annex A and the EU AI Act, with a link to each item's page where the framework publishes one |
| `data/risks.json` | The canonical risks: MIT entries grouped by sub-domain, with the OWASP and NIST AI 600-1 items that name each one |
| `data/risk-controls.json` | Each MIT entry (by `Ev_ID`) mapped to 2-5 controls, most relevant first |
| `data/control-text.json` | The technical control requirements for each risk and each control |

## Updating

Steps 2, 3 and 7 run in Docker; steps 4 to 6 run on the host.

```bash
# 1. fetch the latest MIT workbook
curl -L -o data/raw/mit-ai-risk.xlsx "https://docs.google.com/spreadsheets/d/15LeHcpeuZC9txkvcaMoh3sUhkMvdMMry69xxXL46DT0/export?format=xlsx"

# 2. convert it to csv.csv
docker compose run --rm tools python scripts/convert.py data/raw/mit-ai-risk.xlsx

# 3. rebuild the control catalog after editing scripts/controls_catalog.py
docker compose run --rm tools python scripts/controls_catalog.py

# 4. map risks to controls (cached per batch in data/mapping-cache/)
python3 -I scripts/map_controls.py

# 5. group the entries into canonical risks (cached per sub-domain in data/aggregate-cache/)
python3 -I scripts/aggregate_risks.py

# 6. update the technical control text (cached per batch in data/control-text-cache/)
python3 -I scripts/control_text.py

# 7. preview at http://localhost:8087
docker compose up -d web
```

## Community versions

Anyone can submit their own version of a control's technical requirement on its page. Nothing is public until it is accepted at `#community/admin` (the admin key is kept in the browser's local storage). Accepted versions can be voted on, one vote per IP.

The backend in `api/` is a Cloudflare Worker with a D1 database, on the free tier. Submissions need a Turnstile challenge and are limited to 10 per IP per day. IPs are stored only as a keyed hash.

```bash
# run locally at http://localhost:8789 with Turnstile test keys (admin key: local-admin)
docker compose up -d api web
```

To deploy, with a Cloudflare API token that can edit Workers and D1:

```bash
export CLOUDFLARE_API_TOKEN=...
docker compose run --rm -e CLOUDFLARE_API_TOKEN api wrangler d1 create airiskrepo   # copy database_id into api/wrangler.jsonc
docker compose run --rm -e CLOUDFLARE_API_TOKEN api wrangler d1 migrations apply DB --remote
docker compose run --rm -e CLOUDFLARE_API_TOKEN api wrangler secret put TURNSTILE_SECRET   # also IP_SALT, and ADMIN_KEY_HASH (sha256 hex of the admin key)
docker compose run --rm -e CLOUDFLARE_API_TOKEN api wrangler deploy
```

Set the Turnstile site key and the Worker URL at the top of `explore/community.js`.

Bump `DATA_VERSION` in `explore/shared.js` and the `?v=` query strings in `script.js` after changing data, so the CDN serves the new files.
