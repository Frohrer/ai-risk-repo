# ai-risk-repo

Source for [airiskrepo.com](https://airiskrepo.com/): the Navigator (`index.html`) for browsing the [MIT AI Risk Repository](https://airisk.mit.edu/) (CC BY 4.0) by domain, risk, control, [MITRE ATLAS](https://atlas.mitre.org/) attack technique and framework item, a searchable table (`table.html`), and a catalog of technical controls mapped to every risk.

The Assessment page (`#assessment`) records a status and a note per control in the visitor's browser (`localStorage`, nothing is sent anywhere), shows how many framework items and ATLAS techniques are covered, and exports to CSV or JSON.

## Data

| File | What it is |
|---|---|
| `csv.csv` | MIT AI Risk Database v4 (updated 2025-12-03), converted from `data/raw/mit-ai-risk.xlsx` |
| `data/controls.json` | 93 technical controls in 13 families, each cross-referenced to OWASP LLM Top 10 (2026 and 2025), OWASP Agentic Top 10 (2026), OWASP ML Top 10, OWASP AI Exchange, MITRE ATLAS, NIST AI RMF, NIST AI 600-1, ISO/IEC 42001 Annex A and the EU AI Act, with a link to each item's page where the framework publishes one. A control's `techniques` are the catalog's own links to ATLAS techniques that ATLAS lists no mitigation for; `outside` lists the techniques an attacker carries out on their own systems |
| `data/risks.json` | The canonical risks: MIT entries grouped by sub-domain, with the OWASP and NIST AI 600-1 items that name each one |
| `data/risk-controls.json` | Each MIT entry (by `Ev_ID`) mapped to 2-5 controls, most relevant first |
| `data/control-text.json` | The technical control requirements for each risk and each control |
| `data/atlas.json` | MITRE ATLAS 2026.11 (Apache 2.0), from `data/raw/atlas.yaml`: tactics, techniques, case study titles, and per mitigation the techniques it addresses with ATLAS's note on how. A control covers a technique through the ATLAS mitigations it cites |
| `data/tools.json` | Open-source tools that help implement or test a control, edited by hand. Each repository was checked on the `checked` date to exist and not be archived |

## Updating

Steps 2, 3 and 7 run in Docker; steps 4 to 6 run on the host.

```bash
# 1. fetch the latest MIT workbook
curl -L -o data/raw/mit-ai-risk.xlsx "https://docs.google.com/spreadsheets/d/15LeHcpeuZC9txkvcaMoh3sUhkMvdMMry69xxXL46DT0/export?format=xlsx"

# 2. convert it to csv.csv
docker compose run --rm tools python scripts/convert.py data/raw/mit-ai-risk.xlsx

# 3. rebuild the control catalog after editing scripts/controls_catalog.py
#    (for a new ATLAS release, first save it from https://github.com/mitre-atlas/atlas-data/tree/main/dist/v6
#    as data/raw/atlas.yaml and run scripts/atlas.py; the catalog takes its ATLAS mitigation names from the result.
#    The build fails unless every ATLAS technique is reached by a control or listed in OUTSIDE)
docker compose run --rm tools python scripts/atlas.py
docker compose run --rm tools python scripts/controls_catalog.py

# 4. map risks to controls (cached per batch in data/mapping-cache/; a changed catalog remaps every risk)
python3 -I scripts/map_controls.py

# 5. group the entries into canonical risks (cached per sub-domain in data/aggregate-cache/)
python3 -I scripts/aggregate_risks.py

# 6. update the technical control text (cached per batch in data/control-text-cache/;
#    a control that already has text keeps it)
python3 -I scripts/control_text.py

# 7. preview at http://localhost:8087
docker compose up -d web
```

Bump `DATA_VERSION` in `explore/shared.js` and the `?v=` query strings in `script.js` after changing data, and the `?v=` of a script or stylesheet in `index.html` and `table.html` after changing it. Browsers keep each versioned file for 30 days, so a number must never be reused: always go above the highest one in the git history, including commits that were later reverted.

## Deploying

Every push to `main` uploads the site to Bunny over FTP and then purges pull zone `2482605`. The purge needs the repository secret `BUNNY_API_KEY`, a scoped Bunny API key with the `PullZone.Purge` permission.

## License

The code is under the [MIT License](LICENSE). The controls, risks and mappings in `data/` are under [CC BY 4.0](data/LICENSE). `csv.csv` is the MIT AI Risk Repository's database and stays under its own CC BY 4.0 license, and `data/atlas.json` is MITRE ATLAS data under Apache 2.0.
