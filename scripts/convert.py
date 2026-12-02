"""Convert the MIT AI Risk Repository workbook into csv.csv for the site.

Usage (from repo root):
    docker compose run --rm tools python scripts/convert.py data/raw/mit-ai-risk.xlsx
"""

import csv
import sys

import openpyxl

COLUMNS = [
    "Title", "QuickRef", "Ev_ID", "Paper_ID", "Cat_ID", "SubCat_ID", "AddEv_ID",
    "Category level", "Risk category", "Risk subcategory", "Description",
    "Additional ev.", "P.Def", "p.AddEv", "Entity", "Intent", "Timing", "Domain", "Sub-domain",
]


def clean(v):
    if v is None:
        return ""
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v).strip()


def main(path, out="csv.csv"):
    wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
    sheet = next(ws for ws in wb.worksheets if ws.title.startswith("AI Risk Database v"))
    rows = sheet.iter_rows(values_only=True)
    header = None
    for r in rows:
        if r and r[0] == "Title" and "Ev_ID" in r:
            header = list(r)
            break
    if header is None:
        sys.exit("header row not found")
    idx = [header.index(c) for c in COLUMNS]

    recs = []
    for r in rows:
        if not r or not any(r):
            continue
        rec = [clean(r[i]) if i < len(r) else "" for i in idx]
        if rec[0] or rec[2]:
            recs.append(rec)

    # Some paper rows lack Paper_ID/Ev_ID in the export (uncached formulas): fill them from the paper's risk rows.
    pid_by_ref = {}
    for rec in recs:
        if rec[7] != "Paper" and rec[3]:
            pid_by_ref.setdefault(rec[1], rec[3])
    for rec in recs:
        if not rec[3] and rec[1] in pid_by_ref:
            rec[3] = pid_by_ref[rec[1]]
            if rec[7] == "Paper":
                rec[2] = rec[2] or f"{int(rec[3]):02d}.00.00"

    written = 0
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(COLUMNS)
        for rec in recs:
            w.writerow(rec)
            written += 1
    print(f"{sheet.title}: wrote {written} rows to {out}")


if __name__ == "__main__":
    main(*sys.argv[1:])
