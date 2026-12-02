"""Map every coded risk in csv.csv to controls in data/controls.json with an LLM via opencode.

Runs on the host (opencode is a host CLI). Stdlib only:
    python3 -I scripts/map_controls.py [--model google/gemini-4-carbon] [--workers 6] [--batch 25]

Batch results are cached in data/mapping-cache/ so reruns only fill gaps.
Writes data/risk-controls.json: {"model", "generated", "mappings": {Ev_ID (or Ev_ID#n for repeats): [control ids, most relevant first]}}.
"""

import argparse
import concurrent.futures as cf
import csv
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE = os.path.join(ROOT, "data", "mapping-cache")

PROMPT = """You are an AI security and governance engineer. Map each AI risk below to the technical controls from the catalog that most directly prevent, detect or reduce it.

Rules:
- Use only control ids from the catalog. Never invent ids.
- Pick 2 to 5 controls per risk, most relevant first. The first one is the primary control.
- Prefer specific technical controls over generic governance ones when both apply. Use GOV, HUM or SOC controls when the risk is mainly organisational, societal or economic.
- Judge by the risk's mechanism, not keywords.
- Do not use any tools. Do not explain. Output a single JSON object and nothing else, mapping each risk id to its list of control ids.

CATALOG
{catalog}

RISKS
{risks}

Output format: {{"<risk id>": ["<control id>", ...], ...}}"""


def load_risks():
    with open(os.path.join(ROOT, "csv.csv"), encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    out = []
    seen = {}
    for r in rows:
        if r["Category level"] not in ("Risk Category", "Risk Sub-Category"):
            continue
        # The source reuses a few Ev_IDs; later occurrences get "#2", "#3" (mirrored in explore/shared.js and script.js).
        n = seen[r["Ev_ID"]] = seen.get(r["Ev_ID"], 0) + 1
        uid = r["Ev_ID"] if n == 1 else f'{r["Ev_ID"]}#{n}'
        name = r["Risk subcategory"] if r["Risk subcategory"] not in ("", "-") else r["Risk category"]
        parent = r["Risk category"] if name != r["Risk category"] else ""
        desc = re.sub(r"\s+", " ", r["Description"]).strip()[:600]
        out.append({
            "id": uid,
            "text": f'{uid} | {name}{" (in: " + parent + ")" if parent else ""} | {desc} | '
                    f'{r["Sub-domain"] or "uncoded"} | {r["Entity"]}, {r["Intent"]}, {r["Timing"]}',
        })
    return out


def load_catalog():
    with open(os.path.join(ROOT, "data", "controls.json"), encoding="utf-8") as f:
        cat = json.load(f)
    ids = {c["id"] for c in cat["controls"]}
    text = "\n".join(f'{c["id"]} {c["name"]}: {c["objective"]}' for c in cat["controls"])
    return ids, text


def extract_json(s):
    s = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", s)
    start, end = s.find("{"), s.rfind("}")
    if start < 0 or end < start:
        raise ValueError("no JSON object in output")
    return json.loads(s[start : end + 1])


def run_batch(model, catalog_text, valid_ids, batch, path, tries=3):
    prompt = PROMPT.format(catalog=catalog_text, risks="\n".join(r["text"] for r in batch))
    want = {r["id"] for r in batch}
    last_err = None
    for attempt in range(tries):
        with tempfile.TemporaryDirectory() as tmp:
            try:
                p = subprocess.run(["opencode", "run", "-m", model, prompt], cwd=tmp, capture_output=True, text=True, timeout=600)
                data = extract_json(p.stdout)
            except Exception as e:  # noqa: BLE001
                last_err = e
                continue
        got = {}
        for rid, ids in data.items():
            if rid in want and isinstance(ids, list):
                clean = [i for i in dict.fromkeys(ids) if i in valid_ids][:5]
                if clean:
                    got[rid] = clean
        missing = want - got.keys()
        if not missing or attempt == tries - 1:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(got, f)
            return len(got), len(missing)
        last_err = f"{len(missing)} missing"
    raise RuntimeError(f"{os.path.basename(path)}: {last_err}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="google/gemini-4-carbon")
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--batch", type=int, default=25)
    args = ap.parse_args()

    os.makedirs(CACHE, exist_ok=True)
    risks = load_risks()
    valid_ids, catalog_text = load_catalog()
    cat_hash = hashlib.sha1(catalog_text.encode()).hexdigest()[:8]
    batches = [risks[i : i + args.batch] for i in range(0, len(risks), args.batch)]

    jobs = []
    for b in batches:
        key = hashlib.sha1((cat_hash + args.model + "".join(r["text"] for r in b)).encode()).hexdigest()[:12]
        path = os.path.join(CACHE, f"{key}.json")
        if not os.path.exists(path):
            jobs.append((b, path))
    print(f"{len(risks)} risks, {len(batches)} batches, {len(jobs)} to run", flush=True)

    failed = 0
    with cf.ThreadPoolExecutor(args.workers) as ex:
        futs = {ex.submit(run_batch, args.model, catalog_text, valid_ids, b, p): p for b, p in jobs}
        for i, fut in enumerate(cf.as_completed(futs), 1):
            try:
                ok, missing = fut.result()
                print(f"[{i}/{len(jobs)}] {ok} mapped, {missing} missing", flush=True)
            except Exception as e:  # noqa: BLE001
                failed += 1
                print(f"[{i}/{len(jobs)}] FAILED {e}", flush=True)

    mappings = {}
    for b in batches:
        key = hashlib.sha1((cat_hash + args.model + "".join(r["text"] for r in b)).encode()).hexdigest()[:12]
        path = os.path.join(CACHE, f"{key}.json")
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                mappings.update(json.load(f))
    order = {r["id"]: i for i, r in enumerate(risks)}
    mappings = dict(sorted(mappings.items(), key=lambda kv: order.get(kv[0], 1e9)))
    out = {
        "model": args.model,
        "catalog": cat_hash,
        "generated": datetime.date.today().isoformat(),
        "mappings": mappings,
    }
    with open(os.path.join(ROOT, "data", "risk-controls.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=0, ensure_ascii=False)
    print(f"mapped {len(mappings)}/{len(risks)} risks; {failed} batches failed", flush=True)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
