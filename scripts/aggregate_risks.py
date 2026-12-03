"""Group the MIT risk entries into canonical risks and record which frameworks name each one.

1. Within each sub-domain, an LLM groups the entries (Risk Category / Risk Sub-Category rows of csv.csv)
   into canonical risks: one distinct hazard each, with a short name and a one-sentence description.
   Every entry lands in exactly one risk.
2. The risk lists in the framework catalog (OWASP LLM 2026/2025, OWASP Agentic 2026, OWASP ML 2023,
   NIST AI 600-1) are matched to the canonical risks they name.

Runs on the host (opencode is a host CLI). Stdlib only:
    python3 -I scripts/aggregate_risks.py [--model google/gemini-4-carbon] [--workers 6]

Batch results are cached in data/aggregate-cache/ so reruns only fill gaps.
Writes data/risks.json: {"model", "generated", "risks": [{"id", "name", "description", "sub", "members": [entry uid],
"frameworks": {fw: [item id]}}]}. Risk ids are "<sub-domain>.<n>", like "2.2.3".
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
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE = os.path.join(ROOT, "data", "aggregate-cache")
RISK_FRAMEWORKS = ["owasp_llm_2026", "owasp_llm_2025", "owasp_agentic_2026", "owasp_ml_2023", "nist_ai_600_1"]

GROUP_PROMPT = """You are building a canonical taxonomy of AI risks. Below are risk entries that different papers filed under one sub-domain: "{sub}".

Group them into canonical risks. A canonical risk is one distinct hazard or failure mechanism that several papers describe in their own words. Entries that describe the same mechanism belong together even when their wording differs; entries that only share a theme but work differently belong apart.

Rules:
- Make between {lo} and {hi} groups.
- Every entry id appears in exactly one group. Do not drop or invent ids.
- "name": a short noun phrase in sentence case, at most 6 words, the way a practitioner would say it (like "Prompt injection" or "Training data memorisation").
- "description": one plain sentence of at most 30 words saying how the risk happens and who it harms.
- Do not use any tools. Output a single JSON object and nothing else.

ENTRIES (id | name | description)
{entries}

Output format: {{"risks": [{{"name": "...", "description": "...", "members": ["<entry id>", ...]}}, ...]}}"""

MATCH_PROMPT = """Match the items of one framework's risk list to a canonical AI risk taxonomy.

For each framework item, list the ids of the canonical risks it names: the specific risks a reader of that item would recognise as the same thing. For example an item about prompt injection maps to the canonical prompt injection risk, not to a broad security bucket.

Rules:
- Use 1 to 4 ids, the most specific first. Ids have three parts, like "2.2.6"; never answer with a two-part sub-domain code like "2.2".
- Prefer risks whose own name or description matches the item.
- Do not use any tools. Output a single JSON object and nothing else, mapping each item key to its list of risk ids.

CANONICAL RISKS (id | name | description)
{risks}

FRAMEWORK: {framework}
ITEMS (key | name)
{items}

Output format: {{"<item key>": ["<risk id>", ...], ...}}"""


def entries():
    seen = {}
    out = []
    with open(os.path.join(ROOT, "csv.csv"), encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r["Category level"] not in ("Risk Category", "Risk Sub-Category"):
                continue
            n = seen[r["Ev_ID"]] = seen.get(r["Ev_ID"], 0) + 1
            uid = r["Ev_ID"] if n == 1 else f'{r["Ev_ID"]}#{n}'
            m = re.match(r"^(\d)\.(\d+)\s*>\s*(.*)$", r["Sub-domain"] or "")
            name = r["Risk subcategory"] if r["Risk subcategory"] not in ("", "-") else r["Risk category"]
            out.append(
                {
                    "uid": uid,
                    "sub": f"{m.group(1)}.{m.group(2)}" if m else "X",
                    "subName": m.group(3).strip() if m else "Other",
                    "name": re.sub(r"\s+", " ", name or "Untitled").strip(),
                    "desc": re.sub(r"\s+", " ", r["Description"] or "").strip()[:280],
                }
            )
    return out


def call(model, prompt, timeout=900):
    with tempfile.TemporaryDirectory() as tmp:
        p = subprocess.run(["opencode", "run", "--standalone", "-m", model, prompt], cwd=tmp, capture_output=True, text=True, timeout=timeout)
    s = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", p.stdout)
    a, b = s.find("{"), s.rfind("}")
    if a < 0 or b < a:
        raise ValueError("no JSON object in output")
    return json.loads(s[a : b + 1])


def cached(path, fn):
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    data = fn()
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    return data


def group_sub(model, sub, subName, rows, tries=4):
    n = len(rows)
    lo, hi = max(1, round(n / 14)), max(1, min(20 if sub == "X" else 16, round(n / 7)))
    want = {r["uid"] for r in rows}
    prompt = GROUP_PROMPT.format(sub=f"{sub} {subName}", lo=lo, hi=hi, entries="\n".join(f'{r["uid"]} | {r["name"]} | {r["desc"]}' for r in rows))
    last = None
    for _ in range(tries):
        try:
            data = call(model, prompt)
        except Exception as e:  # noqa: BLE001
            last = e
            continue
        groups, used = [], set()
        for g in data.get("risks", []):
            members = [m for m in dict.fromkeys(g.get("members", [])) if m in want and m not in used]
            name, desc = str(g.get("name", "")).strip(), str(g.get("description", "")).strip()
            if members and name:
                used.update(members)
                groups.append({"name": name.rstrip("."), "description": desc, "members": members})
        missing = want - used
        if not missing:
            return groups
        last = f"{len(missing)} entries unassigned"
    raise RuntimeError(f"{sub}: {last}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="google/gemini-4-carbon")
    ap.add_argument("--workers", type=int, default=6)
    args = ap.parse_args()
    os.makedirs(CACHE, exist_ok=True)

    rows = entries()
    subs = {}
    for r in rows:
        subs.setdefault(r["sub"], []).append(r)
    order = sorted(subs, key=lambda s: (s == "X", [int(x) for x in s.split(".")] if s != "X" else [99]))
    print(f"{len(rows)} entries in {len(subs)} sub-domains", flush=True)

    def job(sub):
        rs = subs[sub]
        key = hashlib.sha1((args.model + GROUP_PROMPT + json.dumps(rs, sort_keys=True)).encode()).hexdigest()[:12]
        return sub, cached(os.path.join(CACHE, f"g-{key}.json"), lambda: group_sub(args.model, sub, rs[0]["subName"], rs))

    grouped, failed = {}, 0
    with cf.ThreadPoolExecutor(args.workers) as ex:
        for fut in cf.as_completed([ex.submit(job, s) for s in order]):
            try:
                sub, groups = fut.result()
                grouped[sub] = groups
                print(f"{sub}: {len(subs[sub])} entries -> {len(groups)} risks", flush=True)
            except Exception as e:  # noqa: BLE001
                failed += 1
                print(f"FAILED {e}", flush=True)

    risks = []
    for sub in order:
        for i, g in enumerate(grouped.get(sub, []), 1):
            risks.append({"id": f"{sub}.{i}", "sub": sub, **g, "frameworks": {}})
    print(f"{len(risks)} canonical risks", flush=True)

    # framework risk lists -> canonical risks
    with open(os.path.join(ROOT, "data", "controls.json"), encoding="utf-8") as f:
        catalog = json.load(f)
    items = [(f"{fw}|{iid}", fw, name) for fw in RISK_FRAMEWORKS for iid, name in catalog["frameworks"][fw]["items"].items()]
    valid = {r["id"] for r in risks}
    # catch-all groups (Other, and domain-level x.0 entries) attract every match, so only specific risks are candidates
    specific = [r for r in risks if r["sub"] != "X" and not r["sub"].endswith(".0")]
    valid = {r["id"] for r in specific}
    risk_lines = "\n".join(f'{r["id"]} | {r["name"]} | {r["description"]}' for r in specific)

    def match_fw(fw):
        its = [(k, n) for k, f, n in items if f == fw]
        prompt = MATCH_PROMPT.format(risks=risk_lines, framework=catalog["frameworks"][fw]["name"], items="\n".join(f'{k} | {k.split("|")[1]} {n}' for k, n in its))
        key = hashlib.sha1((args.model + prompt).encode()).hexdigest()[:12]

        def run():
            last = None
            for _ in range(3):
                try:
                    data = call(args.model, prompt)
                except Exception as e:  # noqa: BLE001
                    last = e
                    continue
                # accept keys with or without the "<framework>|" prefix
                keys = {k for k, _ in its}
                norm = lambda k: k if k in keys else f"{fw}|{k.split('|')[-1].strip()}"
                out = {norm(k): [i for i in dict.fromkeys(v) if i in valid][:4] for k, v in data.items() if isinstance(v, list)}
                missing = [k for k, _ in its if not out.get(k)]
                if len(missing) <= len(its) // 5:
                    return out
                last = f"{len(missing)} items unmatched"
            raise RuntimeError(f"{fw}: {last}")

        return cached(os.path.join(CACHE, f"m-{key}.json"), run)

    matches = {}
    with cf.ThreadPoolExecutor(2) as ex:
        for fut in cf.as_completed([ex.submit(match_fw, fw) for fw in RISK_FRAMEWORKS]):
            try:
                matches.update(fut.result())
            except Exception as e:  # noqa: BLE001
                failed += 1
                print(f"FAILED {e}", flush=True)
    by_id = {r["id"]: r for r in risks}
    for k, ids in matches.items():
        fw, iid = k.split("|", 1)
        for rid in ids:
            if rid in by_id:
                by_id[rid]["frameworks"].setdefault(fw, []).append(iid)
    named = sum(1 for k, *_ in items if matches.get(k))
    print(f"{named}/{len(items)} framework items matched to risks", flush=True)

    out = {"model": args.model, "generated": datetime.date.today().isoformat(), "risks": risks}
    with open(os.path.join(ROOT, "data", "risks.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=0, ensure_ascii=False)
    print(f"wrote {len(risks)} risks; {failed} steps failed", flush=True)
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()
