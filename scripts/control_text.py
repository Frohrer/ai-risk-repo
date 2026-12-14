"""Write a technical-control paragraph for every coded risk in csv.csv.

Risks that existed in the 2024 data keep the "Technical Control" text written then (recovered from git).
The rest are written by an LLM via opencode, in the same style, using the risk and its mapped catalog controls.

Runs on the host (opencode is a host CLI). Stdlib only:
    python3 -I scripts/control_text.py [--model google/gemini-4-carbon] [--workers 6] [--batch 15]

Generated batches are cached in data/control-text-cache/ so reruns only fill gaps.
Each catalog control in data/controls.json also gets an implementation paragraph, written the same way.
A risk or control that already has a paragraph in data/control-text.json keeps it (a control also keeps its
display fields); delete its entries there to have it rewritten. "model" is the model that wrote the risk
paragraphs, and "control_models" records which model wrote each control's paragraph.

Each control paragraph is then split into display fields (summary, owners, steps, targets, testing, evidence)
using only what the paragraph says.

Writes data/control-text.json: {"model", "generated", "texts": {uid: {"text", "source": "2024" | "llm"}},
"controls": {id: text}, "control_specs": {id: {summary, owners, steps, targets, testing, evidence}},
"control_models": {id: model}}.
"""

import argparse
import concurrent.futures as cf
import csv
import datetime
import hashlib
import io
import json
import os
import re
import subprocess
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE = os.path.join(ROOT, "data", "control-text-cache")
OLD_COMMIT = "5aedd8e"  # last commit whose csv.csv carried the 2024 "Technical Control" column

PROMPT = """You are an AI security and governance engineer writing control requirements for an AI risk register.

For each risk below, write one technical control: a single paragraph of 70 to 120 words that a security or ML platform team could implement and audit.

Style rules:
- Match the style of the examples: normative ("shall", "must"), concrete mechanisms, owners, frequencies, thresholds, logging and review.
- Address the risk's actual mechanism. Draw on the listed catalog controls where they fit, but write prose, not ids.
- Plain text only. No headings, bullets, markdown, quotes or ids. Do not restate the risk name.
- Do not use any tools. Output a single JSON object and nothing else, mapping each risk id to its paragraph.

EXAMPLES
{examples}

RISKS
{risks}

Output format: {{"<risk id>": "<paragraph>", ...}}"""

CONTROL_PROMPT = """You are an AI security and governance engineer writing an implementation standard for a catalog of AI technical controls.

For each control below, write one paragraph of 100 to 150 words describing how to implement it so a security or ML platform team could build and audit it.

Style rules:
- Match the style of the examples: normative ("shall", "must"), concrete mechanisms, owners, frequencies, thresholds, logging and review.
- Cover what is built, where it sits in the AI lifecycle, how it is tested, and what evidence shows it works. Use the example risks only to make it concrete.
- Plain text only. No headings, bullets, markdown, quotes or ids. Do not restate the control name.
- Do not use any tools. Output a single JSON object and nothing else, mapping each control id to its paragraph.

EXAMPLES
{examples}

CONTROLS
{controls}

Output format: {{"<control id>": "<paragraph>", ...}}"""

SPEC_PROMPT = """Restructure each control requirement below into display fields for a control page. Use only what the paragraph says: do not add, drop or soften requirements, owners, numbers or evidence.

Fields:
- "summary": one sentence of at most 24 words saying what is built and what it prevents.
- "owners": the teams or roles named as responsible, as short noun phrases in sentence case.
- "steps": 3 to 5 implementation steps in order, each {{"title": 2 to 5 words in sentence case, "text": one sentence}}. Put thresholds and numbers in "targets" instead of repeating them here.
- "targets": every measurable value in the paragraph, each {{"value": the figure written compactly with digits and units, like "50 ms", "< 1%", "≥ 98%", "0.85", "5 in 24 h", "10%", "10 business days", "weekly", "label": what it measures, at most 6 words, in sentence case}}. Empty list if there are none.
- "testing": {{"cadence": when it is tested, at most 6 words, "text": one sentence on how it is tested}}.
- "evidence": the records kept as audit evidence, each a short noun phrase in sentence case.

Plain text in every field: no markdown, no trailing periods on labels and titles. Do not use any tools. Output a single JSON object and nothing else, mapping each control id to its object.

CONTROLS
{controls}

Output format: {{"<control id>": {{"summary": "...", "owners": [...], "steps": [...], "targets": [...], "testing": {{...}}, "evidence": [...]}}, ...}}"""


def clean_text(v):
    v = re.sub(r"\s+", " ", v).strip() if isinstance(v, str) else None
    return v if v and len(v.split()) >= 30 else None


def clean_spec(v):
    """Keep a spec only when every field has the expected shape."""
    try:
        s = lambda x: re.sub(r"\s+", " ", str(x)).strip()
        out = {
            "summary": s(v["summary"]),
            "owners": [s(o) for o in v["owners"] if s(o)],
            "steps": [{"title": s(x["title"]).rstrip("."), "text": s(x["text"])} for x in v["steps"]],
            "targets": [{"value": s(x["value"]), "label": s(x["label"]).rstrip(".")} for x in v.get("targets", [])],
            "testing": {"cadence": s(v["testing"]["cadence"]).rstrip("."), "text": s(v["testing"]["text"])},
            "evidence": [s(e).rstrip(".") for e in v["evidence"] if s(e)],
        }
    except (KeyError, TypeError):
        return None
    return out if out["summary"] and out["owners"] and 2 <= len(out["steps"]) <= 6 and out["evidence"] else None


norm = lambda s: re.sub(r"\W+", " ", (s or "").lower()).strip()


def uid_rows(rows):
    seen = {}
    for r in rows:
        if r["Category level"] not in ("Risk Category", "Risk Sub-Category"):
            continue
        n = seen[r["Ev_ID"]] = seen.get(r["Ev_ID"], 0) + 1
        yield (r["Ev_ID"] if n == 1 else f'{r["Ev_ID"]}#{n}'), r


def key(r):
    return norm(r["QuickRef"]), norm(r["Risk category"]), norm(r["Risk subcategory"])


def old_texts():
    raw = subprocess.run(["git", "show", f"{OLD_COMMIT}:csv.csv"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    out = {}
    for r in csv.DictReader(io.StringIO(raw)):
        t = (r.get("Technical Control") or "").strip()
        if t and r["Category level"] in ("Risk Category", "Risk Sub-Category"):
            out.setdefault(key(r), re.sub(r"\s+", " ", t))
    return out


def extract_json(s):
    s = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", s)
    start, end = s.find("{"), s.rfind("}")
    if start < 0 or end < start:
        raise ValueError("no JSON object in output")
    return json.loads(s[start : end + 1])


def run_batch(model, prompt, want, path, tries=3, accept=clean_text):
    last = None
    for attempt in range(tries):
        with tempfile.TemporaryDirectory() as tmp:
            try:
                p = subprocess.run(["opencode", "run", "-m", model, prompt], cwd=tmp, capture_output=True, text=True, timeout=900)
                data = extract_json(p.stdout)
            except Exception as e:  # noqa: BLE001
                last = e
                continue
        got = {k: c for k, v in data.items() if k in want and (c := accept(v)) is not None}
        missing = want - got.keys()
        if not missing or attempt == tries - 1:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(got, f, ensure_ascii=False)
            return len(got), len(missing)
        last = f"{len(missing)} missing"
    raise RuntimeError(f"{os.path.basename(path)}: {last}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="google/gemini-4-carbon")
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--batch", type=int, default=15)
    args = ap.parse_args()
    os.makedirs(CACHE, exist_ok=True)

    with open(os.path.join(ROOT, "csv.csv"), encoding="utf-8") as f:
        risks = list(uid_rows(csv.DictReader(f)))
    with open(os.path.join(ROOT, "data", "controls.json"), encoding="utf-8") as f:
        ctl = {c["id"]: c for c in json.load(f)["controls"]}
    with open(os.path.join(ROOT, "data", "risk-controls.json"), encoding="utf-8") as f:
        mapping = json.load(f)["mappings"]
    out_path = os.path.join(ROOT, "data", "control-text.json")
    prev = {}
    if os.path.exists(out_path):
        with open(out_path, encoding="utf-8") as f:
            prev = json.load(f)
    kept = {c: t for c, t in prev.get("controls", {}).items() if c in ctl}
    kept_specs = {c: v for c, v in prev.get("control_specs", {}).items() if c in kept}
    models = {c: prev.get("control_models", {}).get(c, prev.get("model", args.model)) for c in kept}

    old = old_texts()
    texts = {}
    todo = []
    kept_texts = prev.get("texts", {})
    for uid, r in risks:
        t = old.get(key(r))
        if t:
            texts[uid] = {"text": t, "source": "2024"}
        elif uid in kept_texts:
            texts[uid] = kept_texts[uid]
        else:
            todo.append((uid, r))
    restored = [v["text"] for v in texts.values() if v["source"] == "2024"]
    print(f"{len(risks)} risks, {len(restored)} restored from 2024, {len(texts) - len(restored)} kept, {len(todo)} to write", flush=True)

    examples = "\n\n".join(restored[100:400:100])
    def line(uid, r):
        name = r["Risk subcategory"] if r["Risk subcategory"] not in ("", "-") else r["Risk category"]
        desc = re.sub(r"\s+", " ", r["Description"]).strip()[:600]
        cs = "; ".join(f'{c} {ctl[c]["name"]}' for c in mapping.get(uid, []) if c in ctl)
        return f"{uid} | {name} | {desc} | catalog controls: {cs or 'none'}"

    jobs, paths = [], []
    for i in range(0, len(todo), args.batch):
        b = todo[i : i + args.batch]
        body = "\n".join(line(u, r) for u, r in b)
        prompt = PROMPT.format(examples=examples, risks=body)
        h = hashlib.sha1((args.model + prompt).encode()).hexdigest()[:12]
        path = os.path.join(CACHE, f"{h}.json")
        paths.append(path)
        if not os.path.exists(path):
            jobs.append((prompt, {u for u, _ in b}, path))
    # catalog controls, 12 per batch
    uid_name = {u: (r["Risk subcategory"] if r["Risk subcategory"] not in ("", "-") else r["Risk category"]) for u, r in risks}
    def cline(c):
        mapped = [(u, ids) for u, ids in mapping.items() if c["id"] in ids and u in uid_name]
        prim = [uid_name[u] for u, ids in mapped if ids[0] == c["id"]][:5] or [uid_name[u] for u, _ in mapped][:5]
        return f'{c["id"]} | {c["name"]} | {c["objective"]} | {c["type"]}, {", ".join(c["lifecycle"])} | example risks: {"; ".join(prim) or "none"}'
    cids = list(ctl)
    new = [c for c in cids if c not in kept]
    cpaths = []
    for i in range(0, len(new), 12):
        b = new[i : i + 12]
        prompt = CONTROL_PROMPT.format(examples=examples, controls="\n".join(cline(ctl[c]) for c in b))
        h = hashlib.sha1((args.model + prompt).encode()).hexdigest()[:12]
        path = os.path.join(CACHE, f"c-{h}.json")
        cpaths.append(path)
        if not os.path.exists(path):
            jobs.append((prompt, set(b), path))
    print(f"{len(paths) + len(cpaths)} batches, {len(jobs)} to run", flush=True)

    failed = 0
    with cf.ThreadPoolExecutor(args.workers) as ex:
        futs = [ex.submit(run_batch, args.model, p, w, path) for p, w, path in jobs]
        for i, fut in enumerate(cf.as_completed(futs), 1):
            try:
                ok, miss = fut.result()
                print(f"[{i}/{len(jobs)}] {ok} written, {miss} missing", flush=True)
            except Exception as e:  # noqa: BLE001
                failed += 1
                print(f"[{i}/{len(jobs)}] FAILED {e}", flush=True)

    for path in paths:
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                for uid, t in json.load(f).items():
                    texts.setdefault(uid, {"text": t, "source": "llm"})
    ctexts = dict(kept)
    for path in cpaths:
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                ctexts.update(json.load(f))
    models.update({c: args.model for c in ctexts if c not in kept})
    # split each control paragraph into display fields, 8 controls per batch
    spec_jobs, spaths = [], []
    unsplit = [c for c in cids if c in ctexts and c not in kept_specs]
    for i in range(0, len(unsplit), 8):
        b = unsplit[i : i + 8]
        prompt = SPEC_PROMPT.format(controls="\n\n".join(f"{c} | {ctl[c]['name']} | {ctexts[c]}" for c in b))
        h = hashlib.sha1((args.model + prompt).encode()).hexdigest()[:12]
        path = os.path.join(CACHE, f"s-{h}.json")
        spaths.append(path)
        if not os.path.exists(path):
            spec_jobs.append((prompt, set(b), path))
    print(f"{len(spaths)} spec batches, {len(spec_jobs)} to run", flush=True)
    with cf.ThreadPoolExecutor(args.workers) as ex:
        futs = [ex.submit(run_batch, args.model, p, w, path, 3, clean_spec) for p, w, path in spec_jobs]
        for i, fut in enumerate(cf.as_completed(futs), 1):
            try:
                ok, miss = fut.result()
                print(f"[spec {i}/{len(spec_jobs)}] {ok} written, {miss} missing", flush=True)
            except Exception as e:  # noqa: BLE001
                failed += 1
                print(f"[spec {i}/{len(spec_jobs)}] FAILED {e}", flush=True)
    specs = dict(kept_specs)
    for path in spaths:
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                specs.update(json.load(f))

    order = {u: i for i, (u, _) in enumerate(risks)}
    out = {
        "model": args.model if todo else prev.get("model", args.model),
        "generated": datetime.date.today().isoformat(),
        "texts": dict(sorted(texts.items(), key=lambda kv: order.get(kv[0], 1e9))),
        "controls": {c: ctexts[c] for c in cids if c in ctexts},
        "control_specs": {c: specs[c] for c in cids if c in specs},
        "control_models": {c: models[c] for c in cids if c in ctexts},
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=0, ensure_ascii=False)
    print(f"{len(texts)}/{len(risks)} risks, {len(out['controls'])}/{len(cids)} controls and {len(out['control_specs'])} specs; {failed} batches failed", flush=True)
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()
