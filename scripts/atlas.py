"""MITRE ATLAS tactics, techniques, case studies and what each mitigation addresses, for the Attacks pages.

Reads data/raw/atlas.yaml, a release from https://github.com/mitre-atlas/atlas-data (dist/v6/, Apache 2.0),
and writes data/atlas.json. Run this before controls_catalog.py, which takes the mitigation names from it.

Usage: docker compose run --rm tools python scripts/atlas.py
"""

import json
import re
from collections import defaultdict

import yaml


def plain(text):
    """First paragraph of an ATLAS description, without its markdown links and reference marks."""
    para = (text or "").strip().split("\n\n")[0]
    para = re.sub(r"\[\[[^\]]*\]\]", "", para)
    para = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", para)
    return " ".join(para.split())


def build(d):
    rel = defaultdict(lambda: defaultdict(list))
    for source, by_type in d["relationships"].items():
        for kind, links in by_type.items():
            rel[kind][source] += links

    order = {x["target"]: x["position"] for x in rel["sequences"]["ATLAS-matrix"]}
    tactics = [{"id": t, "name": d["tactics"][t]["name"]} for t in sorted(d["tactics"], key=lambda t: order.get(t, 99))]

    # a case study counts for the technique it employs and for that technique's parent
    cases = defaultdict(set)
    for study, links in rel["employs"].items():
        for x in links:
            cases[x["target"]].add(study)
            cases[x["target"].rsplit(".", 1)[0] if x["target"].count(".") == 2 else x["target"]].add(study)

    techniques = []
    for tid, t in sorted(d["techniques"].items()):
        parent = next((x["target"] for x in rel["specializes"].get(tid, [])), None)
        own = [x["target"] for x in rel["achieves"].get(tid, [])]
        inherited = [x["target"] for x in rel["achieves"].get(parent, [])] if parent else []
        techniques.append({
            "id": tid,
            "name": t["name"],
            "tactics": sorted(own or inherited, key=lambda x: order.get(x, 99)),
            **({"parent": parent} if parent else {}),
            "maturity": t.get("maturity", ""),
            "cases": sorted(cases[tid]),
            "description": plain(t.get("description")),
        })

    # per mitigation, each technique it addresses with ATLAS's note on how
    mitigations = {
        mid: {"name": m["name"], "techniques": {x["target"]: plain(x.get("description")) for x in sorted(rel["mitigates"].get(mid, []), key=lambda x: x["target"])}}
        for mid, m in sorted(d["mitigations"].items())
    }
    used = {c for t in techniques for c in t["cases"]}
    studies = {sid: s["name"] for sid, s in sorted(d["case-studies"].items()) if sid in used}
    return {"version": d["collection"]["version"], "tactics": tactics, "techniques": techniques, "mitigations": mitigations, "studies": studies}


if __name__ == "__main__":
    with open("data/raw/atlas.yaml", encoding="utf-8") as f:
        data = build(yaml.safe_load(f))
    with open("data/atlas.json", "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1, ensure_ascii=False)
    print(f"wrote ATLAS {data['version']}: {len(data['techniques'])} techniques, {len(data['mitigations'])} mitigations, {len(data['studies'])} case studies")
