// Data loading, colors, tooltip, drawer and page shell for the Navigator (index.html).

const DOMAIN_KEYS = ["1", "2", "3", "4", "5", "6", "7", "X"];
const DOMAINS = {
	1: "Discrimination & Toxicity",
	2: "Privacy & Security",
	3: "Misinformation",
	4: "Malicious Actors & Misuse",
	5: "Human-Computer Interaction",
	6: "Socioeconomic & Environmental",
	7: "AI System Safety & Failures",
	X: "Other",
};
const dColor = (k) => `var(--d${String(k).toLowerCase()})`;
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const trunc = (s, n) => (s.length > n ? s.slice(0, n - 1) + "…" : s);
const fmt = d3.format(",");
const pct = d3.format(".0%");

function causal(v) {
	return (v || "").replace(/^\d+\s*-\s*/, "").trim() || "Not coded";
}

// site root, from this script's own URL (it lives in /explore/)
const ROOT = new URL("../", document.currentScript.src).href;

const DATA_VERSION = "4.2-2";
let _cache;
function loadData() {
	_cache ??= Promise.all([
		d3.csv(`${ROOT}csv.csv?v=${DATA_VERSION}`),
		d3.json(`${ROOT}data/controls.json?v=${DATA_VERSION}`),
		d3.json(`${ROOT}data/risk-controls.json?v=${DATA_VERSION}`).catch(() => ({ mappings: {} })),
		d3.json(`${ROOT}data/control-text.json?v=${DATA_VERSION}`).catch(() => ({ texts: {} })),
		d3.json(`${ROOT}data/risks.json?v=${DATA_VERSION}`).catch(() => ({ risks: [] })),
		d3.json(`${ROOT}data/atlas.json?v=${DATA_VERSION}`).catch(() => ({ tactics: [], techniques: [], mitigations: {}, studies: {} })),
		d3.json(`${ROOT}data/tools.json?v=${DATA_VERSION}`).catch(() => ({ tools: [] })),
	]).then(([rows, catalog, mapping, ctext, agg, atlas, toolset]) => {
		const controlMap = new Map(catalog.controls.map((c) => [c.id, { ...c, own: c.techniques || [], risks: [], techniques: [], tools: [], text: ctext.controls?.[c.id] || "", spec: ctext.control_specs?.[c.id] || null }]));
		for (const t of toolset.tools) for (const id of t.controls) controlMap.get(id)?.tools.push(t);
		const papers = new Map();
		for (const r of rows) {
			if (r["Category level"] !== "Paper") continue;
			const y = r.QuickRef.match(/(?:19|20)\d{2}(?!\d)/);
			papers.set(r.Paper_ID, { id: r.Paper_ID, title: r.Title, ref: r.QuickRef, year: y ? +y[0] : null, risks: [] });
		}
		const subs = new Map();
		const risks = [];
		const seenIds = new Map();
		for (const r of rows) {
			const level = r["Category level"];
			if (level !== "Risk Category" && level !== "Risk Sub-Category") continue;
			// MIT's X.0 Other, X.1 Excluded and blank sub-domains all mean "no specific domain": one Other bucket
			const m = (r["Sub-domain"] || "").match(/^(\d)\.(\d+)\s*>\s*(.*)$/);
			const domain = m ? m[1] : "X";
			const sub = m ? `${m[1]}.${m[2]}` : "X";
			const subName = m ? m[3].trim() : "Other";
			if (!subs.has(sub)) subs.set(sub, { code: sub, name: subName, domain, risks: [] });
			const paper = papers.get(r.Paper_ID);
			const n = (seenIds.get(r.Ev_ID) || 0) + 1;
			seenIds.set(r.Ev_ID, n);
			const uid = n === 1 ? r.Ev_ID : `${r.Ev_ID}#${n}`;
			const risk = {
				id: uid,
				paper,
				catId: r.Ev_ID.split(".")[1],
				subId: r.Ev_ID.split(".")[2],
				level: level === "Risk Category" ? "Category" : "Sub-category",
				category: r["Risk category"],
				subcategory: r["Risk subcategory"],
				name: (r["Risk subcategory"] !== "-" && r["Risk subcategory"]) || r["Risk category"] || "Untitled",
				description: r.Description,
				entity: causal(r.Entity),
				intent: causal(r.Intent),
				timing: causal(r.Timing),
				domain,
				sub,
				controls: (mapping.mappings[uid] || []).map((id) => controlMap.get(id)).filter(Boolean),
				controlText: ctext.texts[uid]?.text || "",
			};
			risk.controls.forEach((c) => c.risks.push(risk));
			risk.family = risk.controls[0]?.family || "none";
			risk.subLabel = `${sub} ${subName}`;
			risks.push(risk);
			paper.risks.push(risk);
			subs.get(sub).risks.push(risk);
		}
		// canonical risks: groups of MIT entries, each with its controls ranked by how often and how early they are mapped
		const entryMap = new Map(risks.map((e) => [e.id, e]));
		for (const s of subs.values()) s.groups = [];
		for (const c of controlMap.values()) c.groups = [];
		const groups = agg.risks.map((g) => {
			const entries = g.members.map((u) => entryMap.get(u)).filter(Boolean);
			const sub = subs.get(g.sub);
			const grp = { id: g.id, name: g.name, description: g.description, sub: g.sub, domain: sub?.domain ?? "X", subLabel: sub ? `${sub.code === "X" ? "" : sub.code + " "}${sub.name}` : g.sub, entries, frameworks: g.frameworks || {} };
			const score = new Map();
			for (const e of entries) {
				e.group = grp;
				e.controls.forEach((c, i) => {
					const st = score.get(c) || { c, n: 0, prim: 0, w: 0 };
					st.n++;
					if (!i) st.prim++;
					st.w += 1 / (i + 1);
					score.set(c, st);
				});
			}
			grp.controlStats = [...score.values()].sort((a, b) => b.w - a.w);
			grp.controls = grp.controlStats.map((st) => st.c);
			for (const st of grp.controlStats) st.c.groups.push({ g: grp, n: st.n, prim: st.prim, w: st.w });
			sub?.groups.push(grp);
			return grp;
		});
		for (const c of controlMap.values()) c.groups.sort((a, b) => b.w - a.w);
		const groupMap = new Map(groups.map((g) => [g.id, g]));
		// ATLAS techniques: a control reaches a technique through the ATLAS mitigations it cites, or through the catalog's own links (c.own)
		// for techniques ATLAS lists no mitigation for; catalog.outside are techniques carried out on the attacker's own systems
		const techMap = new Map(atlas.techniques.map((t) => [t.id, { ...t, subs: [], mitigations: [], own: [], controls: [], outside: false }]));
		for (const tid of catalog.outside || []) if (techMap.has(tid)) techMap.get(tid).outside = true;
		for (const t of techMap.values()) if (t.parent) techMap.get(t.parent)?.subs.push(t);
		for (const [mid, m] of Object.entries(atlas.mitigations)) for (const tid of Object.keys(m.techniques)) techMap.get(tid)?.mitigations.push(mid);
		for (const c of controlMap.values()) {
			for (const tid of c.own) techMap.get(tid)?.own.push(c);
			const tids = new Set([...(c.refs.mitre_atlas || []).flatMap((mid) => Object.keys(atlas.mitigations[mid]?.techniques || {})), ...c.own]);
			c.techniques = [...tids].map((tid) => techMap.get(tid)).filter(Boolean).sort((a, b) => b.cases.length - a.cases.length || d3.ascending(a.id, b.id));
			for (const t of c.techniques) t.controls.push(c);
		}
		// every framework item, with the controls that cite it and the risks it names
		const fwItems = new Map();
		for (const fw of FW_ORDER) {
			const f = catalog.frameworks[fw];
			for (const id of new Set([...Object.keys(f.items || {}), ...Object.keys(f.links || {})])) {
				const name = f.items?.[id];
				fwItems.set(`${fw}/${id}`, { fw, id, name: name && name !== id ? name : "", url: f.links?.[id] || f.url, controls: [], groups: [] });
			}
		}
		for (const c of controlMap.values()) for (const [fw, ids] of Object.entries(c.refs)) for (const id of ids) fwItems.get(`${fw}/${id}`)?.controls.push(c);
		for (const g of groups) for (const [fw, ids] of Object.entries(g.frameworks)) for (const id of ids) fwItems.get(`${fw}/${id}`)?.groups.push(g);
		const subList = [...subs.values()].sort((a, b) => d3.ascending(a.domain === "X" ? 9 : +a.domain, b.domain === "X" ? 9 : +b.domain) || d3.ascending(+a.code.split(".")[1] || 0, +b.code.split(".")[1] || 0));
		const paperList = [...papers.values()].filter((p) => p.risks.length).sort((a, b) => d3.ascending(a.year, b.year) || d3.ascending(a.ref, b.ref));
		return { risks, entryMap, groups, groupMap, papers: paperList, subs: subList, subMap: subs, controls: [...controlMap.values()], controlMap, catalog, mapping, atlas, techniques: [...techMap.values()], techMap, fwItems };
	});
	return _cache;
}

// ---------- tooltip ----------
const tip = (() => {
	let el;
	const node = () => (el ??= Object.assign(document.body.appendChild(document.createElement("div")), { className: "tip" }));
	return {
		show(html, ev) {
			const t = node();
			t.innerHTML = html;
			t.classList.add("on");
			this.move(ev);
		},
		move(ev) {
			const t = node();
			const pad = 14;
			const { innerWidth: w, innerHeight: h } = window;
			const r = t.getBoundingClientRect();
			let x = ev.clientX + pad;
			let y = ev.clientY + pad;
			if (x + r.width > w - 8) x = ev.clientX - r.width - pad;
			if (y + r.height > h - 8) y = ev.clientY - r.height - pad;
			t.style.left = Math.max(8, x) + "px";
			t.style.top = Math.max(8, y) + "px";
		},
		hide() {
			el?.classList.remove("on");
		},
	};
})();

function tipRow(swatch, label, value) {
	const sw = swatch ? `<span class="sw" style="background:${swatch}"></span>` : "";
	return `<div class="row">${sw}<span>${esc(label)}</span>${value != null ? `<span class="v">${esc(value)}</span>` : ""}</div>`;
}

// ---------- drawer ----------
const drawer = (() => {
	let el, titleEl, listEl;
	function build() {
		el = document.createElement("aside");
		el.className = "drawer";
		el.setAttribute("aria-hidden", "true");
		el.innerHTML = `<header><h2></h2><button class="iconbtn" aria-label="Close">✕</button></header><div class="list"></div>`;
		document.body.appendChild(el);
		titleEl = el.querySelector("h2");
		listEl = el.querySelector(".list");
		el.querySelector("button").onclick = () => drawer.close();
		document.addEventListener("keydown", (e) => e.key === "Escape" && drawer.close());
	}
	return {
		open(title, risks, headerHtml = "") {
			if (!el) build();
			tip.hide();
			titleEl.innerHTML = `${esc(title)}<span class="count">${fmt(risks.length)}</span>`;
			listEl.innerHTML = headerHtml + risks
				.slice(0, 400)
				.map(
					(r) => `<article class="risk">
				<h3><span class="sw" style="background:${dColor(r.domain)}"></span><a href="${ROOT}#risk/${encodeURIComponent(r.id)}">${esc(r.name)}</a></h3>
				<div class="meta"><span>${esc(r.paper.ref)}</span><span>${esc(r.level)}</span><span>${esc(r.subLabel)}</span></div>
				${r.description ? `<p>${esc(r.description)}</p>` : ""}
				<div class="chips"><span class="chip">${esc(r.entity)}</span><span class="chip">${esc(r.intent)}</span><span class="chip">${esc(r.timing)}</span></div>
				${r.controlText ? `<details class="ctl-text"><summary>Technical control</summary>${formatControlText(r.controlText)}</details>` : ""}
				${r.controls.length ? `<div class="ctrls">${r.controls.map((c, i) => `<a class="ctrl${i ? "" : " primary"}" href="${ROOT}#control/${c.id}" title="${esc(c.objective)}"><b>${c.id}</b> ${esc(c.name)}</a>`).join("")}</div>` : ""}
			</article>`
				)
				.join("");
			listEl.scrollTop = 0;
			el.classList.add("open");
			el.setAttribute("aria-hidden", "false");
		},
		close() {
			el?.classList.remove("open");
			el?.setAttribute("aria-hidden", "true");
		},
	};
})();

// ---------- page shell ----------
function shell() {
	document.body.insertAdjacentHTML(
		"afterbegin",
		`<header class="top"><h1><a href="${ROOT}">AI Risk Repository</a></h1><nav><a href="${ROOT}#assessment">Assessment</a></nav></header>
		<div id="chart"><div class="loading">Loading…</div></div>`
	);
	document.body.insertAdjacentHTML(
		"beforeend",
		`<footer class="site-foot"><a href="${ROOT}#credits">Credits</a><a href="${ROOT}table.html">Table</a><a href="https://github.com/Frohrer/ai-risk-repo">Source</a><a href="https://airisk.mit.edu/">MIT AI Risk Repository</a></footer>`
	);
	return { chart: document.getElementById("chart") };
}

// ---------- controls ----------
const FW_LABEL = {
	owasp_llm_2026: "OWASP LLM 2026",
	owasp_llm_2025: "OWASP LLM 2025",
	owasp_agentic_2026: "OWASP Agentic 2026",
	owasp_ml_2023: "OWASP ML 2023",
	owasp_aix: "OWASP AI Exchange",
	mitre_atlas: "MITRE ATLAS",
	nist_ai_rmf: "NIST AI RMF",
	nist_ai_600_1: "NIST AI 600-1",
	iso_42001: "ISO/IEC 42001",
	eu_ai_act: "EU AI Act",
};
const FW_ORDER = Object.keys(FW_LABEL);

function fwItemLabel(catalog, fw, id) {
	const name = catalog.frameworks[fw]?.items?.[id];
	if (fw === "nist_ai_600_1") return name || id;
	if (fw === "owasp_aix") return id;
	return name && name !== id ? `${id} ${name}` : id;
}

// ---------- assessment ----------
// the visitor's own status and note per control, kept in this browser only
const STATUS = { implemented: "Implemented", partial: "Partial", missing: "Missing", na: "Not applicable" };
const ASSESS = (() => {
	const KEY = "airr-assessment";
	let data = {};
	try {
		data = JSON.parse(localStorage.getItem(KEY)) || {};
	} catch {}
	const save = () => {
		try {
			localStorage.setItem(KEY, JSON.stringify(data));
		} catch {}
	};
	return {
		status: (id) => data[id]?.status || "",
		note: (id) => data[id]?.note || "",
		any: () => Object.values(data).some((x) => x.status),
		set(id, patch) {
			const x = { ...data[id], ...patch };
			if (x.status || x.note) data[id] = x;
			else delete data[id];
			save();
		},
		// replaces everything; unknown controls and statuses are dropped
		load(controls, known) {
			data = {};
			for (const [id, x] of Object.entries(controls || {})) {
				if (!known.has(id) || !x || typeof x !== "object") continue;
				const status = Object.hasOwn(STATUS, x.status) ? x.status : "";
				const note = typeof x.note === "string" ? x.note.slice(0, 2000) : "";
				if (status || note) data[id] = { status, note };
			}
			save();
		},
		all: () => data,
	};
})();

// ---------- clipboard ----------
async function copyText(text) {
	try {
		await navigator.clipboard.writeText(text);
		return true;
	} catch {
		const ta = Object.assign(document.createElement("textarea"), { value: text });
		ta.style.cssText = "position:fixed;opacity:0";
		document.body.appendChild(ta);
		ta.select();
		const ok = document.execCommand("copy");
		ta.remove();
		return ok;
	}
}
