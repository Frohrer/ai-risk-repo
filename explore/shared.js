// Shared data loading, colors, tooltip, drawer and page shell for the /explore prototypes.

const VIEWS = [
	["navigator", "Navigator"],
	["flow", "Causal flow"],
	["sunburst", "Taxonomy sunburst"],
	["packing", "Source packing"],
	["heatmap", "Cause heatmap"],
	["coverage", "Source coverage"],
	["chord", "Co-occurrence"],
	["network", "Source network"],
	["timeline", "By year"],
	["units", "Every risk"],
	["chains", "Risk chains"],
	["controls", "Controls"],
	["exposure", "Exposure"],
	["pairs", "Control pairs"],
];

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
const ENTITY = ["Human", "AI", "Other", "Not coded"];
const INTENT = ["Intentional", "Unintentional", "Other", "Not coded"];
const TIMING = ["Pre-deployment", "Post-deployment", "Other", "Not coded"];
const CAUSAL = { entity: ENTITY, intent: INTENT, timing: TIMING };
const CAUSAL_LABEL = { entity: "Entity", intent: "Intent", timing: "Timing" };

const dColor = (k) => `var(--d${String(k).toLowerCase()})`;
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const trunc = (s, n) => (s.length > n ? s.slice(0, n - 1) + "…" : s);
const fmt = d3.format(",");
const pct = d3.format(".0%");

function causal(v) {
	return (v || "").replace(/^\d+\s*-\s*/, "").trim() || "Not coded";
}

const DATA_VERSION = "4.0-4";
let _cache;
function loadData() {
	_cache ??= Promise.all([
		d3.csv(`../csv.csv?v=${DATA_VERSION}`),
		d3.json(`../data/controls.json?v=${DATA_VERSION}`),
		d3.json(`../data/risk-controls.json?v=${DATA_VERSION}`).catch(() => ({ mappings: {} })),
		d3.json(`../data/control-text.json?v=${DATA_VERSION}`).catch(() => ({ texts: {} })),
	]).then(([rows, catalog, mapping, ctext]) => {
		const controlMap = new Map(catalog.controls.map((c) => [c.id, { ...c, risks: [], text: ctext.controls?.[c.id] || "" }]));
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
		const subList = [...subs.values()].sort((a, b) => d3.ascending(a.domain === "X" ? 9 : +a.domain, b.domain === "X" ? 9 : +b.domain) || d3.ascending(+a.code.split(".")[1] || 0, +b.code.split(".")[1] || 0));
		const paperList = [...papers.values()].filter((p) => p.risks.length).sort((a, b) => d3.ascending(a.year, b.year) || d3.ascending(a.ref, b.ref));
		return { risks, papers: paperList, subs: subList, subMap: subs, controls: [...controlMap.values()], controlMap, catalog, mapping };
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

// attach hover tooltip to a d3 selection; html(d) returns markup
function hover(sel, html) {
	sel.on("pointerenter.tip", (ev, d) => tip.show(html(d), ev))
		.on("pointermove.tip", (ev) => tip.move(ev))
		.on("pointerleave.tip", () => tip.hide());
	return sel;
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
				<h3><span class="sw" style="background:${dColor(r.domain)}"></span><a href="navigator.html#risk/${encodeURIComponent(r.id)}">${esc(r.name)}</a></h3>
				<div class="meta"><span>${esc(r.paper.ref)}</span><span>${esc(r.level)}</span><span>${esc(r.subLabel)}</span></div>
				${r.description ? `<p>${esc(r.description)}</p>` : ""}
				<div class="chips"><span class="chip">${esc(r.entity)}</span><span class="chip">${esc(r.intent)}</span><span class="chip">${esc(r.timing)}</span></div>
				${r.controlText ? `<details class="ctl-text"><summary>Technical control</summary>${formatControlText(r.controlText)}</details>` : ""}
				${r.controls.length ? `<div class="ctrls">${r.controls.map((c, i) => `<a class="ctrl${i ? "" : " primary"}" href="navigator.html#control/${c.id}" title="${esc(c.objective)}"><b>${c.id}</b> ${esc(c.name)}</a>`).join("")}</div>` : ""}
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
// standalone pages (the released Navigator and Credits) link home to the site and get a footer,
// without the prev/next arrows that cycle through the experimental views.
function shell(viewId, { standalone = false, title: forced } = {}) {
	const i = VIEWS.findIndex((v) => v[0] === viewId);
	const title = forced || VIEWS[i][1];
	const prev = VIEWS[(i + VIEWS.length - 1) % VIEWS.length];
	const next = VIEWS[(i + 1) % VIEWS.length];
	document.title = `${title} | AI Risk Repository`;
	document.body.insertAdjacentHTML(
		"afterbegin",
		`<header class="top">
			<a class="home" href="${standalone ? "../" : "./"}">AI Risk Repository</a>
			<h1>${standalone ? `<a href="${viewId}.html">${esc(title)}</a>` : esc(title)}</h1>
			<nav>${
				standalone
					? ""
					: `<a class="iconbtn" href="${prev[0]}.html" aria-label="${esc(prev[1])}" title="${esc(prev[1])}">←</a>
				<a class="iconbtn" href="${next[0]}.html" aria-label="${esc(next[1])}" title="${esc(next[1])}">→</a>`
			}</nav>
		</header>
		<div class="controls" id="controls"></div>
		<div class="legend" id="legend"></div>
		<div class="chart" id="chart"><div class="loading">Loading…</div></div>`
	);
	if (standalone)
		document.body.insertAdjacentHTML(
			"beforeend",
			`<footer class="site-foot"><a href="credits.html">Credits</a><a href="https://github.com/Frohrer/ai-risk-repo">Source</a><a href="https://airisk.mit.edu/">MIT AI Risk Repository</a></footer>`
		);
	else
		document.addEventListener("keydown", (e) => {
			if (e.target.matches("input, select, textarea")) return;
			if (e.key === "ArrowLeft") location.href = `${prev[0]}.html`;
			if (e.key === "ArrowRight") location.href = `${next[0]}.html`;
		});
	return {
		controls: document.getElementById("controls"),
		legend: document.getElementById("legend"),
		chart: document.getElementById("chart"),
	};
}

// segmented control; returns element. onChange(value)
function segmented(parent, options, value, onChange) {
	const seg = document.createElement("div");
	seg.className = "seg";
	for (const [val, label] of options) {
		const b = document.createElement("button");
		b.textContent = label;
		b.setAttribute("aria-pressed", String(val === value));
		b.onclick = () => {
			seg.querySelectorAll("button").forEach((x) => x.setAttribute("aria-pressed", "false"));
			b.setAttribute("aria-pressed", "true");
			onChange(val);
		};
		seg.appendChild(b);
	}
	parent.appendChild(seg);
	return seg;
}

function checkbox(parent, label, checked, onChange) {
	const l = document.createElement("label");
	l.className = "check";
	l.innerHTML = `<input type="checkbox" ${checked ? "checked" : ""}> ${esc(label)}`;
	l.querySelector("input").onchange = (e) => onChange(e.target.checked);
	parent.appendChild(l);
	return l;
}

// domain legend that doubles as a filter. Returns the active Set.
function domainLegend(parent, counts, onChange, keys = DOMAIN_KEYS) {
	const active = new Set(keys);
	parent.innerHTML = "";
	for (const k of keys) {
		const b = document.createElement("button");
		b.innerHTML = `<span class="sw" style="background:${dColor(k)}"></span>${esc(DOMAINS[k])}${counts ? ` <span class="n">${fmt(counts.get(k) || 0)}</span>` : ""}`;
		b.onclick = (e) => {
			if (e.detail > 1) return;
			active.has(k) ? active.delete(k) : active.add(k);
			if (!active.size) keys.forEach((x) => active.add(x));
			sync();
			onChange?.(active);
		};
		b.ondblclick = () => {
			active.clear();
			active.add(k);
			sync();
			onChange?.(active);
		};
		b.dataset.k = k;
		parent.appendChild(b);
	}
	function sync() {
		parent.querySelectorAll("button").forEach((b) => b.classList.toggle("off", !active.has(b.dataset.k)));
	}
	return active;
}

function chartWidth(el, min = 640) {
	return Math.max(min, el.clientWidth - 48);
}

// redraw on resize (debounced)
function onResize(fn) {
	let t;
	let w = window.innerWidth;
	window.addEventListener("resize", () => {
		if (window.innerWidth === w) return;
		w = window.innerWidth;
		clearTimeout(t);
		t = setTimeout(fn, 150);
	});
}

// discrete sequential step 1..7 for a value in [0, max]
function qStep(v, max) {
	if (!v) return null;
	return Math.max(1, Math.min(7, Math.ceil((v / max) * 7)));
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

function controlHeader(c, catalog) {
	const rows = FW_ORDER.filter((fw) => c.refs[fw]?.length)
		.map((fw) => `<dt>${esc(FW_LABEL[fw])}</dt><dd>${c.refs[fw].map((id) => `<span class="chip" title="${esc(catalog.frameworks[fw]?.items?.[id] || "")}">${esc(fw === "nist_ai_600_1" ? catalog.frameworks[fw].items[id] : id)}</span>`).join("")}</dd>`)
		.join("");
	return `<div class="head-block">
		<p>${esc(c.objective)}</p>
		<div class="chips"><span class="chip">${esc(catalog.families[c.family])}</span><span class="chip">${esc(c.type)}</span>${c.lifecycle.map((l) => `<span class="chip">${esc(l)}</span>`).join("")}</div>
		<dl class="xwalk">${rows}</dl>
	</div>`;
}
