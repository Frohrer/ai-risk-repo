// Shared data loading, colors, tooltip, drawer and page shell for the /explore prototypes.

const VIEWS = [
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
	X: "Excluded",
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

let _cache;
function loadData() {
	_cache ??= d3.csv("../csv.csv").then((rows) => {
		const papers = new Map();
		for (const r of rows) {
			if (r["Category level"] !== "Paper") continue;
			const y = r.QuickRef.match(/\d{4}/);
			papers.set(r.Paper_ID, { id: r.Paper_ID, title: r.Title, ref: r.QuickRef, year: y ? +y[0] : null, risks: [] });
		}
		const subs = new Map();
		const risks = [];
		for (const r of rows) {
			const level = r["Category level"];
			if (level !== "Risk Category" && level !== "Risk Sub-Category") continue;
			const m = (r["Sub-domain"] || "").match(/^([\dX])\.(\d+)\s*>\s*(.*)$/);
			const domain = m ? m[1] : "X";
			const sub = m ? `${m[1]}.${m[2]}` : "X.1";
			const subName = m ? m[3].trim() : "Excluded";
			if (!subs.has(sub)) subs.set(sub, { code: sub, name: subName, domain, risks: [] });
			const paper = papers.get(r.Paper_ID);
			const risk = {
				id: r.Ev_ID,
				paper,
				catId: r.Cat_ID,
				subId: r.SubCat_ID,
				level: level === "Risk Category" ? "Category" : "Sub-category",
				category: r["Risk category"],
				subcategory: r["Risk subcategory"],
				name: r["Risk subcategory"] || r["Risk category"] || "Untitled",
				description: r.Description,
				entity: causal(r.Entity),
				intent: causal(r.Intent),
				timing: causal(r.Timing),
				domain,
				sub,
				control: (r["Technical Control"] || "").trim(),
			};
			risk.subLabel = `${sub} ${subName}`;
			risks.push(risk);
			paper.risks.push(risk);
			subs.get(sub).risks.push(risk);
		}
		const subList = [...subs.values()].sort((a, b) => d3.ascending(a.domain === "X" ? 9 : +a.domain, b.domain === "X" ? 9 : +b.domain) || d3.ascending(+a.code.split(".")[1], +b.code.split(".")[1]));
		const paperList = [...papers.values()].filter((p) => p.risks.length).sort((a, b) => d3.ascending(a.year, b.year) || d3.ascending(a.ref, b.ref));
		return { risks, papers: paperList, subs: subList, subMap: subs };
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
		open(title, risks) {
			if (!el) build();
			tip.hide();
			titleEl.innerHTML = `${esc(title)}<span class="count">${fmt(risks.length)}</span>`;
			listEl.innerHTML = risks
				.slice(0, 400)
				.map(
					(r) => `<article class="risk">
				<h3><span class="sw" style="background:${dColor(r.domain)}"></span><span>${esc(r.name)}</span></h3>
				<div class="meta"><span>${esc(r.paper.ref)}</span><span>${esc(r.level)}</span><span>${esc(r.subLabel)}</span></div>
				${r.description ? `<p>${esc(r.description)}</p>` : ""}
				<div class="chips"><span class="chip">${esc(r.entity)}</span><span class="chip">${esc(r.intent)}</span><span class="chip">${esc(r.timing)}</span></div>
				${r.control ? `<details><summary>Technical control</summary><div>${esc(r.control)}</div></details>` : ""}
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
function shell(viewId) {
	const i = VIEWS.findIndex((v) => v[0] === viewId);
	const [, title] = VIEWS[i];
	const prev = VIEWS[(i + VIEWS.length - 1) % VIEWS.length];
	const next = VIEWS[(i + 1) % VIEWS.length];
	document.title = `${title} | AI Risk Repository`;
	document.body.insertAdjacentHTML(
		"afterbegin",
		`<header class="top">
			<a class="home" href="./">AI Risk Repository</a>
			<h1>${esc(title)}</h1>
			<nav>
				<a class="iconbtn" href="${prev[0]}.html" aria-label="${esc(prev[1])}" title="${esc(prev[1])}">←</a>
				<a class="iconbtn" href="${next[0]}.html" aria-label="${esc(next[1])}" title="${esc(next[1])}">→</a>
			</nav>
		</header>
		<div class="controls" id="controls"></div>
		<div class="legend" id="legend"></div>
		<div class="chart" id="chart"><div class="loading">Loading…</div></div>`
	);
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
