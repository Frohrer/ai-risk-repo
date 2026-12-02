// Navigator home: search, the three entry lists as giant words with their items streaming beneath,
// and a coverage fingerprint ranking controls by how many sub-domains they reach.

const HOME = (() => {
	const arrow = `<svg class="arr" width="18" height="18" viewBox="0 0 18 18" aria-hidden="true"><path d="M4 9h10M10 5l4 4-4 4" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
	const SHOW = 15;

	function render(root, ctx) {
		const { subs, controls, titleOf, hrefOf, itemName, fwItems } = ctx;

		const rows = [
			["domain", "Domains", subs.map((s) => [titleOf.sub(s), dColor(s.domain)])],
			["control", "Controls", controls.map((c) => [`${c.id} ${c.name}`, null])],
			["framework", "Frameworks", FW_ORDER.flatMap((fw) => fwItems(fw).slice(0, 6).map((it) => [itemName(it), null]))],
		];
		const track = (list) => {
			const one = list.map(([t, c]) => `<span>${c ? `<i style="background:${c}"></i>` : ""}${esc(t)}</span>`).join("");
			return `<div class="track">${one}${one}</div>`;
		};

		// coverage: real sub-domains only (Other and domain-level x.0 codes are not a place a control "reaches")
		const real = subs.filter((s) => s.code !== "X" && !s.code.endsWith(".0"));
		const doms = DOMAIN_KEYS.filter((k) => real.some((s) => s.domain === k));
		const cov = controls
			.map((c) => {
				const by = d3.rollup(c.risks, (v) => v.length, (r) => r.sub);
				const hit = real.filter((s) => by.get(s.code));
				return { c, by, subs: hit.length, doms: new Set(hit.map((s) => s.domain)).size };
			})
			.sort((a, b) => b.subs - a.subs || b.doms - a.doms || b.c.risks.length - a.c.risks.length);
		const maxCell = d3.max(cov, (x) => d3.max(real, (s) => x.by.get(s.code) || 0));

		const cells = (x) =>
			doms
				.map(
					(k) =>
						`<span class="grp">${real
							.filter((s) => s.domain === k)
							.map((s) => {
								const n = x.by.get(s.code) || 0;
								return `<i data-s="${s.code}" data-n="${n}" style="${n ? `background:${dColor(k)};opacity:${(0.35 + 0.65 * Math.sqrt(n / maxCell)).toFixed(2)}` : ""}"></i>`;
							})
							.join("")}</span>`
				)
				.join("");
		const covRow = (x, i) => `<a class="cov ${i >= SHOW ? "more" : ""}" href="${hrefOf.control(x.c)}" data-c="${x.c.id}">
				<span class="nm"><b>${x.c.id}</b>${esc(x.c.name)}</span>
				<span class="fp">${cells(x)}</span>
				<span class="v"><b>${x.subs}</b> sub-domains</span>
				<span class="v">${x.doms} domains</span>
			</a>`;

		root.innerHTML = `<div class="nh">
			<section class="hero">
				<div class="aurora" aria-hidden="true"><i></i><i></i><i></i></div>
				<div class="slot"></div>
			</section>
			<nav class="rows">${rows
				.map(
					([k, t, list], i) => `<a class="row" href="#by/${k}" style="--d:${i}">
					<span class="word">${t}</span>
					${arrow}
					<div class="marquee" aria-hidden="true">${track(list)}</div>
				</a>`
				)
				.join("")}</nav>
			<section class="coverage">
				<h2>Control coverage</h2>
				<div class="dlegend">${doms.map((k) => `<span><i style="background:${dColor(k)}"></i>${esc(DOMAINS[k])}</span>`).join("")}</div>
				<div class="covlist">${cov.map(covRow).join("")}</div>
				<button class="btn showall">All ${controls.length} controls</button>
			</section>
		</div>`;

		// one speed for every track: the slowest of the original per-row speeds (half-width / duration)
		requestAnimationFrame(() => {
			const tracks = [...root.querySelectorAll(".track")];
			const halves = tracks.map((t) => t.scrollWidth / 2);
			const speed = d3.min(halves, (w, i) => w / [90, 120, 90][i]);
			tracks.forEach((t, i) => (t.style.animationDuration = `${(halves[i] / speed).toFixed(1)}s`));
		});

		const more = root.querySelector(".showall");
		more.onclick = () => {
			root.querySelector(".covlist").classList.add("all");
			more.remove();
		};
		const list = root.querySelector(".covlist");
		list.addEventListener("pointerover", (e) => {
			const cell = e.target.closest("i[data-s]");
			const row = e.target.closest(".cov");
			if (!cell || !row) return tip.hide();
			const c = ctx.controlMap.get(row.dataset.c);
			tip.show(`<b>${esc(c.id)} ${esc(c.name)}</b>${tipRow(dColor(ctx.subMap.get(cell.dataset.s).domain), titleOf.sub(ctx.subMap.get(cell.dataset.s)), fmt(+cell.dataset.n))}`, e);
		});
		list.addEventListener("pointermove", (e) => e.target.closest("i[data-s]") && tip.move(e));
		list.addEventListener("pointerleave", () => tip.hide());

		const f = ctx.makeFinder((el) => root.querySelector(".slot").appendChild(el), "big");
		if (matchMedia("(min-width: 641px)").matches) setTimeout(() => f.input.focus({ preventScroll: true }), 50);
	}

	return {
		render(root, ctx) {
			// drop finders whose DOM was replaced
			for (let i = ctx.finders.length - 1; i >= 0; i--) if (!ctx.finders[i].finder.isConnected) ctx.finders.splice(i, 1);
			document.body.classList.add("at-home");
			render(root, ctx);
		},
		leave() {
			document.body.classList.remove("at-home");
		},
	};
})();
