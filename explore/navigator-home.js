// Navigator home: search-first hero, then the three entry lists as giant words with their items streaming beneath.

const HOME = (() => {
	const arrow = `<svg class="arr" width="18" height="18" viewBox="0 0 18 18" aria-hidden="true"><path d="M4 9h10M10 5l4 4-4 4" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>`;

	function render(root, ctx) {
		const { risks, subs, controls, titleOf, hrefOf, itemName, fwItems, risksOfItem } = ctx;
		const fws = FW_ORDER.map((fw) => ({ label: FW_LABEL[fw], items: fwItems(fw) }));

		const rows = [
			["domain", "Domains", subs.length, subs.map((s) => [titleOf.sub(s), dColor(s.domain)])],
			["control", "Controls", controls.length, controls.map((c) => [`${c.id} ${c.name}`, null])],
			["framework", "Frameworks", fws.length, fws.flatMap((f) => f.items.slice(0, 6).map((it) => [itemName(it), null]))],
		];
		const track = (list) => {
			const one = list.map(([t, c]) => `<span>${c ? `<i style="background:${c}"></i>` : ""}${esc(t)}</span>`).join("");
			return `<div class="track">${one}${one}</div>`;
		};

		const topSub = [...subs].filter((s) => s.code !== "X").sort((a, b) => b.risks.length - a.risks.length).slice(0, 6);
		const topCtl = [...controls].sort((a, b) => b.risks.length - a.risks.length).slice(0, 6);
		const topLlm = fwItems("owasp_llm_2026").sort((a, b) => risksOfItem(b).length - risksOfItem(a).length).slice(0, 6);
		const chip = (h, t, sw = "") => `<a class="chip2" href="${h}">${sw}${esc(t)}</a>`;

		root.innerHTML = `<div class="nh">
			<section class="hero">
				<div class="aurora" aria-hidden="true"><i></i><i></i><i></i></div>
				<h2>${fmt(risks.length)} AI risks</h2>
				<div class="slot"></div>
			</section>
			<nav class="rows">${rows
				.map(
					([k, t, n, list], i) => `<a class="row" href="#by/${k}" style="--d:${i}">
					<span class="idx">${String(i + 1).padStart(2, "0")}</span>
					<span class="word">${t}</span>
					<span class="cnt">${fmt(n)}</span>
					${arrow}
					<div class="marquee" aria-hidden="true">${track(list)}</div>
				</a>`
				)
				.join("")}</nav>
			<section class="quick">
				<div><span class="ql">Sub-domains</span><div class="chips2">${topSub.map((s) => chip(hrefOf.sub(s), titleOf.sub(s), `<i style="background:${dColor(s.domain)}"></i>`)).join("")}</div></div>
				<div><span class="ql">Controls</span><div class="chips2">${topCtl.map((c) => chip(hrefOf.control(c), `${c.id} ${c.name}`)).join("")}</div></div>
				<div><span class="ql">OWASP LLM 2026</span><div class="chips2">${topLlm.map((it) => chip(hrefOf.item(it), itemName(it))).join("")}</div></div>
			</section>
		</div>`;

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
