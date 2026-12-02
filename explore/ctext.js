// Turns a technical-control paragraph into a scannable list: one requirement per sentence,
// inline "1. … 2. …" enumerations as a sub-list, the responsible party and the measurable values highlighted.
// Used by the explore views and the table page (no dependencies).

const formatControlText = (() => {
	const escape = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
	const DOT = "\u0001";
	const protect = (s) => s.replace(/\b(e\.g|i\.e|etc|vs|approx|incl|cf)\./gi, (m) => m.replace(/\./g, DOT));
	const restore = (s) => s.replaceAll(DOT, ".");
	const sentences = (s) =>
		s
			.split(/(?<=[.!?])\s+(?=[A-Z"(])/)
			.map((x) => x.trim())
			.filter(Boolean);

	const NUM = "(?:\\d[\\d,.]*|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|fifteen|twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety|hundred|thousand|[a-z]+-[a-z]+)";
	const UNIT = "(?:\\s?%|\\s(?:percent|ms|milliseconds|seconds|minutes|hours|business days|calendar days|days|weeks|months|years))";
	const MEASURE = new RegExp(`\\b(?:${NUM}${UNIT}|(?:daily|weekly|monthly|quarterly|annually|annual|biannually|semi-annually|hourly|nightly))\\b`, "gi");

	function sentence(s) {
		let html = escape(restore(s));
		// who: the subject of the first "shall"/"must", when it is short and opens the sentence
		html = html.replace(/^((?:\S+\s){0,8}?\S+)(\s(?:shall|must)\s)/, (m, who, verb) => `<b>${who}</b>${verb}`);
		return html.replace(MEASURE, (m) => `<span class="k">${m}</span>`);
	}

	return function (text) {
		if (!text) return "";
		const t = protect(text.trim());
		const parts = t.split(/\s(?=\d{1,2}\.\s+[A-Z])/);
		const items = [];
		if (parts.length > 2) {
			sentences(parts[0]).forEach((s) => items.push({ s }));
			const subs = parts.slice(1).map((p) => p.replace(/^\d{1,2}\.\s+/, ""));
			const tail = sentences(subs.pop());
			subs.push(tail.shift() || "");
			if (!items.length) items.push({ s: "" });
			items[items.length - 1].subs = subs;
			tail.forEach((s) => items.push({ s }));
		} else sentences(t).forEach((s) => items.push({ s }));
		return `<ul class="req">${items
			.map((it) => `<li>${sentence(it.s)}${it.subs ? `<ol>${it.subs.map((x) => `<li>${sentence(x.replace(/[.;]\s*$/, ""))}</li>`).join("")}</ol>` : ""}</li>`)
			.join("")}</ul>`;
	};
})();
