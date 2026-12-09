// Community versions of technical controls: listed and submitted on each control page, voted on everywhere.
// Backend: api/ (Cloudflare Worker + D1). Needs shared.js (esc).
const COMMUNITY = (() => {
	const LOCAL = /^(localhost|127\.0\.0\.1)$/.test(location.hostname);
	const API = LOCAL ? "http://localhost:8789" : "https://airiskrepo-api.fred-883.workers.dev";
	// Cloudflare's always-pass test key locally
	const SITE_KEY = LOCAL ? "1x00000000000000000000AA" : "0x4AAAAAAGoVkJq_wuIVOSrz";
	const KEY_STORE = "airiskrepo-admin-key";

	const adminKey = () => localStorage.getItem(KEY_STORE) || "";

	async function call(path, method = "GET", body) {
		const headers = {};
		if (body) headers["content-type"] = "application/json";
		if (adminKey()) headers.authorization = `Bearer ${adminKey()}`;
		const res = await fetch(API + path, { method, headers, body: body && JSON.stringify(body) });
		const out = await res.json().catch(() => ({}));
		if (!res.ok) throw new Error(out.error || `error ${res.status}`);
		return out;
	}

	// ---------- turnstile ----------
	let turnstileReady;
	function loadTurnstile() {
		turnstileReady ||= new Promise((resolve, reject) => {
			window.onTurnstileLoad = () => resolve(window.turnstile);
			const s = document.createElement("script");
			s.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=onTurnstileLoad";
			s.async = true;
			s.onerror = () => {
				turnstileReady = null;
				reject(new Error("challenge unavailable"));
			};
			document.head.append(s);
		});
		return turnstileReady;
	}

	// ---------- markup ----------
	const UP = `<svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true"><path d="M6 2.5l4 5H2z" fill="currentColor"/></svg>`;
	const DOWN = `<svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true"><path d="M6 9.5l-4-5h8z" fill="currentColor"/></svg>`;

	function item(s, ctx, showControl) {
		const c = showControl && ctx.controlMap.get(s.control);
		const admin = adminKey()
			? `<span class="cm-mod">${["pending", "accepted", "rejected"]
					.map((st) => `<button type="button" class="btn${s.status === st ? " on" : ""}" data-status="${st}">${st[0].toUpperCase() + st.slice(1)}</button>`)
					.join("")}</span>`
			: "";
		return `<article class="cm-item${s.status === "rejected" ? " rejected" : ""}" data-id="${s.id}">
			<div class="cm-vote" data-mine="${s.mine}">
				<button type="button" class="up" data-v="1" aria-label="Upvote">${UP}</button>
				<span class="score">${s.score}</span>
				<button type="button" class="down" data-v="-1" aria-label="Downvote">${DOWN}</button>
			</div>
			<div class="cm-main">
				${c ? `<a class="cm-ctl" href="${ctx.hrefOf.control(c)}"><b>${esc(c.id)}</b>${esc(c.name)}</a>` : ""}
				<div class="cm-body">${esc(s.body)}</div>
				<div class="cm-meta">
					<span>${esc(s.author || "Anonymous")}</span>
					<span>${esc(s.created.slice(0, 10))}</span>
					${admin}
				</div>
			</div>
		</article>`;
	}

	// long versions fold to a few lines until opened
	function clamp(list) {
		list.querySelectorAll(".cm-body:not(.measured)").forEach((b) => {
			b.classList.add("measured", "clamp");
			if (b.scrollHeight <= b.clientHeight + 2) b.classList.remove("clamp");
			else b.insertAdjacentHTML("afterend", `<button type="button" class="cm-more">More</button>`);
		});
	}

	// votes, folding and moderation buttons inside a list
	function wire(list) {
		list.onclick = async (e) => {
			const btn = e.target.closest("button");
			const el = btn?.closest(".cm-item");
			if (!el) return;
			if (btn.classList.contains("cm-more")) {
				const open = el.querySelector(".cm-body").classList.toggle("clamp");
				btn.textContent = open ? "More" : "Less";
				return;
			}
			btn.disabled = true;
			try {
				if (btn.dataset.v) {
					const box = el.querySelector(".cm-vote");
					const v = Number(btn.dataset.v);
					const out = await call(`/submissions/${el.dataset.id}/vote`, "POST", { value: Number(box.dataset.mine) === v ? 0 : v });
					box.dataset.mine = out.mine;
					box.querySelector(".score").textContent = out.score;
				} else if (btn.dataset.status) {
					const out = await call(`/submissions/${el.dataset.id}`, "PATCH", { status: btn.dataset.status });
					el.querySelectorAll("[data-status]").forEach((b) => b.classList.toggle("on", b.dataset.status === out.status));
					el.classList.toggle("rejected", out.status === "rejected");
				}
			} catch (err) {
				el.querySelector(".cm-meta").insertAdjacentHTML("beforeend", `<span class="cm-err">${esc(err.message)}</span>`);
			} finally {
				btn.disabled = false;
			}
		};
	}

	// the control's current requirement as plain text, to start a new version from
	function currentText(c) {
		const sp = c.spec;
		if (!sp) return c.text || "";
		return [
			...sp.steps.map((x, i) => `${i + 1}. ${x.title}: ${x.text}`),
			"",
			`Testing (${sp.testing.cadence}): ${sp.testing.text}`,
			"",
			"Evidence:",
			...sp.evidence.map((e) => `- ${e}`),
		].join("\n");
	}

	// ---------- control page ----------
	async function control(host, c, ctx) {
		host.innerHTML = `<h3>Community versions</h3>
			<div class="cm-list"><div class="cm-empty">Loading…</div></div>
			<form class="cm-form">
				<textarea name="body" rows="8" maxlength="8000" placeholder="Your version" required></textarea>
				<div class="cm-row">
					<input name="author" maxlength="80" placeholder="Name" autocomplete="name" />
					<button type="button" class="btn cm-start">Start from current</button>
					<button type="submit" class="btn cm-submit">Submit</button>
				</div>
				<div class="cm-challenge"></div>
				<div class="cm-status" role="status"></div>
			</form>`;
		const list = host.querySelector(".cm-list");
		const form = host.querySelector(".cm-form");
		const status = form.querySelector(".cm-status");
		wire(list);

		const show = (subs) => {
			list.innerHTML = subs.length ? subs.map((s) => item(s, ctx)).join("") : `<div class="cm-empty">No versions</div>`;
			clamp(list);
		};
		call(`/submissions?control=${encodeURIComponent(c.id)}`)
			.then((out) => show(out.submissions))
			.catch(() => (list.innerHTML = `<div class="cm-empty">Unavailable</div>`));

		form.querySelector(".cm-start").onclick = () => {
			if (!form.body.value.trim() || confirm("Replace your text?")) form.body.value = currentText(c);
			form.body.focus();
		};

		let token = "";
		let widget;
		form.body.addEventListener(
			"focus",
			() =>
				loadTurnstile()
					.then((ts) => {
						if (!form.isConnected) return;
						widget = ts.render(form.querySelector(".cm-challenge"), {
							sitekey: SITE_KEY,
							callback: (t) => (token = t),
							"expired-callback": () => (token = ""),
						});
					})
					.catch((e) => (status.textContent = e.message)),
			{ once: true }
		);

		form.onsubmit = async (e) => {
			e.preventDefault();
			if (!token) return (status.textContent = "Complete the challenge");
			const btn = form.querySelector(".cm-submit");
			btn.disabled = true;
			status.textContent = "";
			try {
				await call("/submissions", "POST", { control: c.id, body: form.body.value, author: form.author.value, token });
				form.body.value = "";
				status.textContent = "Submitted for review";
			} catch (err) {
				status.textContent = err.message;
			} finally {
				btn.disabled = false;
				token = "";
				if (widget !== undefined) window.turnstile.reset(widget);
			}
		};
	}

	// ---------- community page ----------
	function page(host, ctx, admin) {
		host.innerHTML = `<div class="page cm-page">
			<h2>Community</h2>
			${
				admin
					? `<form class="cm-key"><input type="password" name="key" placeholder="Admin key" autocomplete="off" /><button class="btn">${adminKey() ? "Update" : "Save"}</button>${
							adminKey() ? `<button type="button" class="btn cm-forget">Forget</button>` : ""
						}</form>`
					: ""
			}
			<div class="cm-list"><div class="cm-empty">Loading…</div></div>
		</div>`;
		const list = host.querySelector(".cm-list");
		wire(list);
		const key = host.querySelector(".cm-key");
		if (key) {
			key.onsubmit = (e) => {
				e.preventDefault();
				localStorage.setItem(KEY_STORE, key.key.value);
				page(host, ctx, admin);
			};
			const forget = key.querySelector(".cm-forget");
			if (forget)
				forget.onclick = () => {
					localStorage.removeItem(KEY_STORE);
					page(host, ctx, admin);
				};
		}
		call("/submissions")
			.then(({ submissions: subs }) => {
				const known = subs.filter((s) => ctx.controlMap.has(s.control));
				list.innerHTML = known.length ? known.map((s) => item(s, ctx, true)).join("") : `<div class="cm-empty">No submissions</div>`;
				clamp(list);
			})
			.catch(() => (list.innerHTML = `<div class="cm-empty">Unavailable</div>`));
	}

	return { control, page };
})();
