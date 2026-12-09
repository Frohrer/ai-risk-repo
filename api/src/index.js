// Community notes on technical controls: submit, vote, moderate.
//
// Public, from airiskrepo.com:
// GET    /submissions?control=GOV-01     accepted notes for one control
// GET    /submissions                    latest accepted notes
// POST   /submissions                    { control, body, author?, token }  token = Turnstile response
// POST   /submissions/:id/vote           { value: 1 | -1 | 0 }               accepted only; 0 removes the vote
//
// Admin, on admin.airiskrepo.com behind Cloudflare Access:
// GET    /                               moderation page
// GET    /admin/submissions              every note, any status
// PATCH  /admin/submissions/:id          { status }

import ADMIN_PAGE from "./admin.html";

const CONTROL_ID = /^[A-Z]{3}-\d{2}$/;
const BODY_MIN = 40;
const BODY_MAX = 8000;
const AUTHOR_MAX = 80;
const DAILY_LIMIT = 10; // submissions per IP per 24h
const STATUSES = ["pending", "accepted", "rejected"];

class HttpError extends Error {
	constructor(status, message) {
		super(message);
		this.status = status;
	}
}

export default {
	async fetch(req, env) {
		const cors = corsHeaders(req, env);
		if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
		try {
			const res = await route(req, env);
			for (const [k, v] of Object.entries(cors)) res.headers.set(k, v);
			return res;
		} catch (e) {
			const status = e instanceof HttpError ? e.status : 500;
			if (status === 500) console.error(e);
			return json({ error: status === 500 ? "server error" : e.message }, status, cors);
		}
	},
};

async function route(req, env) {
	const url = new URL(req.url);
	const parts = url.pathname.split("/").filter(Boolean);

	if (parts.length === 0 || parts[0] === "admin") {
		if (!(await isAdmin(req, env))) throw new HttpError(parts.length ? 401 : 404, parts.length ? "unauthorized" : "not found");
		if (parts.length === 0 && req.method === "GET") return new Response(ADMIN_PAGE, { headers: { "content-type": "text/html; charset=utf-8" } });
		if (parts[1] === "submissions" && parts.length === 2 && req.method === "GET") return listAll(env);
		if (parts[1] === "submissions" && parts.length === 3 && req.method === "PATCH") return moderate(req, env, toId(parts[2]));
		throw new HttpError(404, "not found");
	}

	if (parts[0] !== "submissions") throw new HttpError(404, "not found");
	if (parts.length === 1 && req.method === "GET") return list(req, env, url);
	if (parts.length === 1 && req.method === "POST") return create(req, env);
	if (parts.length === 3 && parts[2] === "vote" && req.method === "POST") return vote(req, env, toId(parts[1]));
	throw new HttpError(404, "not found");
}

function toId(s) {
	const id = Number(s);
	if (!Number.isInteger(id) || id < 1) throw new HttpError(404, "not found");
	return id;
}

const COLUMNS = "s.id, s.control_id AS control, s.body, s.author, s.status, s.score, s.created_at AS created";

// only accepted notes are public
async function list(req, env, url) {
	const control = url.searchParams.get("control");
	const voter = await clientHash(req, env);
	const where = ["s.status = 'accepted'"];
	const args = [voter];
	if (control) {
		if (!CONTROL_ID.test(control)) throw new HttpError(400, "bad control");
		where.push("s.control_id = ?");
		args.push(control);
	}
	const { results } = await env.DB.prepare(
		`SELECT ${COLUMNS}, COALESCE(v.value, 0) AS mine
		FROM submissions s LEFT JOIN votes v ON v.submission_id = s.id AND v.voter = ?
		WHERE ${where.join(" AND ")}
		ORDER BY ${control ? "s.score DESC," : ""} s.id DESC
		LIMIT 200`
	)
		.bind(...args)
		.all();
	return json({ submissions: results });
}

async function listAll(env) {
	const { results } = await env.DB.prepare(`SELECT ${COLUMNS} FROM submissions s ORDER BY s.status = 'pending' DESC, s.id DESC LIMIT 500`).all();
	return json({ submissions: results });
}

async function create(req, env) {
	const input = await readJson(req);
	const control = String(input.control || "");
	const body = String(input.body || "").trim();
	const author = String(input.author || "").trim() || null;
	if (!CONTROL_ID.test(control)) throw new HttpError(400, "bad control");
	if (body.length < BODY_MIN) throw new HttpError(400, `at least ${BODY_MIN} characters`);
	if (body.length > BODY_MAX) throw new HttpError(400, `at most ${BODY_MAX} characters`);
	if (author && author.length > AUTHOR_MAX) throw new HttpError(400, `name at most ${AUTHOR_MAX} characters`);
	await verifyTurnstile(req, env, String(input.token || ""));

	const submitter = await clientHash(req, env);
	const recent = await env.DB.prepare("SELECT COUNT(*) AS n FROM submissions WHERE submitter = ? AND created_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-1 day')")
		.bind(submitter)
		.first("n");
	if (recent >= DAILY_LIMIT) throw new HttpError(429, "daily limit reached");

	const { id } = await env.DB.prepare("INSERT INTO submissions (control_id, body, author, submitter) VALUES (?, ?, ?, ?) RETURNING id").bind(control, body, author, submitter).first();
	return json({ id }, 201);
}

async function vote(req, env, id) {
	const { value } = await readJson(req);
	if (![1, -1, 0].includes(value)) throw new HttpError(400, "bad vote");
	const exists = await env.DB.prepare("SELECT 1 FROM submissions WHERE id = ? AND status = 'accepted'").bind(id).first();
	if (!exists) throw new HttpError(404, "not found");
	const voter = await clientHash(req, env);
	const change =
		value === 0
			? env.DB.prepare("DELETE FROM votes WHERE submission_id = ? AND voter = ?").bind(id, voter)
			: env.DB.prepare("INSERT INTO votes (submission_id, voter, value) VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET value = excluded.value").bind(id, voter, value);
	const [, , scored] = await env.DB.batch([
		change,
		env.DB.prepare("UPDATE submissions SET score = (SELECT COALESCE(SUM(value), 0) FROM votes WHERE submission_id = ?) WHERE id = ?").bind(id, id),
		env.DB.prepare("SELECT score FROM submissions WHERE id = ?").bind(id),
	]);
	return json({ score: scored.results[0].score, mine: value });
}

async function moderate(req, env, id) {
	const { status } = await readJson(req);
	if (!STATUSES.includes(status)) throw new HttpError(400, "bad status");
	const row = await env.DB.prepare("UPDATE submissions SET status = ? WHERE id = ? RETURNING id, status").bind(status, id).first();
	if (!row) throw new HttpError(404, "not found");
	return json(row);
}

// ---------- helpers ----------

function json(data, status = 200, headers = {}) {
	return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json", ...headers } });
}

async function readJson(req) {
	try {
		const v = await req.json();
		if (v && typeof v === "object") return v;
	} catch {}
	throw new HttpError(400, "bad json");
}

function corsHeaders(req, env) {
	const origin = req.headers.get("origin");
	const allowed = (env.ALLOWED_ORIGINS || "").split(",").map((s) => s.trim());
	if (!origin || !allowed.includes(origin)) return {};
	return {
		"access-control-allow-origin": origin,
		"access-control-allow-methods": "GET, POST, OPTIONS",
		"access-control-allow-headers": "content-type",
		"access-control-max-age": "86400",
		vary: "origin",
	};
}

const enc = new TextEncoder();

async function hmac(key, text) {
	const k = await crypto.subtle.importKey("raw", enc.encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
	const sig = await crypto.subtle.sign("HMAC", k, enc.encode(text));
	return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// IPs are never stored: only a keyed hash, enough to count votes and submissions per client
function clientHash(req, env) {
	if (!env.IP_SALT) throw new Error("IP_SALT is not set");
	return hmac(env.IP_SALT, req.headers.get("cf-connecting-ip") || "unknown");
}

// ---------- Cloudflare Access ----------

const b64url = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=")), (c) => c.charCodeAt(0));
const decodeJson = (s) => JSON.parse(new TextDecoder().decode(b64url(s)));

let certCache = { at: 0, keys: [] };
async function accessKey(env, kid) {
	const find = () => certCache.keys.find((k) => k.kid === kid);
	const age = Date.now() - certCache.at;
	// refetch hourly, or after a key rotation (at most once a minute)
	if (age > 3600_000 || (!find() && age > 60_000)) {
		const res = await fetch(`${env.ACCESS_TEAM_DOMAIN}/cdn-cgi/access/certs`);
		certCache = { at: Date.now(), keys: (await res.json()).keys || [] };
	}
	const jwk = find();
	return jwk ? crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]) : null;
}

// a request is admin only with a valid Access token for this app; LOCAL_ADMIN is for wrangler dev
async function isAdmin(req, env) {
	if (env.LOCAL_ADMIN === "true") return true;
	const jwt = req.headers.get("cf-access-jwt-assertion");
	if (!jwt || !env.ACCESS_AUD || !env.ACCESS_TEAM_DOMAIN) return false;
	const [h, p, s] = jwt.split(".");
	if (!h || !p || !s) return false;
	try {
		const header = decodeJson(h);
		const claims = decodeJson(p);
		if (header.alg !== "RS256") return false;
		const key = await accessKey(env, header.kid);
		if (!key || !(await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64url(s), enc.encode(`${h}.${p}`)))) return false;
		const now = Date.now() / 1000;
		return [].concat(claims.aud).includes(env.ACCESS_AUD) && claims.iss === env.ACCESS_TEAM_DOMAIN && claims.exp > now && (claims.nbf ?? 0) <= now;
	} catch {
		return false;
	}
}

async function verifyTurnstile(req, env, token) {
	if (!env.TURNSTILE_SECRET) throw new Error("TURNSTILE_SECRET is not set");
	if (!token) throw new HttpError(400, "missing challenge");
	const form = new FormData();
	form.append("secret", env.TURNSTILE_SECRET);
	form.append("response", token);
	const ip = req.headers.get("cf-connecting-ip");
	if (ip) form.append("remoteip", ip);
	const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body: form });
	const out = await res.json();
	if (!out.success) throw new HttpError(403, "challenge failed");
}
