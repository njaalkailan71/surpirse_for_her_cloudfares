/* A Little Snow Day — private two-person letter service, on Cloudflare Workers + D1.
 * Each person opens a private link once; the browser is then signed in with an
 * HttpOnly cookie. Letters and storms arrive already locked by the browser. */

const COOKIE_SECONDS = 400 * 24 * 60 * 60;
const USERS = ["her", "owner"];
const other = user => (user === "her" ? "owner" : "her");

const enc = new TextEncoder();
const base64url = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const tokenFor = (env, user) => String((user === "her" ? env.HER_TOKEN : env.OWNER_TOKEN) || "");
async function derive(env, user, purpose) {
  const key = await crypto.subtle.importKey("raw", enc.encode(tokenFor(env, user)), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return base64url(await crypto.subtle.sign("HMAC", key, enc.encode(`${purpose}:${user}`)));
}
function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
function readCookie(request, name) {
  for (const part of (request.headers.get("cookie") || "").split(";")) {
    const eq = part.indexOf("=");
    if (eq > 0 && part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
  }
  return "";
}
const signedIn = async (request, env, user) => safeEqual(readCookie(request, `snow_${user}`), await derive(env, user, "session"));
const cookie = (url, name, value, httpOnly) =>
  `${name}=${value}; Path=/; Max-Age=${COOKIE_SECONDS}; SameSite=Lax${httpOnly ? "; HttpOnly" : ""}${url.protocol === "https:" ? "; Secure" : ""}`;

function reply(body, status = 200, headers = {}) {
  return new Response(body, { status, headers: {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=31536000",
    ...headers
  } });
}
const json = (data, status = 200) => reply(JSON.stringify(data), status, { "Content-Type": "application/json; charset=utf-8" });
const text = (message, status = 200) => reply(message, status, { "Content-Type": "text/plain; charset=utf-8" });
const plainPage = html => reply(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><body style="font:16px/1.5 system-ui;background:#fdeef5;color:#5f3b50;max-width:420px;margin:0 auto;padding:32px 18px">${html}</body>`, 200, { "Content-Type": "text/html; charset=utf-8" });
const redirect = (to, status, headers = {}) => reply(null, status, { Location: to, ...headers });

const NOW = "strftime('%Y-%m-%dT%H:%M:%fZ','now')";
let tables = null;
function ready(env) {
  tables ||= env.DB.batch([
    `CREATE TABLE IF NOT EXISTS letters (id TEXT PRIMARY KEY, sender_id TEXT NOT NULL, recipient_id TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (${NOW}), read_at TEXT)`,
    "CREATE INDEX IF NOT EXISTS letters_recipient_idx ON letters (recipient_id, created_at)",
    "CREATE INDEX IF NOT EXISTS letters_sender_idx ON letters (sender_id, created_at)",
    `CREATE TABLE IF NOT EXISTS storms (id TEXT PRIMARY KEY, sender_id TEXT NOT NULL, recipient_id TEXT NOT NULL, body TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (${NOW}), seen_at TEXT)`,
    "CREATE INDEX IF NOT EXISTS storms_waiting_idx ON storms (recipient_id, seen_at, created_at)"
  ].map(sql => env.DB.prepare(sql))).catch(error => { tables = null; throw error; });
  return tables;
}

const LETTER = `id, sender_id AS "from", recipient_id AS "to", title, body, created_at AS "createdAt", read_at AS "readAt"`;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

async function readBody(request) {
  const raw = await request.text();
  if (raw.length > 100_000) return null;
  try { return JSON.parse(raw); } catch { return null; }
}

async function api(request, env, url) {
  const path = url.pathname.slice(4), method = request.method;
  if (path === "/health") {
    try { await env.DB.prepare("SELECT 1").first(); return json({ ok: true, service: "snow-day-letters" }); }
    catch { return json({ ok: false, error: "Database unavailable" }, 503); }
  }
  const user = request.headers.get("x-snow-page");
  if (!USERS.includes(user) || !(await signedIn(request, env, user))) return json({ error: "Open your private link on this device first." }, 401);

  if (path === "/intro-seen" && method === "POST") return reply(null, 204, { "Set-Cookie": cookie(url, "snow_intro", String(Date.now()), false) });
  if (path === "/me" && method === "GET") return json({ user });
  await ready(env);
  const db = env.DB;

  if (path === "/messages" && method === "GET") {
    const box = url.searchParams.get("box") || "inbox";
    if (box !== "inbox" && box !== "sent") return json({ error: "box must be inbox or sent." }, 400);
    const column = box === "inbox" ? "recipient_id" : "sender_id";
    const { results } = await db.prepare(`SELECT ${LETTER} FROM letters WHERE ${column} = ? ORDER BY created_at DESC LIMIT 150`).bind(user).all();
    return json({ messages: results });
  }

  if (path === "/messages" && method === "POST") {
    const data = await readBody(request);
    const title = typeof data?.title === "string" ? data.title.trim() : "";
    const body = typeof data?.body === "string" ? data.body.trim() : "";
    if (title !== "sealed" || !/^e2e1:[A-Za-z0-9_-]{38,70000}$/.test(body)) return json({ error: "Refresh the page: letters must be locked before sending." }, 400);
    const recent = await db.prepare("SELECT COUNT(*) AS total FROM letters WHERE sender_id = ? AND created_at > strftime('%Y-%m-%dT%H:%M:%fZ','now','-10 minutes')").bind(user).first();
    if (recent.total >= 20) return json({ error: "Too many letters in a short time. Try again in a little while." }, 429);
    const message = await db.prepare(`INSERT INTO letters (id, sender_id, recipient_id, title, body) VALUES (?, ?, ?, ?, ?) RETURNING ${LETTER}`)
      .bind(crypto.randomUUID(), user, other(user), title, body).first();
    return json({ message }, 201);
  }

  let match = path.match(/^\/messages\/([^/]+)\/read$/);
  if (match && method === "POST") {
    if (!UUID.test(match[1])) return json({ error: "Invalid letter ID." }, 400);
    const row = await db.prepare(`UPDATE letters SET read_at = COALESCE(read_at, ${NOW}) WHERE id = ? AND recipient_id = ? RETURNING id, read_at AS "readAt"`).bind(match[1], user).first();
    if (!row) return json({ error: "Letter not found in your inbox." }, 404);
    return json({ ok: true, id: row.id, readAt: row.readAt });
  }

  if (path === "/storms" && method === "POST") {
    const data = await readBody(request);
    const body = typeof data?.body === "string" ? data.body : "";
    if (!/^e2e1:[A-Za-z0-9_-]{38,2000}$/.test(body)) return json({ error: "Refresh the page and try again." }, 400);
    const waiting = await db.prepare("SELECT COUNT(*) AS total FROM storms WHERE recipient_id = ? AND seen_at IS NULL").bind(other(user)).first();
    if (waiting.total >= 20) return json({ error: "Lots of storms are already waiting for them ♡" }, 429);
    await db.prepare("INSERT INTO storms (id, sender_id, recipient_id, body) VALUES (?, ?, ?, ?)").bind(crypto.randomUUID(), user, other(user), body).run();
    return json({ ok: true }, 201);
  }

  if (path === "/storms" && method === "GET") {
    const { results } = await db.prepare(`SELECT id, body, sender_id AS "from" FROM storms WHERE recipient_id = ? AND seen_at IS NULL ORDER BY created_at LIMIT 20`).bind(user).all();
    return json({ storms: results });
  }

  match = path.match(/^\/storms\/([^/]+)\/seen$/);
  if (match && method === "POST") {
    if (!UUID.test(match[1])) return json({ error: "Unknown storm." }, 400);
    await db.prepare(`UPDATE storms SET seen_at = ${NOW} WHERE id = ? AND recipient_id = ?`).bind(match[1], user).run();
    return json({ ok: true });
  }
  return text("Not found", 404);
}

async function page(request, env, url, user) {
  const asset = await env.ASSETS.fetch(new URL(`/${user}`, url));
  if (!asset.ok) return text("The page file is missing.", 500);
  const headers = { "Content-Type": "text/html; charset=utf-8" };
  if (await signedIn(request, env, user)) headers["Set-Cookie"] = cookie(url, `snow_${user}`, await derive(env, user, "session"), true);
  return reply(asset.body, 200, headers);
}

async function clearLetters(request, env, url) {
  if (!(await signedIn(request, env, "owner"))) return text("This page is private. Open your private link first.", 401);
  await ready(env);
  if (request.method === "POST") {
    const origin = request.headers.get("origin");
    const form = await request.formData();
    if ((!origin || origin === url.origin || origin === "null") && form.get("confirm") === "DELETE") {
      const done = await env.DB.prepare("DELETE FROM letters").run();
      await env.DB.prepare("DELETE FROM storms").run();
      return plainPage(`<h2>Done</h2><p>Deleted ${done.meta.changes ? "all letters" : "nothing: there were no letters"}.</p><p><a href="/owner">Back to the game</a></p>`);
    }
  }
  const { total } = await env.DB.prepare("SELECT COUNT(*) AS total FROM letters").first();
  return plainPage(`<h2>Delete all letters</h2><p>There are <b>${total}</b> letters. This removes all of them, hers and yours, plus any love storms, for good.</p><form method="post"><p>Type <b>DELETE</b> to confirm:</p><input name="confirm" autocomplete="off" style="font-size:16px;padding:8px"> <button style="font-size:16px;padding:8px 14px">Delete</button></form>`);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url), path = url.pathname;
    const her = tokenFor(env, "her"), owner = tokenFor(env, "owner");
    if (her.length < 24 || owner.length < 24 || her === owner) {
      return text("Almost there: add the two secrets HER_TOKEN and OWNER_TOKEN in Cloudflare (Settings, then Variables and Secrets).", 503);
    }
    try {
      if (path.startsWith("/api/")) return await api(request, env, url);
      if (path.startsWith("/open/")) {
        const given = path.slice(6);
        for (const user of USERS) {
          if (safeEqual(given, await derive(env, user, "link"))) {
            return redirect(`/${user}`, 303, { "Set-Cookie": cookie(url, `snow_${user}`, await derive(env, user, "session"), true) });
          }
        }
        return text("That link isn't valid any more.", 404);
      }
      if (path === "/her" || path === "/her.html") {
        if (await signedIn(request, env, "her") || await signedIn(request, env, "owner")) return await page(request, env, url, "her");
        return text("This page is private. Open your private link first.", 401);
      }
      if (path === "/owner" || path === "/owner.html") {
        if (await signedIn(request, env, "owner")) return await page(request, env, url, "owner");
        return text("This page is private. Open your private link first.", 401);
      }
      if (path === "/") return redirect(await signedIn(request, env, "owner") && !(await signedIn(request, env, "her")) ? "/owner" : "/her", 302);
      if (path === "/clear-letters") return await clearLetters(request, env, url);
      return text("Not found", 404);
    } catch (error) {
      console.error("Request failed:", error?.message || "unknown error");
      return json({ error: "The post office had a problem. Please try again." }, 500);
    }
  }
};
