const JSON_HEADERS = { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" };
const SESSION_TTL_SECONDS = 60 * 60 * 8;
const encoder = new TextEncoder();

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), { status, headers: { ...JSON_HEADERS, ...headers } });
}
function randomBytes(length = 32) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}
function toBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function fromBase64Url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((value.length + 3) % 4);
  return Uint8Array.from(atob(base64), c => c.charCodeAt(0));
}
async function sha256(value) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(value)));
}
async function passwordHash(password, saltBytes = randomBytes(16)) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: saltBytes, iterations: 310000, hash: "SHA-256" }, key, 256);
  return { salt: toBase64Url(saltBytes), hash: toBase64Url(new Uint8Array(bits)) };
}
async function verifyPassword(password, salt, expected) {
  const result = await passwordHash(password, fromBase64Url(salt));
  const a = encoder.encode(result.hash);
  const b = encoder.encode(expected);
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
function parseCookies(request) {
  return Object.fromEntries((request.headers.get("Cookie") || "").split(";").map(v => v.trim()).filter(Boolean).map(v => {
    const i = v.indexOf("=");
    return [v.slice(0, i), decodeURIComponent(v.slice(i + 1))];
  }));
}
function cookie(name, value, maxAge) {
  return `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}
function clearCookie(name) {
  return `${name}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`;
}
async function readJson(request, maxBytes = 20000) {
  const length = Number(request.headers.get("Content-Length") || 0);
  if (length > maxBytes) throw new Error("Request too large");
  const text = await request.text();
  if (text.length > maxBytes) throw new Error("Request too large");
  return JSON.parse(text || "{}");
}
function validEmail(email) {
  return typeof email === "string" && email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}
function sameOrigin(request) {
  const origin = request.headers.get("Origin");
  if (!origin) return true;
  return origin === new URL(request.url).origin;
}
async function createSession(db, adminId) {
  const rawToken = toBase64Url(randomBytes(32));
  const rawCsrf = toBase64Url(randomBytes(32));
  const tokenHash = toBase64Url(await sha256(rawToken));
  const csrfHash = toBase64Url(await sha256(rawCsrf));
  const id = crypto.randomUUID();
  await db.prepare("INSERT INTO admin_sessions (id, admin_id, token_hash, csrf_token_hash, expires_at) VALUES (?, ?, ?, ?, datetime('now', ?))")
    .bind(id, adminId, tokenHash, csrfHash, `+${SESSION_TTL_SECONDS} seconds`).run();
  return { rawToken, rawCsrf };
}
async function getSession(request, env) {
  const token = parseCookies(request).prd_admin_session;
  if (!token) return null;
  const tokenHash = toBase64Url(await sha256(token));
  const row = await env.DB.prepare(
    "SELECT s.id AS session_id, s.csrf_token_hash, a.id, a.email, a.display_name, a.role FROM admin_sessions s JOIN admins a ON a.id = s.admin_id WHERE s.token_hash = ? AND s.expires_at > datetime('now') AND a.is_active = 1"
  ).bind(tokenHash).first();
  return row || null;
}
async function requireCsrf(request, session) {
  const token = request.headers.get("X-CSRF-Token");
  if (!token) return false;
  const hash = toBase64Url(await sha256(token));
  return hash === session.csrf_token_hash;
}
async function handleAuth(request, env, url) {
  if (!env.DB || !env.SESSION_SECRET) return json({ error: "Worker is missing required bindings or secrets." }, 500);
  if (request.method === "POST" && url.pathname === "/api/auth/setup") {
    let body;
    try { body = await readJson(request); } catch { return json({ error: "Invalid JSON or request too large." }, 400); }
    if (!env.BOOTSTRAP_SECRET) return json({ error: "Initial setup is not enabled. Configure BOOTSTRAP_SECRET first." }, 503);
    if (!body.setupSecret || body.setupSecret !== env.BOOTSTRAP_SECRET) return json({ error: "Invalid setup authorization." }, 403);
    if (!validEmail(body.email) || typeof body.password !== "string" || body.password.length < 14 || body.password.length > 128) {
      return json({ error: "Provide a valid email and a password of 14–128 characters." }, 400);
    }
    const count = await env.DB.prepare("SELECT COUNT(*) AS count FROM admins").first();
    if (Number(count?.count || 0) !== 0) return json({ error: "Initial admin has already been created." }, 409);
    const { salt, hash } = await passwordHash(body.password);
    const adminId = crypto.randomUUID();
    try {
      await env.DB.prepare("INSERT INTO admins (id, email, password_hash, display_name, role) VALUES (?, ?, ?, ?, 'owner')")
        .bind(adminId, body.email.trim(), `pbkdf2-sha256$${salt}$${hash}`, (body.displayName || "Administrator").slice(0, 80)).run();
    } catch { return json({ error: "Could not create admin. The email may already be in use." }, 409); }
    const session = await createSession(env.DB, adminId);
    return json({ ok: true, admin: { email: body.email.trim(), role: "owner" }, csrfToken: session.rawCsrf }, 201, {
      "set-cookie": cookie("prd_admin_session", session.rawToken, SESSION_TTL_SECONDS)
    });
  }
  if (request.method === "POST" && url.pathname === "/api/auth/login") {
    let body;
    try { body = await readJson(request); } catch { return json({ error: "Invalid JSON or request too large." }, 400); }
    if (!validEmail(body.email) || typeof body.password !== "string") return json({ error: "Invalid email or password." }, 400);
    const admin = await env.DB.prepare("SELECT id, email, password_hash, display_name, role FROM admins WHERE email = ? COLLATE NOCASE AND is_active = 1")
      .bind(body.email.trim()).first();
    if (!admin) return json({ error: "Invalid email or password." }, 401);
    const parts = admin.password_hash.split("$");
    if (parts.length !== 3 || parts[0] !== "pbkdf2-sha256" || !(await verifyPassword(body.password, parts[1], parts[2]))) {
      return json({ error: "Invalid email or password." }, 401);
    }
    const session = await createSession(env.DB, admin.id);
    await env.DB.prepare("UPDATE admins SET last_login_at = datetime('now'), updated_at = datetime('now') WHERE id = ?").bind(admin.id).run();
    return json({ ok: true, admin: { email: admin.email, displayName: admin.display_name, role: admin.role }, csrfToken: session.rawCsrf }, 200, {
      "set-cookie": cookie("prd_admin_session", session.rawToken, SESSION_TTL_SECONDS)
    });
  }
  if (request.method === "GET" && url.pathname === "/api/auth/me") {
    const session = await getSession(request, env);
    if (!session) return json({ authenticated: false }, 401);
    const csrfToken = request.headers.get("X-CSRF-Token") || "";
    return json({ authenticated: true, admin: { email: session.email, displayName: session.display_name, role: session.role }, csrfToken });
  }
  if (request.method === "POST" && url.pathname === "/api/auth/logout") {
    const session = await getSession(request, env);
    if (session) {
      if (!(await requireCsrf(request, session))) return json({ error: "Invalid CSRF token." }, 403);
      await env.DB.prepare("DELETE FROM admin_sessions WHERE id = ?").bind(session.session_id).run();
    }
    return json({ ok: true }, 200, { "set-cookie": clearCookie("prd_admin_session") });
  }
  return null;
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!["GET", "POST", "PATCH", "DELETE"].includes(request.method)) return json({ error: "Method not allowed." }, 405, { Allow: "GET, POST, PATCH, DELETE" });
    if (!sameOrigin(request)) return json({ error: "Cross-origin request blocked." }, 403);
    try {
      if (url.pathname.startsWith("/api/auth/")) {
        const response = await handleAuth(request, env, url);
        if (response) return response;
      }
      if (url.pathname === "/api/health" && request.method === "GET") {
        return json({ ok: true, service: "PixelRoute Digital Admin API", databaseConfigured: Boolean(env.DB), sessionSecretConfigured: Boolean(env.SESSION_SECRET) });
      }
      if (url.pathname === "/api/db-check" && request.method === "GET") {
        if (!env.DB) return json({ ok: false, error: "D1 binding DB is missing." }, 500);
        const result = await env.DB.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").all();
        return json({ ok: true, tables: (result.results || []).map(row => row.name) });
      }
      return json({ error: "Not found." }, 404);
    } catch (error) {
      return json({ error: "Internal server error." }, 500);
    }
  }
};