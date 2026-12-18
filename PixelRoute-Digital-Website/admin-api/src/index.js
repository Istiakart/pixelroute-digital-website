const SESSION_COOKIE = "__Host-pixelroute_admin";
const SESSION_DAYS = 7;
const PBKDF2_ITERATIONS = 310000;
const encoder = new TextEncoder();

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "referrer-policy": "same-origin",
      ...headers,
    },
  });
}

function secureEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function randomToken(bytes = 32) {
  const data = crypto.getRandomValues(new Uint8Array(bytes));
  return btoa(String.fromCharCode(...data)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function sha256(value) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function toBase64Url(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function hashPassword(password, salt = crypto.getRandomValues(new Uint8Array(16))) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS },
    key,
    256
  );
  return `pbkdf2-sha256$${PBKDF2_ITERATIONS}$${toBase64Url(salt)}$${toBase64Url(bits)}`;
}

async function verifyPassword(password, stored) {
  const [scheme, iterationsText, saltText, expected] = String(stored || "").split("$");
  if (scheme !== "pbkdf2-sha256" || !/^\d+$/.test(iterationsText) || !saltText || !expected) return false;
  const salt = Uint8Array.from(atob(saltText.replace(/-/g, "+").replace(/_/g, "/") + "==".slice((saltText.length + 2) % 4)), c => c.charCodeAt(0));
  const iterations = Number(iterationsText);
  if (iterations < 100000 || iterations > 1000000) return false;
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256);
  return secureEqual(toBase64Url(bits), expected);
}

function getCookie(request, name) {
  const cookie = request.headers.get("cookie") || "";
  for (const part of cookie.split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key === name) return rest.join("=");
  }
  return null;
}

function cookieHeader(value, maxAge) {
  return `${SESSION_COOKIE}=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

function clearCookie() {
  return `${SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`;
}

function sameOrigin(request) {
  const origin = request.headers.get("origin");
  if (!origin) return true;
  return origin === new URL(request.url).origin;
}

async function readJson(request, maxBytes = 12000) {
  const length = Number(request.headers.get("content-length") || 0);
  if (length > maxBytes) throw new Error("Request body too large");
  const text = await request.text();
  if (text.length > maxBytes) throw new Error("Request body too large");
  return JSON.parse(text || "{}");
}

async function requireSession(request, env, requireCsrf = false) {
  const token = getCookie(request, SESSION_COOKIE);
  if (!token) return { error: json({ error: "Authentication required" }, 401) };
  const tokenHash = await sha256(token);
  const row = await env.DB.prepare(
    `SELECT s.id AS session_id, s.csrf_token_hash, s.expires_at,
            a.id, a.email, a.display_name, a.role, a.is_active
     FROM admin_sessions s JOIN admins a ON a.id = s.admin_id
     WHERE s.token_hash = ? AND s.expires_at > ? AND a.is_active = 1`
  ).bind(tokenHash, new Date().toISOString()).first();
  if (!row) return { error: json({ error: "Session expired" }, 401, { "set-cookie": clearCookie() }) };

  if (requireCsrf) {
    const csrf = request.headers.get("x-csrf-token") || "";
    if (!csrf || !(await sha256(csrf)).includes(row.csrf_token_hash.slice(0, 64)) || !sameOrigin(request)) {
      return { error: json({ error: "Invalid CSRF token or request origin" }, 403) };
    }
  }
  return { admin: row };
}

async function handleSetup(request, env) {
  if (!env.DB || !env.ADMIN_SETUP_TOKEN) return json({ error: "Server setup is incomplete" }, 503);
  if (!sameOrigin(request)) return json({ error: "Invalid request origin" }, 403);
  const supplied = request.headers.get("x-admin-setup-token") || "";
  if (!secureEqual(supplied, env.ADMIN_SETUP_TOKEN)) return json({ error: "Invalid setup token" }, 403);

  const count = await env.DB.prepare("SELECT COUNT(*) AS count FROM admins").first();
  if (Number(count?.count || 0) > 0) return json({ error: "Initial setup is already complete" }, 409);

  let body;
  try { body = await readJson(request); } catch { return json({ error: "Invalid JSON or request too large" }, 400); }
  const email = String(body.email || "").trim().toLowerCase();
  const displayName = String(body.displayName || "Administrator").trim().slice(0, 80);
  const password = String(body.password || "");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return json({ error: "Enter a valid email address" }, 400);
  if (password.length < 12 || password.length > 128) return json({ error: "Password must be 12–128 characters" }, 400);

  const id = crypto.randomUUID();
  const passwordHash = await hashPassword(password);
  await env.DB.prepare(
    "INSERT INTO admins (id, email, password_hash, display_name, role) VALUES (?, ?, ?, ?, 'owner')"
  ).bind(id, email, passwordHash, displayName).run();

  return json({ success: true, message: "Owner account created. Remove ADMIN_SETUP_TOKEN after setup." }, 201);
}

async function handleLogin(request, env) {
  if (!sameOrigin(request)) return json({ error: "Invalid request origin" }, 403);
  let body;
  try { body = await readJson(request); } catch { return json({ error: "Invalid JSON or request too large" }, 400); }
  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");
  if (!email || !password || password.length > 128) return json({ error: "Invalid email or password" }, 400);

  const admin = await env.DB.prepare(
    "SELECT id, email, password_hash, display_name, role FROM admins WHERE email = ? COLLATE NOCASE AND is_active = 1"
  ).bind(email).first();
  if (!admin || !(await verifyPassword(password, admin.password_hash))) {
    return json({ error: "Invalid email or password" }, 401);
  }

  const rawToken = randomToken();
  const csrfToken = randomToken();
  const sessionId = crypto.randomUUID();
  const expiresAt = new Date(Date.now() + SESSION_DAYS * 86400000).toISOString();
  await env.DB.prepare(
    "INSERT INTO admin_sessions (id, admin_id, token_hash, csrf_token_hash, expires_at) VALUES (?, ?, ?, ?, ?)"
  ).bind(sessionId, admin.id, await sha256(rawToken), await sha256(csrfToken), expiresAt).run();
  await env.DB.prepare("UPDATE admins SET last_login_at = ? WHERE id = ?")
    .bind(new Date().toISOString(), admin.id).run();

  return json({
    success: true,
    admin: { id: admin.id, email: admin.email, displayName: admin.display_name, role: admin.role },
    csrfToken,
  }, 200, { "set-cookie": cookieHeader(rawToken, SESSION_DAYS * 86400) });
}

async function handleMe(request, env) {
  const auth = await requireSession(request, env);
  if (auth.error) return auth.error;
  return json({
    authenticated: true,
    admin: {
      id: auth.admin.id,
      email: auth.admin.email,
      displayName: auth.admin.display_name,
      role: auth.admin.role,
    },
  });
}

async function handleLogout(request, env) {
  const auth = await requireSession(request, env, true);
  if (auth.error) return auth.error;
  await env.DB.prepare("DELETE FROM admin_sessions WHERE id = ?").bind(auth.admin.session_id).run();
  return json({ success: true }, 200, { "set-cookie": clearCookie() });
}

async function handleDashboard(request, env) {
  const auth = await requireSession(request, env);
  if (auth.error) return auth.error;
  const [leads, services, projects, posts] = await Promise.all([
    env.DB.prepare("SELECT COUNT(*) AS total, SUM(CASE WHEN status = 'new' THEN 1 ELSE 0 END) AS new_count FROM leads").first(),
    env.DB.prepare("SELECT COUNT(*) AS total FROM services").first(),
    env.DB.prepare("SELECT COUNT(*) AS total FROM portfolio_projects").first(),
    env.DB.prepare("SELECT COUNT(*) AS total, SUM(CASE WHEN status = 'published' THEN 1 ELSE 0 END) AS published FROM blog_posts").first(),
  ]);
  return json({
    admin: { displayName: auth.admin.display_name },
    stats: {
      leads: Number(leads?.total || 0),
      newLeads: Number(leads?.new_count || 0),
      services: Number(services?.total || 0),
      portfolioProjects: Number(projects?.total || 0),
      blogPosts: Number(posts?.total || 0),
      publishedBlogPosts: Number(posts?.published || 0),
    },
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: { "allow": "GET, POST, OPTIONS" } });
    }
    if (url.pathname === "/api/health" && request.method === "GET") {
      return json({ ok: true, service: "pixelroute-digital-admin-api" });
    }
    if (!env.DB) return json({ error: "D1 binding DB is missing" }, 503);

    try {
      if (url.pathname === "/api/admin/setup" && request.method === "POST") return await handleSetup(request, env);
      if (url.pathname === "/api/admin/login" && request.method === "POST") return await handleLogin(request, env);
      if (url.pathname === "/api/admin/me" && request.method === "GET") return await handleMe(request, env);
      if (url.pathname === "/api/admin/logout" && request.method === "POST") return await handleLogout(request, env);
      if (url.pathname === "/api/admin/dashboard" && request.method === "GET") return await handleDashboard(request, env);
      return json({ error: "Not found" }, 404);
    } catch (error) {
      // Keep implementation details out of client responses; inspect Worker logs for diagnostics.
      console.error("Admin API error:", error);
      return json({ error: "Internal server error" }, 500);
    }
  },
};
