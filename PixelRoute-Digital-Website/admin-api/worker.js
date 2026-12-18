const JSON_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer"
};

const SESSION_TTL_SECONDS = 8 * 60 * 60;
const LOGIN_WINDOW_MINUTES = 15;
const LOGIN_MAX_ATTEMPTS = 8;
const encoder = new TextEncoder();

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...JSON_HEADERS, ...headers }
  });
}

function randomBytes(length = 32) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

function toBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((value.length + 3) % 4);
  return Uint8Array.from(atob(base64), c => c.charCodeAt(0));
}

async function sha256(value) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(value)));
}

async function keyedHash(secret, value) {
  const key = await crypto.subtle.importKey(
    "raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(value)));
}

function constantTimeEqual(a, b) {
  const left = encoder.encode(String(a));
  const right = encoder.encode(String(b));
  let diff = left.length ^ right.length;
  const length = Math.max(left.length, right.length);
  for (let i = 0; i < length; i++) diff |= (left[i] || 0) ^ (right[i] || 0);
  return diff === 0;
}

async function passwordHash(password, saltBytes = randomBytes(16)) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: saltBytes, iterations: 310000, hash: "SHA-256" }, key, 256
  );
  return { salt: toBase64Url(saltBytes), hash: toBase64Url(new Uint8Array(bits)) };
}

async function verifyPassword(password, salt, expected) {
  const result = await passwordHash(password, fromBase64Url(salt));
  return constantTimeEqual(result.hash, expected);
}

function parseCookies(request) {
  const result = {};
  for (const part of (request.headers.get("Cookie") || "").split(";")) {
    const index = part.indexOf("=");
    if (index < 1) continue;
    const key = part.slice(0, index).trim();
    try { result[key] = decodeURIComponent(part.slice(index + 1).trim()); } catch {}
  }
  return result;
}

function sessionCookie(value, maxAge = SESSION_TTL_SECONDS) {
  return `prd_admin_session=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=${maxAge}`;
}

function clearSessionCookie() {
  return "prd_admin_session=; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=0";
}

async function readJson(request, maxBytes = 20000) {
  const contentLength = Number(request.headers.get("Content-Length") || 0);
  if (contentLength > maxBytes) throw new Error("Request too large");
  const raw = await request.text();
  if (encoder.encode(raw).byteLength > maxBytes) throw new Error("Request too large");
  return JSON.parse(raw || "{}");
}

function validEmail(email) {
  return typeof email === "string" && email.length <= 254 &&
    /^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email);
}

function corsHeaders(request, env) {
  const origin = request.headers.get("Origin");
  if (!origin || !env.ADMIN_ORIGIN || origin !== env.ADMIN_ORIGIN) return {};
  return {
    "access-control-allow-origin": env.ADMIN_ORIGIN,
    "access-control-allow-credentials": "true",
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-allow-headers": "Content-Type, X-CSRF-Token",
    "access-control-max-age": "600",
    "vary": "Origin"
  };
}

function originAllowed(request, env) {
  const origin = request.headers.get("Origin");
  const referer = request.headers.get("Referer");
  const allowed = Boolean(env.ADMIN_ORIGIN);
  if (!allowed) return false;
  if (origin) return origin === env.ADMIN_ORIGIN;
  if (["POST", "PATCH", "DELETE"].includes(request.method)) {
    if (!referer) return false;
    try { return new URL(referer).origin === env.ADMIN_ORIGIN; } catch { return false; }
  }
  return true;
}

async function createSession(db, adminId, secret) {
  const rawToken = toBase64Url(randomBytes(32));
  const rawCsrf = toBase64Url(randomBytes(32));
  const tokenHash = toBase64Url(await keyedHash(secret, `session:${rawToken}`));
  const csrfHash = toBase64Url(await keyedHash(secret, `csrf:${rawCsrf}`));
  const id = crypto.randomUUID();

  await db.prepare(
    "INSERT INTO admin_sessions (id, admin_id, token_hash, csrf_token_hash, expires_at) VALUES (?, ?, ?, ?, datetime('now', ?))"
  ).bind(id, adminId, tokenHash, csrfHash, `+${SESSION_TTL_SECONDS} seconds`).run();

  return { rawToken, rawCsrf };
}

async function getSession(request, env) {
  const token = parseCookies(request).prd_admin_session;
  if (!token || token.length > 200) return null;
  const tokenHash = toBase64Url(await keyedHash(env.SESSION_SECRET, `session:${token}`));
  return await env.DB.prepare(
    `SELECT s.id AS session_id, s.csrf_token_hash, a.id, a.email, a.display_name, a.role
     FROM admin_sessions s JOIN admins a ON a.id = s.admin_id
     WHERE s.token_hash = ? AND s.expires_at > datetime('now') AND a.is_active = 1`
  ).bind(tokenHash).first();
}

async function validCsrf(request, session, env) {
  const token = request.headers.get("X-CSRF-Token");
  if (!token || token.length > 200) return false;
  const hash = toBase64Url(await keyedHash(env.SESSION_SECRET, `csrf:${token}`));
  return constantTimeEqual(hash, session.csrf_token_hash);
}

async function rotateCsrf(db, session, secret) {
  const token = toBase64Url(randomBytes(32));
  const hash = toBase64Url(await keyedHash(secret, `csrf:${token}`));
  await db.prepare("UPDATE admin_sessions SET csrf_token_hash = ?, last_seen_at = datetime('now') WHERE id = ?")
    .bind(hash, session.session_id).run();
  return token;
}

async function ensureLoginAttemptsTable(db) {
  await db.prepare(`CREATE TABLE IF NOT EXISTS admin_login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT NOT NULL,
    attempted_at TEXT NOT NULL DEFAULT (datetime('now'))
  )`).run();
  await db.prepare("CREATE INDEX IF NOT EXISTS idx_admin_login_attempts_ip_time ON admin_login_attempts(ip_address, attempted_at)").run();
}

async function loginIsLimited(db, ip) {
  await ensureLoginAttemptsTable(db);
  const row = await db.prepare(
    "SELECT COUNT(*) AS count FROM admin_login_attempts WHERE ip_address = ? AND attempted_at > datetime('now', ?)"
  ).bind(ip, `-${LOGIN_WINDOW_MINUTES} minutes`).first();
  return Number(row?.count || 0) >= LOGIN_MAX_ATTEMPTS;
}

async function recordLoginFailure(db, ip) {
  await db.prepare("INSERT INTO admin_login_attempts (ip_address) VALUES (?)").bind(ip).run();
  await db.prepare("DELETE FROM admin_login_attempts WHERE attempted_at < datetime('now', '-1 day')").run();
}

async function handleAuth(request, env, url) {
  if (!env.DB || !env.SESSION_SECRET) {
    return json({ error: "Worker configuration is incomplete." }, 500);
  }

  if (request.method === "POST" && url.pathname === "/api/auth/setup") {
    let body;
    try { body = await readJson(request); } catch {
      return json({ error: "Invalid JSON or request too large." }, 400);
    }

    if (!env.BOOTSTRAP_SECRET) return json({ error: "Initial setup is disabled until BOOTSTRAP_SECRET is configured." }, 503);
    if (typeof body.setupSecret !== "string" ||
        !constantTimeEqual(
          toBase64Url(await keyedHash(env.SESSION_SECRET, body.setupSecret)),
          toBase64Url(await keyedHash(env.SESSION_SECRET, env.BOOTSTRAP_SECRET))
        )) {
      return json({ error: "Invalid setup authorization." }, 403);
    }

    if (!validEmail(body.email) || typeof body.password !== "string" ||
        body.password.length < 14 || body.password.length > 128) {
      return json({ error: "Use a valid email and a password of 14–128 characters." }, 400);
    }

    const { salt, hash } = await passwordHash(body.password);
    const adminId = crypto.randomUUID();
    const email = body.email.trim().toLowerCase();
    const displayName = typeof body.displayName === "string" && body.displayName.trim()
      ? body.displayName.trim().slice(0, 80) : "Administrator";

    // The singleton setup row makes concurrent first-admin requests mutually exclusive.
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS admin_setup_lock (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      admin_id TEXT NOT NULL UNIQUE,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    )`).run();

    try {
      const results = await env.DB.batch([
        env.DB.prepare(
          "INSERT INTO admin_setup_lock (id, admin_id) SELECT 1, ? WHERE NOT EXISTS (SELECT 1 FROM admins) AND NOT EXISTS (SELECT 1 FROM admin_setup_lock)"
        ).bind(adminId),
        env.DB.prepare(
          "INSERT INTO admins (id, email, password_hash, display_name, role) SELECT ?, ?, ?, ?, 'owner' WHERE EXISTS (SELECT 1 FROM admin_setup_lock WHERE id = 1 AND admin_id = ?)"
        ).bind(adminId, email, `pbkdf2-sha256$${salt}$${hash}`, displayName, adminId)
      ]);
      if (Number(results[0]?.meta?.changes || 0) !== 1 || Number(results[1]?.meta?.changes || 0) !== 1) {
        return json({ error: "Initial admin setup has already been completed." }, 409);
      }
    } catch {
      return json({ error: "Could not create the initial admin. Check the database schema and email." }, 409);
    }

    const session = await createSession(env.DB, adminId, env.SESSION_SECRET);
    return json(
      { ok: true, admin: { email, displayName, role: "owner" }, csrfToken: session.rawCsrf },
      201,
      { "set-cookie": sessionCookie(session.rawToken) }
    );
  }

  if (request.method === "POST" && url.pathname === "/api/auth/login") {
    let body;
    try { body = await readJson(request); } catch {
      return json({ error: "Invalid JSON or request too large." }, 400);
    }
    if (!validEmail(body.email) || typeof body.password !== "string" || body.password.length > 128) {
      return json({ error: "Invalid email or password." }, 400);
    }

    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    if (await loginIsLimited(env.DB, ip)) {
      return json({ error: "Too many login attempts. Try again in 15 minutes." }, 429);
    }

    const admin = await env.DB.prepare(
      "SELECT id, email, password_hash, display_name, role FROM admins WHERE email = ? COLLATE NOCASE AND is_active = 1"
    ).bind(body.email.trim()).first();

    let passwordOk = false;
    if (admin) {
      const parts = admin.password_hash.split("$");
      if (parts.length === 3 && parts[0] === "pbkdf2-sha256") {
        passwordOk = await verifyPassword(body.password, parts[1], parts[2]);
      }
    }

    if (!admin || !passwordOk) {
      await recordLoginFailure(env.DB, ip);
      return json({ error: "Invalid email or password." }, 401);
    }

    await env.DB.prepare("DELETE FROM admin_login_attempts WHERE ip_address = ?").bind(ip).run();
    const session = await createSession(env.DB, admin.id, env.SESSION_SECRET);
    await env.DB.prepare("UPDATE admins SET last_login_at = datetime('now'), updated_at = datetime('now') WHERE id = ?")
      .bind(admin.id).run();

    return json(
      { ok: true, admin: { email: admin.email, displayName: admin.display_name, role: admin.role }, csrfToken: session.rawCsrf },
      200,
      { "set-cookie": sessionCookie(session.rawToken) }
    );
  }

  if (request.method === "GET" && url.pathname === "/api/auth/me") {
    const session = await getSession(request, env);
    if (!session) return json({ authenticated: false }, 401);
    return json({
      authenticated: true,
      admin: { email: session.email, displayName: session.display_name, role: session.role }
    });
  }

  if (request.method === "POST" && url.pathname === "/api/auth/csrf") {
    const session = await getSession(request, env);
    if (!session) return json({ error: "Authentication required." }, 401);
    const csrfToken = await rotateCsrf(env.DB, session, env.SESSION_SECRET);
    return json({ ok: true, csrfToken });
  }

  if (request.method === "POST" && url.pathname === "/api/auth/logout") {
    const session = await getSession(request, env);
    if (session) {
      if (!(await validCsrf(request, session, env))) return json({ error: "Invalid CSRF token." }, 403);
      await env.DB.prepare("DELETE FROM admin_sessions WHERE id = ?").bind(session.session_id).run();
    }
    return json({ ok: true }, 200, { "set-cookie": clearSessionCookie() });
  }

  return null;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const cors = corsHeaders(request, env);

    if (request.method === "OPTIONS") {
      if (!env.ADMIN_ORIGIN || request.headers.get("Origin") !== env.ADMIN_ORIGIN) {
        return json({ error: "Origin not allowed." }, 403);
      }
      return new Response(null, { status: 204, headers: cors });
    }

    if (!["GET", "POST", "PATCH", "DELETE"].includes(request.method)) {
      return json({ error: "Method not allowed." }, 405, { Allow: "GET, POST, PATCH, DELETE" });
    }

    if (!originAllowed(request, env)) return json({ error: "Cross-origin request blocked." }, 403);

    try {
      if (url.pathname.startsWith("/api/auth/")) {
        const response = await handleAuth(request, env, url);
        if (response) {
          for (const [key, value] of Object.entries(cors)) response.headers.set(key, value);
          return response;
        }
      }

      if (url.pathname === "/api/health" && request.method === "GET") {
        return json({
          ok: true,
          service: "PixelRoute Digital Admin API",
          databaseConfigured: Boolean(env.DB),
          sessionSecretConfigured: Boolean(env.SESSION_SECRET),
          adminOriginConfigured: Boolean(env.ADMIN_ORIGIN)
        }, 200, cors);
      }

      if (url.pathname === "/api/db-check" && request.method === "GET") {
        if (!env.DB) return json({ ok: false, error: "D1 binding DB is missing." }, 500, cors);
        const result = await env.DB.prepare(
          "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
        ).all();
        return json({ ok: true, tables: (result.results || []).map(row => row.name) }, 200, cors);
      }

      return json({ error: "Not found." }, 404, cors);
    } catch {
      return json({ error: "Internal server error." }, 500, cors);
    }
  }
};
