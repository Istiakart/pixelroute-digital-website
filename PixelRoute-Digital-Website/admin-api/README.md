# PixelRoute Digital Admin API (development)

This Worker is intentionally isolated from the existing static site. It is not deployed by this commit.

## Implemented endpoints

- `GET /api/health` — public health check.
- `POST /api/admin/setup` — one-time owner creation; requires the `x-admin-setup-token` header and refuses setup once an admin exists.
- `POST /api/admin/login` — verifies PBKDF2-SHA-256 password hashes and creates a server-side D1 session.
- `GET /api/admin/me` — returns the current authenticated admin.
- `POST /api/admin/logout` — deletes the current session; requires `x-csrf-token`.
- `GET /api/admin/dashboard` — authenticated summary counts.

## Required Cloudflare configuration

1. Create a separate Worker named `pixelroute-admin-api`; do not change the existing website Worker.
2. Set the Worker entry point to `src/index.js`.
3. Add a D1 binding named `DB` pointing to the existing `pixelroute-digital-db` database.
4. Add a Worker secret named `ADMIN_SETUP_TOKEN` with a long, random, one-time value. Never commit this value or send it in chat.
5. Deploy only after reviewing the Worker configuration and binding.

## One-time owner setup

Send a same-origin HTTPS POST to `/api/admin/setup` with:
- Header: `x-admin-setup-token: <the secret configured in Cloudflare>`
- JSON body: `{"email":"your-admin-email","displayName":"Administrator","password":"a-unique-password-at-least-12-characters"}`

After the first owner is created, remove the `ADMIN_SETUP_TOKEN` secret from the Worker settings. The endpoint also checks the admins table and cannot create another initial owner.

## Login and session

POST JSON `{"email":"...","password":"..."}` to `/api/admin/login`. The Worker sets a Secure, HttpOnly, SameSite=Strict cookie and returns a CSRF token. Keep the CSRF token in memory in the admin UI and send it as `x-csrf-token` on state-changing authenticated requests.

## Current scope and limitations

This is the first backend milestone only. It does not yet implement CRUD endpoints for services, portfolio, pricing, leads, blog, settings, or media. It does not configure a frontend, custom domain, rate limiting, monitoring, or production deployment. Add rate limiting at Cloudflare before exposing login publicly. The existing public website and `main` branch remain untouched.
