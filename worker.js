// PyHost Cloud v5.6 — Cloudflare Worker (API; index.html is a static asset)
// ENTERPRISE BUILD — auto-migrates old D1 databases, resilient admin login,
// 3-step serial ad rotation (Monetag → Smart Link → Custom Ads) + Custom Ads CRUD.
// v5.6: Smart Link runs in a REAL in-app browser — the sponsor page is loaded
//       DIRECTLY by the visitor's own device inside a hardened sandboxed frame
//       (no proxy → no "Anonymous Proxy detected." flag; real IP / UA / client
//       hints / fingerprint → impressions count). Sandbox omits allow-popups
//       and allow-top-navigation, so every hop and click stays in the frame
//       and the app can never be escaped. Client Hints are delegated so the
//       network sees exactly the headers a top-level visit sends.
// v5.3: admin master switches for ALL four ad systems (banners / monetag /
//       smart link / custom ads) + custom-ad CTA button name (button_text).

const CONFIG_KEYS = new Set([
  'top_banner_code', 'bottom_banner_code', 'banner_rotation_sec',
  'gateway_ad_url', 'gateway_timer_sec',
  // v5.3 master switches — '1' = on (default), '0' = off (admin-controlled)
  'banners_enabled', 'monetag_enabled', 'smartlink_enabled', 'customads_enabled',
]);
const URL_KEYS = new Set(['gateway_ad_url']);
const LONG_KEYS = new Set(['top_banner_code', 'bottom_banner_code']);
const SESSION_TTL = 12 * 3600;
const ACTIVE_WINDOW = 300;          // seconds a heartbeat counts as "active"
const LOGIN_MAX = 5, LOGIN_WINDOW = 900;
const DEFAULT_ADMIN_PASSWORD = 'pyhost2026';   // used only when no secret AND no hash is configured

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Tg-Init',
  'Access-Control-Max-Age': '86400',
};
const json = (data, status = 200, extra = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...CORS, ...extra },
  });
const now = () => Math.floor(Date.now() / 1000);

/* ────────────────────────────────────────────────────────────────
   AUTO-MIGRATION — makes the Worker work on ANY existing D1 state
   (old v5 draft schema, partially created DB, or fresh empty DB).
   Idempotent: safe to run on every cold start. Runs once per isolate.
   ──────────────────────────────────────────────────────────────── */
let _schemaReady = false;
async function ensureSchema(env) {
  if (_schemaReady) return;
  const DDL = [
    `CREATE TABLE IF NOT EXISTS stats (
       id          INTEGER PRIMARY KEY CHECK (id = 1),
       page_views  INTEGER NOT NULL DEFAULT 0,
       views_today INTEGER NOT NULL DEFAULT 0,
       ad_views    INTEGER NOT NULL DEFAULT 0,
       deploys     INTEGER NOT NULL DEFAULT 0,
       ad_seq      INTEGER NOT NULL DEFAULT 0,
       today       TEXT    NOT NULL DEFAULT ''
     )`,
    `INSERT OR IGNORE INTO stats (id) VALUES (1)`,
    `CREATE TABLE IF NOT EXISTS ad_config (key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT '')`,
    `CREATE TABLE IF NOT EXISTS admin_sessions (token TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)`,
    `CREATE TABLE IF NOT EXISTS presence (sid TEXT PRIMARY KEY, seen INTEGER NOT NULL)`,
    `CREATE INDEX IF NOT EXISTS idx_presence_seen ON presence(seen)`,
    `CREATE TABLE IF NOT EXISTS rate_limit (k TEXT PRIMARY KEY, n INTEGER NOT NULL, reset_at INTEGER NOT NULL)`,
    // v5.1 — admin-managed custom ads shown as the 3rd step of the Watch-Ad serial
    `CREATE TABLE IF NOT EXISTS custom_ads (
       id          INTEGER PRIMARY KEY AUTOINCREMENT,
       name        TEXT    NOT NULL DEFAULT '',
       media_type  TEXT    NOT NULL DEFAULT 'image',
       media_url   TEXT    NOT NULL DEFAULT '',
       description TEXT    NOT NULL DEFAULT '',
       target_url  TEXT    NOT NULL DEFAULT '',
       timer_sec   INTEGER NOT NULL DEFAULT 15,
       is_active   INTEGER NOT NULL DEFAULT 1,
       sort_order  INTEGER NOT NULL DEFAULT 0,
       created_at  INTEGER NOT NULL DEFAULT 0,
       updated_at  INTEGER NOT NULL DEFAULT 0
     )`,
  ];
  for (const sql of DDL) await env.DB.prepare(sql).run();

  // Older databases may miss columns added later in v5 — add them.
  // ALTER on a column that already exists throws "duplicate column" → ignored.
  const ALTERS = [
    `ALTER TABLE stats ADD COLUMN views_today INTEGER NOT NULL DEFAULT 0`,
    `ALTER TABLE stats ADD COLUMN ad_seq INTEGER NOT NULL DEFAULT 0`,
    `ALTER TABLE stats ADD COLUMN today TEXT NOT NULL DEFAULT ''`,
    // Old admin_sessions had (token, created_at) — add expires_at; old rows
    // get 0 (= already expired), new logins insert real expiry timestamps.
    `ALTER TABLE admin_sessions ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0`,
    // v5.3 — custom-ad CTA button name (admin-set label of the big green button)
    `ALTER TABLE custom_ads ADD COLUMN button_text TEXT NOT NULL DEFAULT ''`,
  ];
  for (const sql of ALTERS) {
    try { await env.DB.prepare(sql).run(); }
    catch (e) {
      const m = String((e && e.message) || e);
      if (!/duplicate column|already exists/i.test(m)) throw e;
    }
  }

  // Seed default config rows (never overwrites existing values)
  const defaults = [
    ['top_banner_code', ''], ['bottom_banner_code', ''], ['banner_rotation_sec', '5'],
    ['gateway_ad_url', ''], ['gateway_timer_sec', '15'],
    ['admin_password_hash', ''],
    // v5.3 master switches default to ON (any value other than '0' counts as on)
    ['banners_enabled', '1'], ['monetag_enabled', '1'],
    ['smartlink_enabled', '1'], ['customads_enabled', '1'],
  ];
  await env.DB.batch(defaults.map(([k, v]) =>
    env.DB.prepare('INSERT OR IGNORE INTO ad_config (key, value) VALUES (?, ?)').bind(k, v)));

  _schemaReady = true;
}

async function sha256Hex(s) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

// Constant-time compare via SHA-256 digests
async function safeEqual(a, b) {
  const enc = new TextEncoder();
  const [x, y] = await Promise.all([
    crypto.subtle.digest('SHA-256', enc.encode(a)),
    crypto.subtle.digest('SHA-256', enc.encode(b)),
  ]);
  const xa = new Uint8Array(x), ya = new Uint8Array(y);
  let diff = 0;
  for (let i = 0; i < xa.length; i++) diff |= xa[i] ^ ya[i];
  return diff === 0;
}

/* Admin password resolution order:
   1. ADMIN_PASSWORD secret (set with `wrangler secret put`) — wins if present
   2. admin_password_hash in ad_config (settable from the admin panel)
   3. Built-in default password (documented in SETUP.md) so the owner is
      never locked out of a fresh deployment */
async function getAuth(env) {
  if (env.ADMIN_PASSWORD && String(env.ADMIN_PASSWORD).trim())
    return { mode: 'secret', expected: String(env.ADMIN_PASSWORD) };
  try {
    const row = await env.DB.prepare("SELECT value FROM ad_config WHERE key = 'admin_password_hash'").first();
    if (row && row.value) return { mode: 'hash', expected: String(row.value).toLowerCase() };
  } catch (e) { /* fall through to default */ }
  return { mode: 'default', expected: DEFAULT_ADMIN_PASSWORD };
}

async function touchPresence(env, sid) {
  const t = now();
  await env.DB.prepare(
    'INSERT INTO presence (sid, seen) VALUES (?1, ?2) ON CONFLICT(sid) DO UPDATE SET seen = ?2').bind(sid, t).run();
  if (Math.random() < 0.05) await env.DB.prepare('DELETE FROM presence WHERE seen < ?').bind(t - 3600).run();
}

async function verifyAdmin(request, env) {
  const token = (request.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '').trim();
  if (!token) return false;
  const row = await env.DB.prepare('SELECT expires_at FROM admin_sessions WHERE token = ?').bind(token).first();
  return !!row && row.expires_at > now();
}

// Telegram Mini App initData check. Enforced only when BOT_TOKEN secret is set.
async function verifyTelegram(request, env) {
  if (!env.BOT_TOKEN) return true;
  const initData = request.headers.get('X-Tg-Init') || '';
  const p = new URLSearchParams(initData);
  const hash = p.get('hash');
  if (!hash) return false;
  p.delete('hash');
  const authDate = parseInt(p.get('auth_date') || '0', 10);
  if (!authDate || now() - authDate > 86400) return false;
  const data = [...p.entries()].map(([k, v]) => `${k}=${v}`).sort().join('\n');
  const enc = new TextEncoder();
  const hmac = async (keyBytes, msg) => {
    const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(msg)));
  };
  const secret = await hmac(enc.encode('WebAppData'), env.BOT_TOKEN);
  const sig = await hmac(secret, data);
  const hex = [...sig].map((b) => b.toString(16).padStart(2, '0')).join('');
  return safeEqual(hex, hash);
}

/* ════════════════════════════════════════════════════════════════
   v5.6 — SMART LINK STRATEGY (in-app browser, device-direct)
   ────────────────────────────────────────────────────────────────
   Lab-proven conclusions across v5.2–v5.6:
   • a SERVER-SIDE proxy can never work — Monetag answers any proxy
     fetch with "Anonymous Proxy detected." and Adsterra serves
     datacenter-divergent chains (that was the black screen);
   • a TOP-LEVEL handoff can never work — the visitor cannot come
     back from the app's own browser screen (that was v5.5);
   • the answer is the DEVICE-DIRECT sandboxed frame: the visitor's
     own device fetches the sponsor page (real IP / UA / client
     hints / cookies → anti-fraud passes, impressions count) while
     the sandbox (no popups, no top-navigation) makes escaping the
     app physically impossible — every hop and click re-loads INSIDE
     the same viewer. index.html builds that viewer: countdown
     home-bar on top, ✕ / CONTINUE at the bottom after the timer,
     no other controls. The worker serves /api/* + static assets
     exactly as before; public/_headers caches index.html.
   ════════════════════════════════════════════════════════════════ */

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    if (method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    if (!path.startsWith('/api/')) {
      if (env.ASSETS) return env.ASSETS.fetch(request);
      return json({ ok: false, error: 'not_found' }, 404);
    }
    if (!env.DB) return json({ ok: false, error: 'db_not_bound' }, 500,
      { 'X-PyHost-Hint': 'D1 binding DB missing - check wrangler.toml database_id' });

    try {
      // Make sure the schema exists / is migrated before any query runs.
      await ensureSchema(env);

      // ───────── Diagnostics ─────────
      if (path === '/api/health' && method === 'GET') {
        return json({ ok: true, db: true, schema: 'ok', time: new Date().toISOString() });
      }

      // ───────── Public ─────────
      if (path === '/api/config' && method === 'GET') {
        const { results } = await env.DB.prepare('SELECT key, value FROM ad_config').all();
        const cfg = {};
        for (const r of results) if (CONFIG_KEYS.has(r.key)) cfg[r.key] = r.value;
        // v5.3: no-store so the admin master switches apply on the very next
        // app open (a 30s cache made "switch off" feel broken for up to 30s)
        return json(cfg, 200, { 'Cache-Control': 'no-store' });
      }

      if (path === '/api/stats' && method === 'GET') {
        const row = await env.DB.prepare('SELECT * FROM stats WHERE id = 1').first();
        const active = await env.DB.prepare('SELECT COUNT(*) AS c FROM presence WHERE seen > ?')
          .bind(now() - ACTIVE_WINDOW).first();
        const today = new Date().toISOString().slice(0, 10);
        return json({
          page_views: row.page_views,
          views_today: row.today === today ? row.views_today : 0,
          ad_views: row.ad_views,
          deploys: row.deploys,
          active_now: active?.c || 0,
        });
      }

      // v5.1 serial ad rotation — ONE global queue served to every visitor in order:
      //   Monetag → Smart Link (gateway) → Custom Ad 1 → Custom Ad 2 → … → back to Monetag
      // v5.3: every step honours its admin master switch (banners / monetag /
      // smartlink / customads — '0' = off). A step that is switched off is skipped
      // entirely; with everything off the app continues straight to deployment.
      if (path === '/api/ad/next' && method === 'POST') {
        if (!(await verifyTelegram(request, env))) return json({ ok: false, error: 'bad_init_data' }, 403);
        const { results } = await env.DB.prepare(
          "SELECT key, value FROM ad_config WHERE key IN ('gateway_ad_url','gateway_timer_sec',"+
          "'monetag_enabled','smartlink_enabled','customads_enabled')").all();
        const c = Object.fromEntries(results.map((r) => [r.key, r.value]));
        const on = (k) => c[k] !== '0';                    // unset or '1' → enabled
        const queue = [];
        if (on('monetag_enabled')) queue.push({ type: 'monetag' });
        if (on('smartlink_enabled') && c.gateway_ad_url)
          queue.push({
            type: 'gateway', url: c.gateway_ad_url,
            timer: Math.min(60, Math.max(5, parseInt(c.gateway_timer_sec || '15', 10) || 15)),
          });
        if (on('customads_enabled')) {
          const ads = await env.DB.prepare(
            'SELECT id, name, media_type, media_url, description, target_url, button_text, timer_sec\n'+
            'FROM custom_ads WHERE is_active = 1 ORDER BY sort_order, id').all();
          for (const a of ads.results)
            queue.push({
              type: 'custom',
              ad: {
                id: a.id, name: a.name, media_type: a.media_type, media_url: a.media_url,
                description: a.description, target_url: a.target_url,
                button_text: String(a.button_text || '').slice(0, 40),
                timer: Math.min(60, Math.max(5, a.timer_sec || 15)),
              },
            });
        }
        if (!queue.length) return json({ type: 'none' });  // every ad system switched off
        if (queue.length === 1 && queue[0].type === 'monetag') return json({ type: 'monetag' });
        const row = await env.DB.prepare('UPDATE stats SET ad_seq = ad_seq + 1 WHERE id = 1 RETURNING ad_seq').first();
        return json(queue[(row.ad_seq - 1) % queue.length]);        // 1st call → slot 0
      }

      if (path.startsWith('/api/stats/') && method === 'POST') {
        if (!(await verifyTelegram(request, env))) return json({ ok: false, error: 'bad_init_data' }, 403);
        const body = await request.json().catch(() => ({}));
        const sid = typeof body.sid === 'string' && /^[A-Za-z0-9-]{8,48}$/.test(body.sid) ? body.sid : null;

        if (path === '/api/stats/view') {
          const today = new Date().toISOString().slice(0, 10);
          await env.DB.prepare(
            `UPDATE stats SET page_views = page_views + 1,
               views_today = CASE WHEN today = ?1 THEN views_today + 1 ELSE 1 END,
               today = ?1 WHERE id = 1`).bind(today).run();
          if (sid) await touchPresence(env, sid);
          return json({ ok: true });
        }
        if (path === '/api/stats/ping') {
          if (sid) await touchPresence(env, sid);
          return json({ ok: true });
        }
        if (path === '/api/stats/ad-view') {
          await env.DB.prepare('UPDATE stats SET ad_views = ad_views + 1 WHERE id = 1').run();
          return json({ ok: true });
        }
        if (path === '/api/stats/deploy') {
          await env.DB.prepare('UPDATE stats SET deploys = deploys + 1 WHERE id = 1').run();
          return json({ ok: true });
        }
      }

      // ───────── Admin ─────────
      if (path === '/api/admin/login' && method === 'POST') {
        const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
        const key = 'login:' + ip, t = now();
        const rl = await env.DB.prepare('SELECT n, reset_at FROM rate_limit WHERE k = ?').bind(key).first();
        if (rl && rl.reset_at > t && rl.n >= LOGIN_MAX)
          return json({ ok: false, error: 'too_many_attempts' }, 429, { 'Retry-After': String(rl.reset_at - t) });

        const { password } = await request.json().catch(() => ({}));
        const auth = await getAuth(env);
        let ok = false;
        if (typeof password === 'string' && password.length > 0 && password.length <= 256) {
          ok = auth.mode === 'hash'
            ? await safeEqual(await sha256Hex(password), auth.expected)
            : await safeEqual(password, auth.expected);
        }
        if (ok) {
          const token = crypto.randomUUID() + crypto.randomUUID();
          await env.DB.batch([
            env.DB.prepare('INSERT INTO admin_sessions (token, expires_at) VALUES (?, ?)').bind(token, t + SESSION_TTL),
            env.DB.prepare('DELETE FROM admin_sessions WHERE expires_at < ?').bind(t),
            env.DB.prepare('DELETE FROM rate_limit WHERE k = ?').bind(key),
          ]);
          return json({ ok: true, token, mode: auth.mode });
        }
        await env.DB.prepare(
          `INSERT INTO rate_limit (k, n, reset_at) VALUES (?1, 1, ?2)
           ON CONFLICT(k) DO UPDATE SET
             n = CASE WHEN reset_at < ?3 THEN 1 ELSE n + 1 END,
             reset_at = CASE WHEN reset_at < ?3 THEN ?2 ELSE reset_at END`)
          .bind(key, t + LOGIN_WINDOW, t).run();
        return json({ ok: false, error: 'unauthorized' }, 401);
      }

      if (path.startsWith('/api/admin/') && method === 'POST') {
        if (!(await verifyAdmin(request, env))) return json({ ok: false, error: 'unauthorized' }, 401);
        const body = await request.json().catch(() => null);
        if (!body || typeof body !== 'object') return json({ ok: false, error: 'bad_json' }, 400);

        if (path === '/api/admin/stats') {
          const n = (v) => (Number.isInteger(v) && v >= 0 && v < 1e12 ? v : null);
          const [pv, av, dp] = [n(body.page_views), n(body.ad_views), n(body.deploys)];
          if (pv === null || av === null || dp === null) return json({ ok: false, error: 'bad_numbers' }, 400);
          await env.DB.prepare('UPDATE stats SET page_views = ?, ad_views = ?, deploys = ? WHERE id = 1')
            .bind(pv, av, dp).run();
          return json({ ok: true });
        }

        if (path === '/api/admin/password') {
          const p = body.password;
          if (typeof p !== 'string' || p.length < 6 || p.length > 128)
            return json({ ok: false, error: 'bad_password' }, 400);
          await env.DB.prepare("INSERT OR REPLACE INTO ad_config (key, value) VALUES ('admin_password_hash', ?)")
            .bind(await sha256Hex(p)).run();
          return json({ ok: true, overridden: !!(env.ADMIN_PASSWORD && String(env.ADMIN_PASSWORD).trim()) });
        }

        // ── v5.1 Custom Ads manager ──
        // { id?, name, media_type, media_url, description, target_url, button_text, timer_sec, is_active }
        if (path === '/api/admin/custom-ads/list') {
          const { results } = await env.DB.prepare('SELECT * FROM custom_ads ORDER BY sort_order, id').all();
          return json({ ok: true, ads: results });
        }

        if (path === '/api/admin/custom-ads/save') {
          const name = String(body.name ?? '').trim();
          const mediaType = body.media_type === 'video' ? 'video' : 'image';
          const mediaUrl = String(body.media_url ?? '').trim();
          const desc = String(body.description ?? '').trim();
          const target = String(body.target_url ?? '').trim();
          // v5.3 — CTA button label (optional; silently clamped to 40 chars)
          const btnText = String(body.button_text ?? '').trim().slice(0, 40);
          let timer = parseInt(body.timer_sec, 10); if (Number.isNaN(timer)) timer = 15;
          timer = Math.min(60, Math.max(5, timer));
          const active = body.is_active === '0' || body.is_active === 0 ? 0 : 1;
          if (!name || name.length > 80) return json({ ok: false, error: 'bad_name' }, 400);
          if (!/^https:\/\//i.test(mediaUrl) || mediaUrl.length > 2000) return json({ ok: false, error: 'bad_media_url' }, 400);
          if (desc.length > 600) return json({ ok: false, error: 'bad_description' }, 400);
          if (!/^https:\/\//i.test(target) || target.length > 2000) return json({ ok: false, error: 'bad_target_url' }, 400);
          const id = parseInt(body.id, 10);
          if (Number.isInteger(id) && id > 0) {
            const exists = await env.DB.prepare('SELECT id FROM custom_ads WHERE id = ?').bind(id).first();
            if (!exists) return json({ ok: false, error: 'not_found' }, 404);
            await env.DB.prepare(
              'UPDATE custom_ads SET name=?1, media_type=?2, media_url=?3, description=?4,\n'+
              'target_url=?5, button_text=?6, timer_sec=?7, is_active=?8, updated_at=?9 WHERE id=?10')
              .bind(name, mediaType, mediaUrl, desc, target, btnText, timer, active, now(), id).run();
            return json({ ok: true, id });
          }
          const cnt = await env.DB.prepare('SELECT COUNT(*) AS c FROM custom_ads').first();
          if ((cnt?.c || 0) >= 30) return json({ ok: false, error: 'max_ads' }, 400);
          const maxRow = await env.DB.prepare('SELECT COALESCE(MAX(sort_order), 0) AS m FROM custom_ads').first();
          const ins = await env.DB.prepare(
            'INSERT INTO custom_ads (name, media_type, media_url, description, target_url, button_text, timer_sec, is_active, sort_order, created_at, updated_at)\n'+
            'VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)')
            .bind(name, mediaType, mediaUrl, desc, target, btnText, timer, active, (maxRow?.m || 0) + 1, now()).run();
          return json({ ok: true, id: ins.meta?.last_row_id || null });
        }

        if (path === '/api/admin/custom-ads/delete') {
          const id = parseInt(body.id, 10);
          if (!Number.isInteger(id) || id <= 0) return json({ ok: false, error: 'bad_id' }, 400);
          await env.DB.prepare('DELETE FROM custom_ads WHERE id = ?').bind(id).run();
          return json({ ok: true });
        }

        if (path === '/api/admin/config') {
          const values = body.values && typeof body.values === 'object' ? body.values : null;
          if (!values) return json({ ok: false, error: 'bad_body' }, 400);
          const stmts = [];
          for (const [k, v] of Object.entries(values)) {
            if (!CONFIG_KEYS.has(k)) return json({ ok: false, error: 'unknown_key:' + k }, 400);
            const val = String(v ?? '').trim();
            const cap = LONG_KEYS.has(k) ? 24000 : 8000;
            if (val.length > cap) return json({ ok: false, error: 'too_long:' + k }, 400);
            if (URL_KEYS.has(k) && val && !/^https:\/\//i.test(val)) return json({ ok: false, error: 'https_required:' + k }, 400);
            stmts.push(env.DB.prepare('INSERT OR REPLACE INTO ad_config (key, value) VALUES (?, ?)').bind(k, val));
          }
          if (stmts.length) await env.DB.batch(stmts);
          return json({ ok: true });
        }
      }

      return json({ ok: false, error: 'not_found' }, 404);
    } catch (e) {
      console.error('[PyHost API]', path, e);
      return json({ ok: false, error: 'server_error', detail: String((e && e.message) || e).slice(0, 160) }, 500);
    }
  },
};
