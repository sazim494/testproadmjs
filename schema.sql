-- PyHost Cloud v5.4 — D1 schema (idempotent; safe to re-run)
-- v5.4: NO schema change. Smart Links now open in the in-app live viewer
-- (sandboxed iframe loaded by the visitor's own device). v5.3 switches
-- (banners/monetag/smartlink/customads_enabled) and custom_ads.button_text
-- are unchanged; on existing databases the Worker's auto-migration adds
-- anything missing, so this file only needs to be run on FRESH databases.

CREATE TABLE IF NOT EXISTS stats (
  id          INTEGER PRIMARY KEY CHECK (id = 1),
  page_views  INTEGER NOT NULL DEFAULT 0,   -- all-time
  views_today INTEGER NOT NULL DEFAULT 0,   -- resets when `today` changes
  ad_views    INTEGER NOT NULL DEFAULT 0,
  deploys     INTEGER NOT NULL DEFAULT 0,
  ad_seq      INTEGER NOT NULL DEFAULT 0,   -- global counter for the serial Monetag → Smart Link → Custom Ads rotation
  today       TEXT    NOT NULL DEFAULT ''   -- UTC date YYYY-MM-DD
);
INSERT OR IGNORE INTO stats (id) VALUES (1);

CREATE TABLE IF NOT EXISTS ad_config (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL DEFAULT ''
);
INSERT OR IGNORE INTO ad_config VALUES ('top_banner_code',     '');
INSERT OR IGNORE INTO ad_config VALUES ('bottom_banner_code',  '');
INSERT OR IGNORE INTO ad_config VALUES ('banner_rotation_sec', '5');
INSERT OR IGNORE INTO ad_config VALUES ('gateway_ad_url',      '');
INSERT OR IGNORE INTO ad_config VALUES ('gateway_timer_sec',   '15');
-- v5.3 master switches ('1' = on, '0' = off) — controlled from the admin panel
INSERT OR IGNORE INTO ad_config VALUES ('banners_enabled',     '1');
INSERT OR IGNORE INTO ad_config VALUES ('monetag_enabled',     '1');
INSERT OR IGNORE INTO ad_config VALUES ('smartlink_enabled',   '1');
INSERT OR IGNORE INTO ad_config VALUES ('customads_enabled',   '1');
-- Admin password fallback (SHA-256 hex). Only used when the ADMIN_PASSWORD
-- secret is NOT set on the Worker. Can be set from the admin panel Password tab.
INSERT OR IGNORE INTO ad_config VALUES ('admin_password_hash', '');

-- v5.1 — Custom Ads: admin-managed ads served as the 3rd step of the
-- Watch-Ad serial rotation (Monetag → Smart Link → Custom Ad 1 → Custom Ad 2 …).
-- media_type: 'image' | 'video';  timer_sec: countdown before the Continue box (5–60)
-- button_text (v5.3): label of the big green CTA box (fallback 'Verification Complete')
CREATE TABLE IF NOT EXISTS custom_ads (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  name        TEXT    NOT NULL DEFAULT '',
  media_type  TEXT    NOT NULL DEFAULT 'image',
  media_url   TEXT    NOT NULL DEFAULT '',
  description TEXT    NOT NULL DEFAULT '',
  target_url  TEXT    NOT NULL DEFAULT '',
  button_text TEXT    NOT NULL DEFAULT '',
  timer_sec   INTEGER NOT NULL DEFAULT 15,
  is_active   INTEGER NOT NULL DEFAULT 1,
  sort_order  INTEGER NOT NULL DEFAULT 0,
  created_at  INTEGER NOT NULL DEFAULT 0,
  updated_at  INTEGER NOT NULL DEFAULT 0
);

-- Admin sessions (12h TTL, enforced in worker)
CREATE TABLE IF NOT EXISTS admin_sessions (
  token      TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);

-- Real "active now": one row per open Mini App, refreshed by heartbeat
CREATE TABLE IF NOT EXISTS presence (
  sid  TEXT PRIMARY KEY,
  seen INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_presence_seen ON presence(seen);

-- Login brute-force limiter
CREATE TABLE IF NOT EXISTS rate_limit (
  k        TEXT PRIMARY KEY,
  n        INTEGER NOT NULL,
  reset_at INTEGER NOT NULL
);
