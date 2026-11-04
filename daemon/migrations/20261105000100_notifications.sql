-- LAN notifications delivered by ntfy. The settings are configuration and are
-- captured into snapshots. The credentials are a secret the daemon generates
-- once: restoring a snapshot must not change them, so they are kept apart.
CREATE TABLE IF NOT EXISTS notifications_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
);

INSERT OR IGNORE INTO notifications_config (id) VALUES (1);

CREATE TABLE IF NOT EXISTS notifications_credentials (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    publish_token TEXT NOT NULL,
    password_hash TEXT NOT NULL
);
