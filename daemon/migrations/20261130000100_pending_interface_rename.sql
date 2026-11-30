-- An interface rename whose apply awaits confirmation. The rename changes the
-- live device and its .link file, which a networkd rollback does not restore,
-- so the record says how to undo it if the apply is rolled back. Runtime
-- state, never captured into snapshots.
CREATE TABLE IF NOT EXISTS pending_interface_rename (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    record TEXT NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
);
