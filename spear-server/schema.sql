CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    email TEXT,
    role TEXT NOT NULL DEFAULT 'member' CHECK(role IN ('member','admin')),
    max_tokens INTEGER NOT NULL DEFAULT 10 CHECK(max_tokens >= 0),
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tokens (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id),
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','revoked')),
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    revoked_at INTEGER,
    last_seen_at INTEGER
);
CREATE INDEX IF NOT EXISTS tokens_owner ON tokens(user_id, status, expires_at);
CREATE INDEX IF NOT EXISTS tokens_expiry ON tokens(expires_at);
CREATE TABLE IF NOT EXISTS exit_nodes (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    internal_url TEXT,
    secret_enc TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT 1
);
