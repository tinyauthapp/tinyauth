DROP TABLE "oidc_sessions";

CREATE TABLE IF NOT EXISTS "oidc_sessions" (
    "session_id" TEXT NOT NULL PRIMARY KEY,
    "subject" TEXT NOT NULL,
    "access_token_hash" TEXT NOT NULL UNIQUE,
    "refresh_token_hash" TEXT NOT NULL UNIQUE,
    "access_token_expires_at" INTEGER NOT NULL,
    "refresh_token_expires_at" INTEGER NOT NULL,
    "client_id" TEXT NOT NULL,
    "scope" TEXT NOT NULL,
    "nonce" TEXT NOT NULL DEFAULT "",
    "userinfo_json" TEXT NOT NULL
);

