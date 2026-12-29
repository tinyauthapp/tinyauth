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

CREATE TABLE IF NOT EXISTS "oidc_consents" (
    "identity_uuid" TEXT NOT NULL,
    "client_id" TEXT NOT NULL,
    "scope" TEXT NOT NULL,
    "created_at" INTEGER NOT NULL,
    PRIMARY KEY ("identity_uuid", "client_id"),
    FOREIGN KEY ("identity_uuid") REFERENCES "identities"("uuid") ON DELETE CASCADE
);
