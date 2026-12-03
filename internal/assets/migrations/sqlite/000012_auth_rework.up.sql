-- Old sessions and username-only consents cannot be attributed to an identity.
DROP TABLE IF EXISTS "sessions";
DROP TABLE "oidc_consents";

CREATE TABLE "tinyauth_context" (
    "id" INTEGER PRIMARY KEY CHECK ("id" = 1),
    "linking_mode" TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS "users" (
    "uuid" TEXT PRIMARY KEY,
    "username" TEXT NOT NULL,
    "email" TEXT NOT NULL,
    "name" TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS "identities" (
    "uuid" TEXT PRIMARY KEY,
    "user_uuid" TEXT NOT NULL,
    "provider_type" TEXT NOT NULL,
    "provider" TEXT NOT NULL,
    "provider_user_id" TEXT NOT NULL,
    "context_json" TEXT NOT NULL,
    FOREIGN KEY("user_uuid") REFERENCES "users"("uuid") ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "sessions" (
    "uuid" TEXT PRIMARY KEY,
    "identity_uuid" TEXT NOT NULL,
    "expires_at" INTEGER NOT NULL,
    "created_at" INTEGER NOT NULL,
    "context_json" TEXT NOT NULL,
    FOREIGN KEY("identity_uuid") REFERENCES "identities"("uuid") ON DELETE CASCADE
);

CREATE TABLE "oidc_consents" (
    "identity_uuid" TEXT NOT NULL,
    "client_id" TEXT NOT NULL,
    "scope" TEXT NOT NULL,
    "created_at" INTEGER NOT NULL,
    PRIMARY KEY ("identity_uuid", "client_id"),
    FOREIGN KEY ("identity_uuid") REFERENCES "identities"("uuid") ON DELETE CASCADE
);
