-- name: GetOIDCSessionBySID :one
SELECT * FROM "oidc_sessions"
WHERE "session_id" = $1;

-- name: GetOIDCSessionByAccessToken :one
SELECT * FROM "oidc_sessions"
WHERE "access_token_hash" = $1;

-- name: GetOIDCSessionByRefreshToken :one
SELECT * FROM "oidc_sessions"
WHERE "refresh_token_hash" = $1;

-- name: CreateOIDCSession :one
INSERT INTO "oidc_sessions" (
    "session_id",
    "subject",
    "access_token_hash",
    "refresh_token_hash",
    "access_token_expires_at",
    "refresh_token_expires_at",
    "scope",
    "client_id",
    "nonce",
    "userinfo_json"
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10
)
RETURNING *;

-- name: DeleteOIDCSessionBySID :exec
DELETE FROM "oidc_sessions"
WHERE "session_id" = $1;

-- name: DeleteExpiredOIDCSessions :exec
DELETE FROM "oidc_sessions"
WHERE "access_token_expires_at" < sqlc.arg(cutoff)
  AND ("refresh_token_expires_at" IS NULL OR "refresh_token_expires_at" < sqlc.arg(cutoff));

-- name: UpdateOIDCSession :one
UPDATE "oidc_sessions" SET
    "access_token_hash" = $1,
    "refresh_token_hash" = $2,
    "access_token_expires_at" = $3,
    "refresh_token_expires_at" = $4
WHERE "session_id" = $5
RETURNING *;

-- name: UpsertOIDCConsent :one
INSERT INTO "oidc_consents" (
    "identity_uuid",
    "client_id",
    "scope",
    "created_at"
) VALUES (
    $1, $2, $3, $4
)
ON CONFLICT ("identity_uuid", "client_id")
DO UPDATE SET
    "scope" = excluded.scope,
    "created_at" = excluded.created_at
RETURNING *;

-- name: GetOIDCConsentByIdentityAndClientID :one
SELECT * FROM "oidc_consents"
WHERE "identity_uuid" = $1 AND "client_id" = $2;

-- name: DeleteOIDCConsentByClientID :exec
DELETE FROM "oidc_consents"
WHERE "client_id" = $1;

-- name: ListOIDCConsents :many
SELECT * FROM "oidc_consents";
