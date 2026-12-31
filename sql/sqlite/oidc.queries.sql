-- name: GetOIDCSessionBySID :one
SELECT * FROM "oidc_sessions"
WHERE "session_id" = ?;

-- name: GetOIDCSessionByAccessToken :one
SELECT * FROM "oidc_sessions"
WHERE "access_token_hash" = ?;

-- name: GetOIDCSessionByRefreshToken :one
SELECT * FROM "oidc_sessions"
WHERE "refresh_token_hash" = ?;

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
    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
)
RETURNING *;

-- name: DeleteOIDCSessionBySID :exec
DELETE FROM "oidc_sessions"
WHERE "session_id" = ?;

-- name: DeleteExpiredOIDCSessions :exec
DELETE FROM "oidc_sessions"
WHERE "access_token_expires_at" < sqlc.arg(cutoff)
  AND ("refresh_token_expires_at" IS NULL OR "refresh_token_expires_at" < sqlc.arg(cutoff));

-- name: UpdateOIDCSession :one
UPDATE "oidc_sessions" SET
    "access_token_hash" = ?,
    "refresh_token_hash" = ?,
    "access_token_expires_at" = ?,
    "refresh_token_expires_at" = ?
WHERE "session_id" = ?
RETURNING *;

-- name: UpsertOIDCConsent :one
INSERT INTO "oidc_consents" (
    "identity_uuid",
    "client_id",
    "scope",
    "created_at"
) VALUES (
    ?, ?, ?, ?
)
ON CONFLICT ("identity_uuid", "client_id")
DO UPDATE SET
    "scope" = excluded.scope,
    "created_at" = excluded.created_at
RETURNING *;

-- name: GetOIDCConsentByIdentityAndClientID :one
SELECT * FROM "oidc_consents"
WHERE "identity_uuid" = ? AND "client_id" = ?;

-- name: DeleteOIDCConsentByClientID :exec
DELETE FROM "oidc_consents"
WHERE "client_id" = ?;

-- name: ListOIDCConsents :many
SELECT * FROM "oidc_consents";
