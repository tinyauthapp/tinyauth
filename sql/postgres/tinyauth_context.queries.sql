-- name: GetTinyauthContext :one
SELECT * FROM "tinyauth_context" WHERE "id" = 1;

-- name: SetLinkingMode :exec
INSERT INTO "tinyauth_context" ("id", "linking_mode") VALUES (1, $1)
ON CONFLICT ("id") DO UPDATE SET "linking_mode" = excluded."linking_mode";
