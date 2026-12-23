UPDATE "oidc_sessions" SET "refresh_token_expires_at" = 0 WHERE "refresh_token_expires_at" IS NULL;

ALTER TABLE "oidc_sessions" ALTER COLUMN "refresh_token_expires_at" SET NOT NULL;
