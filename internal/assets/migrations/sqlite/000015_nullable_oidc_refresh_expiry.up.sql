ALTER TABLE "oidc_sessions" ALTER COLUMN "refresh_token_expires_at" DROP NOT NULL;

UPDATE "oidc_sessions" SET "refresh_token_expires_at" = NULL WHERE "refresh_token_hash" IS NULL;
