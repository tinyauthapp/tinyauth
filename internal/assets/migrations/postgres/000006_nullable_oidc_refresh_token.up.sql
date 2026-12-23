ALTER TABLE "oidc_sessions" ALTER COLUMN "refresh_token_hash" DROP NOT NULL;

UPDATE "oidc_sessions" SET "refresh_token_hash" = NULL WHERE "refresh_token_hash" = '';
