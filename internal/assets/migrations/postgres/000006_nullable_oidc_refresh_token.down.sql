-- The old unique, non-null column cannot represent multiple access-only sessions.
DELETE FROM "oidc_sessions" WHERE "refresh_token_hash" IS NULL;

ALTER TABLE "oidc_sessions" ALTER COLUMN "refresh_token_hash" SET NOT NULL;
