-- Username-only consents cannot be safely attributed to a provider identity.
DROP TABLE "oidc_consents";

CREATE TABLE "oidc_consents" (
    "identity_uuid" TEXT NOT NULL,
    "client_id" TEXT NOT NULL,
    "scope" TEXT NOT NULL,
    "created_at" INTEGER NOT NULL,
    PRIMARY KEY ("identity_uuid", "client_id"),
    FOREIGN KEY ("identity_uuid") REFERENCES "identities"("uuid") ON DELETE CASCADE
);
