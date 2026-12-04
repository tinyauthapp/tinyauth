CREATE TABLE "tinyauth_context" (
    "id" BIGINT PRIMARY KEY CHECK ("id" = 1),
    "linking_mode" TEXT NOT NULL
);
