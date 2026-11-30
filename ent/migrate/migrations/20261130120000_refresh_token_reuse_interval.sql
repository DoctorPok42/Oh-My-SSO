-- Modify "client_apps" table
ALTER TABLE "public"."client_apps" ADD COLUMN "refresh_token_reuse_interval" bigint NOT NULL DEFAULT 0;
