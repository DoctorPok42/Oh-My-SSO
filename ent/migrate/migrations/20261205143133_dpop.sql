-- Modify "client_apps" table
ALTER TABLE "client_apps" ADD COLUMN "dpop_bound_access_tokens" boolean NOT NULL DEFAULT false;
-- Modify "tokens" table
ALTER TABLE "tokens" ADD COLUMN "dpop_jkt" character varying NULL;
