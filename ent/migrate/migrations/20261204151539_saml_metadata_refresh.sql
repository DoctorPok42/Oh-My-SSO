-- Modify "client_apps" table
ALTER TABLE "client_apps" ADD COLUMN "metadata_auto_apply" boolean NOT NULL DEFAULT true, ADD COLUMN "metadata_checked_at" timestamptz NULL, ADD COLUMN "metadata_refreshed_at" timestamptz NULL, ADD COLUMN "metadata_error" text NULL, ADD COLUMN "metadata_pending" text NULL;
-- Modify "instance_settings" table
ALTER TABLE "instance_settings" ADD COLUMN "saml_metadata_refresh_hours" bigint NOT NULL DEFAULT 24;
