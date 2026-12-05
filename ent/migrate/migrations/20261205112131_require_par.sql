-- Modify "client_apps" table
ALTER TABLE "client_apps" ADD COLUMN "require_par" boolean NOT NULL DEFAULT false;
-- Modify "instance_settings" table
ALTER TABLE "instance_settings" ADD COLUMN "require_par" boolean NOT NULL DEFAULT false;
