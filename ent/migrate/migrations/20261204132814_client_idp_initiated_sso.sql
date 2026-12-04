-- Modify "client_apps" table
ALTER TABLE "client_apps" ADD COLUMN "idp_initiated_sso" boolean NOT NULL DEFAULT false;
