-- Modify "instance_settings" table
ALTER TABLE "public"."instance_settings" ADD COLUMN "offline_session_idle_days" bigint NOT NULL DEFAULT 30, ADD COLUMN "offline_session_max_days" bigint NOT NULL DEFAULT 365;
-- Modify "sessions" table
ALTER TABLE "public"."sessions" ADD COLUMN "offline" boolean NOT NULL DEFAULT false, ADD COLUMN "client_ref_id" character varying NULL;
