-- Modify "instance_settings" table
ALTER TABLE "instance_settings" ADD COLUMN "require_verified_email" boolean NOT NULL DEFAULT false, ADD COLUMN "required_profile_fields" jsonb NULL;
-- Modify "users" table
ALTER TABLE "users" ADD COLUMN "required_actions" jsonb NULL;
