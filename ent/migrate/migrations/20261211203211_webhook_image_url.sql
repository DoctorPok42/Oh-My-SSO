-- Modify "instance_settings" table
ALTER TABLE "instance_settings" ADD COLUMN "webhook_image_url" character varying NOT NULL DEFAULT '';
