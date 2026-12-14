-- Modify "instance_settings" table
ALTER TABLE "instance_settings" ADD COLUMN "alert_webhook_format" character varying NOT NULL DEFAULT 'json';
-- Modify "webhooks" table
ALTER TABLE "webhooks" ADD COLUMN "format" character varying NOT NULL DEFAULT 'json';
