-- Modify "instance_settings" table
ALTER TABLE "instance_settings" ADD COLUMN "alert_emails" jsonb NULL, ADD COLUMN "alert_webhook_url" character varying NOT NULL DEFAULT '', ADD COLUMN "alert_webhook_secret_sealed" text NULL;
