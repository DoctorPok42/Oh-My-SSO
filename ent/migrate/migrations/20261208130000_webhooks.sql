-- Create "webhooks" table
CREATE TABLE "webhooks" (
  "id" character varying NOT NULL,
  "url" character varying NOT NULL,
  "events" jsonb NULL,
  "enabled" boolean NOT NULL DEFAULT true,
  "sealed_secret" text NOT NULL,
  "created_at" timestamptz NOT NULL,
  "updated_at" timestamptz NOT NULL,
  "realm_id" character varying NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "webhooks_realms_webhooks" FOREIGN KEY ("realm_id") REFERENCES "realms" ("id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create "webhook_deliveries" table
CREATE TABLE "webhook_deliveries" (
  "id" character varying NOT NULL,
  "realm_id" character varying NOT NULL,
  "action" character varying NOT NULL,
  "status" character varying NOT NULL DEFAULT 'pending',
  "attempts" bigint NOT NULL DEFAULT 0,
  "next_attempt_at" timestamptz NOT NULL,
  "deadline" timestamptz NOT NULL,
  "locked_until" timestamptz NULL,
  "claim" character varying NULL,
  "response_status" bigint NOT NULL DEFAULT 0,
  "last_error" character varying NULL,
  "created_at" timestamptz NOT NULL,
  "updated_at" timestamptz NOT NULL,
  "delivered_at" timestamptz NULL,
  "audit_log_id" character varying NOT NULL,
  "webhook_id" character varying NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "webhook_deliveries_audit_logs_webhook_deliveries" FOREIGN KEY ("audit_log_id") REFERENCES "audit_logs" ("id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "webhook_deliveries_webhooks_deliveries" FOREIGN KEY ("webhook_id") REFERENCES "webhooks" ("id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "webhookdelivery_audit_log_id" to table: "webhook_deliveries"
CREATE INDEX "webhookdelivery_audit_log_id" ON "webhook_deliveries" ("audit_log_id");
-- Create index "webhookdelivery_realm_id_updated_at" to table: "webhook_deliveries"
CREATE INDEX "webhookdelivery_realm_id_updated_at" ON "webhook_deliveries" ("realm_id", "updated_at");
-- Create index "webhookdelivery_status_next_attempt_at" to table: "webhook_deliveries"
CREATE INDEX "webhookdelivery_status_next_attempt_at" ON "webhook_deliveries" ("status", "next_attempt_at");
-- Create index "webhookdelivery_webhook_id_created_at" to table: "webhook_deliveries"
CREATE INDEX "webhookdelivery_webhook_id_created_at" ON "webhook_deliveries" ("webhook_id", "created_at");
