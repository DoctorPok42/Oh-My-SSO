-- Modify "instance_settings" table
ALTER TABLE "instance_settings" ADD COLUMN "device_code_lifetime_seconds" bigint NOT NULL DEFAULT 600, ADD COLUMN "device_poll_interval_seconds" bigint NOT NULL DEFAULT 5;
-- Create "device_authorizations" table
CREATE TABLE "device_authorizations" (
  "id" character varying NOT NULL,
  "device_code_hash" character varying NOT NULL,
  "user_code_hash" character varying NOT NULL,
  "scopes" jsonb NULL,
  "status" character varying NOT NULL DEFAULT 'pending',
  "ip_address" character varying NULL,
  "user_agent" character varying NULL,
  "session_id" character varying NULL,
  "subject" character varying NULL,
  "auth_time" timestamptz NULL,
  "amr" jsonb NULL,
  "expires_at" timestamptz NOT NULL,
  "created_at" timestamptz NOT NULL,
  "client_ref_id" character varying NOT NULL,
  "realm_id" character varying NOT NULL,
  "user_id" character varying NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "device_authorizations_client_apps_device_authorizations" FOREIGN KEY ("client_ref_id") REFERENCES "client_apps" ("id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "device_authorizations_realms_device_authorizations" FOREIGN KEY ("realm_id") REFERENCES "realms" ("id") ON UPDATE NO ACTION ON DELETE CASCADE,
  CONSTRAINT "device_authorizations_users_device_authorizations" FOREIGN KEY ("user_id") REFERENCES "users" ("id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "device_authorizations_device_code_hash_key" to table: "device_authorizations"
CREATE UNIQUE INDEX "device_authorizations_device_code_hash_key" ON "device_authorizations" ("device_code_hash");
-- Create index "deviceauthorization_expires_at" to table: "device_authorizations"
CREATE INDEX "deviceauthorization_expires_at" ON "device_authorizations" ("expires_at");
-- Create index "deviceauthorization_realm_id_user_code_hash" to table: "device_authorizations"
CREATE UNIQUE INDEX "deviceauthorization_realm_id_user_code_hash" ON "device_authorizations" ("realm_id", "user_code_hash");
