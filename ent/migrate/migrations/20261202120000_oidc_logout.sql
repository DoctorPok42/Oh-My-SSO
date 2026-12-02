-- Modify "client_apps" table
ALTER TABLE "client_apps" ADD COLUMN "backchannel_logout_uri" character varying NULL, ADD COLUMN "frontchannel_logout_uri" character varying NULL;
-- Create "logout_outbox" table
CREATE TABLE "logout_outbox" (
  "id" character varying NOT NULL,
  "realm_id" character varying NOT NULL,
  "client_ref_id" character varying NOT NULL,
  "session_id" character varying NOT NULL,
  "subject" character varying NOT NULL,
  "attempts" bigint NOT NULL DEFAULT 0,
  "next_attempt_at" timestamptz NOT NULL,
  "deadline" timestamptz NOT NULL,
  "locked_until" timestamptz NULL,
  "claim" character varying NULL,
  "last_error" character varying NULL,
  "created_at" timestamptz NOT NULL,
  PRIMARY KEY ("id")
);
-- Create index "logoutoutbox_next_attempt_at" to table: "logout_outbox"
CREATE INDEX "logoutoutbox_next_attempt_at" ON "logout_outbox" ("next_attempt_at");
-- Create index "logoutoutbox_session_id_client_ref_id" to table: "logout_outbox"
CREATE UNIQUE INDEX "logoutoutbox_session_id_client_ref_id" ON "logout_outbox" ("session_id", "client_ref_id");
