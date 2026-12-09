-- Modify "audit_logs" table
ALTER TABLE "audit_logs" ADD COLUMN "entry_hash" character varying NULL, ADD COLUMN "seq" bigint NULL, ADD COLUMN "chain_hash" character varying NULL;
-- Create index "auditlog_realm_id_seq" to table: "audit_logs"
CREATE INDEX "auditlog_realm_id_seq" ON "audit_logs" ("realm_id", "seq") WHERE (seq IS NOT NULL);
-- Create index "auditlog_seq" to table: "audit_logs"
CREATE UNIQUE INDEX "auditlog_seq" ON "audit_logs" ("seq") WHERE (seq IS NOT NULL);
-- Create index "auditlog_timestamp" to table: "audit_logs"
CREATE INDEX "auditlog_timestamp" ON "audit_logs" ("timestamp") WHERE (seq IS NULL);
-- Create "audit_chains" table
CREATE TABLE "audit_chains" (
  "id" character varying NOT NULL,
  "head_seq" bigint NOT NULL DEFAULT 0,
  "head_hash" character varying NULL,
  "head_mac" character varying NULL,
  "purged_seq" bigint NOT NULL DEFAULT 0,
  "purged_hash" character varying NULL,
  "purged_mac" character varying NULL,
  "shipped_seq" bigint NOT NULL DEFAULT 0,
  "realm_id" character varying NOT NULL,
  PRIMARY KEY ("id"),
  CONSTRAINT "audit_chains_realms_audit_chain" FOREIGN KEY ("realm_id") REFERENCES "realms" ("id") ON UPDATE NO ACTION ON DELETE CASCADE
);
-- Create index "audit_chains_realm_id_key" to table: "audit_chains"
CREATE UNIQUE INDEX "audit_chains_realm_id_key" ON "audit_chains" ("realm_id");
