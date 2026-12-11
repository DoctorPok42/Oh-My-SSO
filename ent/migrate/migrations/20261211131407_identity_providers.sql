-- Create index "federatedidentity_user_id_identity_provider_id" to table: "federated_identities"
CREATE UNIQUE INDEX "federatedidentity_user_id_identity_provider_id" ON "federated_identities" ("user_id", "identity_provider_id");
-- Modify "identity_providers" table
ALTER TABLE "identity_providers" DROP COLUMN "client_secret_hash", ADD COLUMN "alias" character varying NOT NULL, ADD COLUMN "sealed_client_secret" character varying NULL, ADD COLUMN "default_groups" jsonb NULL, ADD COLUMN "trust_email" boolean NOT NULL DEFAULT false, ADD COLUMN "link_by_email" boolean NOT NULL DEFAULT false, ADD COLUMN "allowed_domains" jsonb NULL, ADD COLUMN "redirect_by_default" boolean NOT NULL DEFAULT false;
-- Create index "identityprovider_realm_id_alias" to table: "identity_providers"
CREATE UNIQUE INDEX "identityprovider_realm_id_alias" ON "identity_providers" ("realm_id", "alias");
-- Modify "sessions" table
ALTER TABLE "sessions" ADD COLUMN "unproven" boolean NOT NULL DEFAULT false;
