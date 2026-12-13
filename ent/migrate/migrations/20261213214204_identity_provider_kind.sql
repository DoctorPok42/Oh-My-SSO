-- Modify "identity_providers" table
ALTER TABLE "identity_providers" ADD COLUMN "kind" character varying NOT NULL DEFAULT 'oidc', ADD COLUMN "allowed_tenants" jsonb NULL;
