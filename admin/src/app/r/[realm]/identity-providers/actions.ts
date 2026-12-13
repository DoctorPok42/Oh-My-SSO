"use server";

import { act, api, apiPath } from "@/lib/api";
import type { IdentityProvider, ProviderKind } from "@/lib/types";

export type IdentityProviderBody = {
  /** Creation only: the slug of the sign-in URLs. */
  alias?: string;
  /** Creation only. */
  kind?: ProviderKind;
  name?: string;
  enabled?: boolean;
  issuer_url?: string;
  client_id?: string;
  /** Absent: unchanged. "": no secret (a public client). */
  client_secret?: string;
  scopes?: string[];
  claim_mapping?: Record<string, string>;
  auto_provisioning?: boolean;
  default_roles?: string[];
  default_groups?: string[];
  trust_email?: boolean;
  link_by_email?: boolean;
  allowed_domains?: string[];
  allowed_tenants?: string[];
  redirect_by_default?: boolean;
  /** Update only: unlink every user (a new client id at Entra ID). */
  remove_links?: boolean;
};

export async function createIdentityProvider(realm: string, body: IdentityProviderBody) {
  return act(() => api<IdentityProvider>(apiPath(["realms", realm, "identity-providers"]), { method: "POST", body }));
}

export async function updateIdentityProvider(realm: string, id: string, body: IdentityProviderBody) {
  return act(() =>
    api<IdentityProvider>(apiPath(["realms", realm, "identity-providers", id]), { method: "PATCH", body }),
  );
}

export async function deleteIdentityProvider(realm: string, id: string) {
  return act(() => api<void>(apiPath(["realms", realm, "identity-providers", id]), { method: "DELETE" }));
}
