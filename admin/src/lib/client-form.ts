import { lines, secondsTo, toSeconds } from "@/lib/format";
import type { Client, ClientBody, Protocol } from "@/lib/types";
import { sameContent } from "@/lib/utils";

// The client drawer's form <-> the Admin API's JSON (POST/PATCH /clients).
// Pure functions: unit-tested in tests/client-form.test.ts.

export type ClientDraft = {
  protocol: Protocol;
  name: string;
  active: boolean;
  // OIDC
  clientId: string;
  isPublic: boolean;
  redirectUris: string;
  postLogoutUris: string;
  webOrigins: string;
  /** Logout URIs (OIDC Back- / Front-Channel Logout); empty: none. */
  backchannelUri: string;
  frontchannelUri: string;
  standardScopes: string[];
  authMethod: string;
  /** private_key_jwt: the client's public keys (a JWK set), or the URL it publishes them at. */
  jwks: string;
  jwksUri: string;
  requirePkce: boolean;
  requirePar: boolean;
  requireDpop: boolean;
  grantTypes: string[];
  serviceRoleIds: string[];
  accessTtlMinutes: string;
  refreshTtlDays: string;
  /** Seconds during which a used refresh token still works; empty: off. */
  reuseIntervalSeconds: string;
  idTtlMinutes: string;
  pairwise: boolean;
  // SAML
  entityId: string;
  acsUrl: string;
  /** Indexed ACS, as typed: the index stays a string while editing. */
  acsEndpoints: AcsRow[];
  sloUrl: string;
  nameIdFormat: string;
  wantResponseSigned: boolean;
  relayState: string;
  idpInitiated: boolean;
  certificatePem: string;
  encryptionCertificate: string;
  metadataUrl: string;
  /** true: the periodic refresh applies the provider's changes; false: they wait for review. */
  metadataAutoApply: boolean;
  // both
  requireConsent: boolean;
  mfaPolicy: "inherit" | "required";
  mfaMethods: string[];
  scopes: { id: string; required: boolean }[];
  roleIds: string[];
  groupIds: string[];
};

/** id: the row's React key, never sent (an index changes as rows go). */
export type AcsRow = { id: string; index: string; url: string };

let lastRowId = 0;
export function acsRow(index = "", url = ""): AcsRow {
  lastRowId += 1;
  return { id: String(lastRowId), index, url };
}

/** An OIDC setting kept under "Advanced" differs from its default: the drawer opens it. */
export function hasAdvancedOidc(d: ClientDraft): boolean {
  const e = emptyDraft();
  return (
    d.protocol === "oidc" &&
    (d.webOrigins !== e.webOrigins ||
      d.backchannelUri !== e.backchannelUri ||
      d.frontchannelUri !== e.frontchannelUri ||
      d.authMethod !== e.authMethod ||
      d.jwks !== e.jwks ||
      d.jwksUri !== e.jwksUri ||
      d.requirePkce !== e.requirePkce ||
      d.requirePar !== e.requirePar ||
      d.requireDpop !== e.requireDpop ||
      d.accessTtlMinutes !== e.accessTtlMinutes ||
      d.idTtlMinutes !== e.idTtlMinutes ||
      d.refreshTtlDays !== e.refreshTtlDays ||
      d.reuseIntervalSeconds !== e.reuseIntervalSeconds)
  );
}

export function emptyDraft(protocol: Protocol = "oidc"): ClientDraft {
  return {
    protocol,
    name: "",
    active: true,
    clientId: "",
    isPublic: false,
    redirectUris: "",
    postLogoutUris: "",
    webOrigins: "",
    backchannelUri: "",
    frontchannelUri: "",
    standardScopes: ["openid", "profile", "email"],
    authMethod: "client_secret_basic",
    jwks: "",
    jwksUri: "",
    requirePkce: true,
    requirePar: false,
    requireDpop: false,
    grantTypes: ["authorization_code", "refresh_token"],
    serviceRoleIds: [],
    accessTtlMinutes: "",
    refreshTtlDays: "",
    reuseIntervalSeconds: "",
    idTtlMinutes: "",
    pairwise: false,
    entityId: "",
    acsUrl: "",
    acsEndpoints: [],
    sloUrl: "",
    nameIdFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
    wantResponseSigned: true,
    relayState: "",
    idpInitiated: false,
    certificatePem: "",
    encryptionCertificate: "",
    metadataUrl: "",
    metadataAutoApply: true,
    requireConsent: true,
    mfaPolicy: "inherit",
    mfaMethods: [],
    scopes: [],
    roleIds: [],
    groupIds: [],
  };
}

/**
 * The draft after a metadata refresh or apply: when the provider's metadata
 * changed the client, its endpoints and encryption certificate replace the
 * draft's (Save would send the old ones back); otherwise what was typed stays.
 */
export function followMetadata(d: ClientDraft, was: Client, now: Client): ClientDraft {
  const [before, after] = [draftFromClient(was), draftFromClient(now)];
  if (sameContent(clientBody(before, "update"), clientBody(after, "update"))) return d;
  const { acsUrl, acsEndpoints, sloUrl, encryptionCertificate } = after;
  return { ...d, acsUrl, acsEndpoints, sloUrl, encryptionCertificate };
}

export function draftFromClient(c: Client): ClientDraft {
  const d = emptyDraft(c.protocol);
  return {
    ...d,
    name: c.name,
    active: c.status === "active",
    clientId: c.client_id ?? "",
    isPublic: c.oidc?.client_type === "public",
    redirectUris: (c.oidc?.redirect_uris ?? []).join("\n"),
    postLogoutUris: (c.oidc?.post_logout_redirect_uris ?? []).join("\n"),
    webOrigins: (c.oidc?.web_origins ?? []).join("\n"),
    backchannelUri: c.oidc?.backchannel_logout_uri ?? "",
    frontchannelUri: c.oidc?.frontchannel_logout_uri ?? "",
    standardScopes: c.oidc?.standard_scopes ?? d.standardScopes,
    authMethod: c.oidc?.token_endpoint_auth_method || d.authMethod,
    jwks: c.oidc?.jwks ?? "",
    jwksUri: c.oidc?.jwks_uri ?? "",
    requirePkce: c.oidc?.require_pkce ?? true,
    requirePar: c.oidc?.require_par ?? false,
    requireDpop: c.oidc?.dpop_bound_access_tokens ?? false,
    grantTypes: c.oidc?.grant_types.length ? c.oidc.grant_types : d.grantTypes,
    serviceRoleIds: c.service_roles.map((r) => r.id),
    accessTtlMinutes: secondsTo("minutes", c.oidc?.access_token_ttl ?? 0),
    refreshTtlDays: secondsTo("days", c.oidc?.refresh_token_ttl ?? 0),
    reuseIntervalSeconds: c.oidc?.refresh_token_reuse_interval ? String(c.oidc.refresh_token_reuse_interval) : "",
    idTtlMinutes: secondsTo("minutes", c.oidc?.id_token_ttl ?? 0),
    pairwise: c.subject_type === "pairwise",
    entityId: c.saml?.entity_id ?? "",
    acsUrl: c.saml?.acs_url ?? "",
    acsEndpoints: (c.saml?.acs_endpoints ?? []).map((e) => acsRow(String(e.index), e.url)),
    sloUrl: c.saml?.slo_url ?? "",
    nameIdFormat: c.saml?.name_id_format || d.nameIdFormat,
    wantResponseSigned: c.saml?.want_response_signed ?? true,
    relayState: c.saml?.default_relay_state ?? "",
    idpInitiated: c.saml?.idp_initiated_sso ?? false,
    encryptionCertificate: c.saml?.encryption_certificate ?? "",
    metadataUrl: c.saml?.metadata_url ?? "",
    metadataAutoApply: c.saml?.metadata_auto_apply ?? true,
    requireConsent: c.require_consent,
    mfaPolicy: c.mfa_policy === "required" ? "required" : "inherit",
    mfaMethods: c.mfa_methods ?? [],
    scopes: c.client_scopes.map((s) => ({ id: s.id, required: s.required })),
    roleIds: c.allowed_roles.map((r) => r.id),
    groupIds: c.allowed_groups.map((g) => g.id),
  };
}

/**
 * The JSON body. "create": every field (POST). "update": no protocol,
 * client_id, public, pairwise or certificates (the API refuses them on PATCH;
 * certificates have their own endpoints).
 */
/** Grants only a confidential client may use. */
const CONFIDENTIAL_GRANTS = new Set(["client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"]);

export function clientBody(d: ClientDraft, mode: "create" | "update"): ClientBody {
  const body: ClientBody = {
    name: d.name.trim(),
    active: d.active,
    require_consent: d.requireConsent,
    mfa_policy: d.mfaPolicy,
    mfa_methods: d.mfaMethods,
    client_scopes: d.scopes,
    allowed_role_ids: d.roleIds,
    allowed_group_ids: d.groupIds,
  };
  if (d.protocol === "oidc") {
    // A public client cannot keep a secret: no service account, no token exchange.
    const grants = d.isPublic ? d.grantTypes.filter((g) => !CONFIDENTIAL_GRANTS.has(g)) : d.grantTypes;
    const keyed = !d.isPublic && d.authMethod === "private_key_jwt";
    Object.assign(body, {
      grant_types: grants,
      service_role_ids: grants.includes("client_credentials") ? d.serviceRoleIds : [],
      redirect_uris: lines(d.redirectUris),
      post_logout_redirect_uris: lines(d.postLogoutUris),
      web_origins: lines(d.webOrigins),
      // Always sent: "" clears them.
      backchannel_logout_uri: d.backchannelUri.trim(),
      frontchannel_logout_uri: d.frontchannelUri.trim(),
      standard_scopes: d.standardScopes,
      token_endpoint_auth_method: d.isPublic ? "none" : d.authMethod,
      // Keys only with private_key_jwt; "" clears them for another method.
      jwks: keyed ? d.jwks.trim() : "",
      jwks_uri: keyed ? d.jwksUri.trim() : "",
      require_pkce: d.isPublic ? true : d.requirePkce,
      require_par: d.requirePar,
      dpop_bound_access_tokens: d.requireDpop,
      access_token_ttl: toSeconds("minutes", d.accessTtlMinutes),
      refresh_token_ttl: toSeconds("days", d.refreshTtlDays),
      // Empty or not a number: 0 (off). The server checks the range.
      refresh_token_reuse_interval: Math.round(Number(d.reuseIntervalSeconds.trim()) || 0),
      id_token_ttl: toSeconds("minutes", d.idTtlMinutes),
    } satisfies ClientBody);
  } else {
    Object.assign(body, {
      entity_id: d.entityId.trim(),
      acs_url: d.acsUrl.trim(),
      // Always sent: [] clears them. Rows without a URL are dropped; an index
      // that is not a whole number goes as -1 (never 0, a valid index), which
      // the server refuses.
      acs_endpoints: d.acsEndpoints
        .filter((e) => e.url.trim() !== "")
        .map((e) => {
          const n = Number(e.index.trim());
          return { index: e.index.trim() !== "" && Number.isInteger(n) ? n : -1, url: e.url.trim() };
        }),
      slo_url: d.sloUrl.trim(),
      name_id_format: d.nameIdFormat,
      want_response_signed: d.wantResponseSigned,
      default_relay_state: d.relayState.trim(),
      idp_initiated_sso: d.idpInitiated,
      encryption_certificate: d.encryptionCertificate.trim(),
      metadata_url: d.metadataUrl.trim(),
      metadata_auto_apply: d.metadataAutoApply,
    } satisfies ClientBody);
  }
  if (mode === "create") {
    body.protocol = d.protocol;
    if (d.protocol === "oidc") {
      body.public = d.isPublic;
      if (d.clientId.trim()) body.client_id = d.clientId.trim();
    } else {
      // Pairwise: a different, persistent NameID per service provider.
      body.pairwise = d.pairwise;
      if (d.certificatePem.trim()) {
        body.certificates = [{ pem: d.certificatePem.trim(), not_before: null, not_after: null }];
      }
    }
  }
  return body;
}
