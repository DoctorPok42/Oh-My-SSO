// JSON shapes of the Admin API (cmd/idp-admin, internal/adminapi). Kept by
// hand next to the Go structs they mirror: internal/core/service/admin*.go.
// Dates are RFC 3339 strings.

export type List<T> = { items: T[]; total: number; offset: number; limit: number };

export type ApiErrorBody = {
  error: string;
  message?: string;
  field?: string;
  allowed_methods?: string[];
  max_age_seconds?: number;
};

export type NameRef = { id: string; name: string };

export type Me = {
  user: { id: string; username: string; email: string; name: string };
  permissions: string[];
  step_up_fresh_until: string | null;
  /** The session of this console: bulk revocations leave it out. */
  session_id: string;
};

/** GET /me/language: the console's language, asked on every page. */
export type MeLanguage = {
  /** The language the admin chose in their account console, "" if none. */
  locale: string;
  /** The default language of the admin's realm (Settings), "" if none. */
  realm_locale: string;
};

export type RealmStatus = "active" | "inactive";

export type Realm = {
  id: string;
  name: string;
  display_name: string;
  status: RealmStatus;
  system: boolean;
  created_at: string;
};

export type RealmDetail = Realm & { issuer: string; jwks_url: string; saml_metadata_url: string };

export type CreateRealmResult = { realm: Realm; warning?: string };

export type HealthLine = {
  name: string;
  status: "healthy" | "down" | "disabled";
  detail?: string;
  latency_ms: number;
};

/** Who did an audited action: a person (user, admin), the CLI, the server itself, nobody signed in, or an application (its service account). */
export type AuditActorType = "user" | "admin" | "cli" | "system" | "anonymous" | "client";

export type AuditEntry = {
  id: string;
  timestamp: string;
  action: string;
  actor_type: AuditActorType;
  /** The person who did it (null: the server, the CLI or nobody signed in). */
  actor: { id: string; username: string; admin: boolean } | null;
  /** The user the action is about (null: none). An empty username: the account is gone. */
  target: { id: string; username: string } | null;
  resource_type: string;
  resource_id: string;
  status: "success" | "failure";
  level: "debug" | "info" | "suspicious" | "warning" | "error" | "critical";
  ip_address: string;
  user_agent: string;
  details: Record<string, unknown>;
};

/** One action the audit log can hold (GET /realms/{realm}/audit-logs/actions). */
export type AuditAction = { name: string; category: string; label: string };

/** An external identity provider of a realm (users sign in through it). */
export type IdentityProvider = {
  id: string;
  alias: string;
  name: string;
  enabled: boolean;
  issuer_url: string;
  client_id: string;
  has_secret: boolean;
  /** What to register at the provider. */
  redirect_uri: string;
  scopes: string[];
  /** attribute (username, email, given_name, family_name) -> claim name */
  claim_mapping: Record<string, string>;
  auto_provisioning: boolean;
  default_roles: string[];
  default_groups: string[];
  trust_email: boolean;
  link_by_email: boolean;
  allowed_domains: string[];
  redirect_by_default: boolean;
  created_at: string;
};

/** How the body of a webhook post is written (domain.WebhookFormat). */
export type WebhookFormat = "json" | "discord" | "slack" | "teams";

/** A webhook of the audit log. */
export type Webhook = {
  id: string;
  url: string;
  format: WebhookFormat;
  /** The audit actions it receives; empty: all of them. */
  events: string[];
  enabled: boolean;
  created_at: string;
  /** Only in the answer that makes it (creation, new secret). */
  secret?: string;
};

/** A line of a webhook's delivery log. */
export type WebhookDelivery = {
  id: string;
  audit_log_id: string;
  action: string;
  status: "pending" | "delivered" | "failed";
  attempts: number;
  /** The HTTP status of the last attempt; 0: no answer. */
  response_status: number;
  last_error?: string;
  created_at: string;
  delivered_at: string | null;
  /** Pending only. */
  next_attempt_at: string | null;
  can_resend: boolean;
};

export type Dashboard = {
  active_sessions: number;
  active_clients: number;
  logins_24h: { success: number; failure: number; success_rate: number };
  mfa: { enrolled: number; total: number; percent: number };
  signing_keys: { kid: string; key_type: string; purpose: string; status: string; created_at: string }[];
  recent_activity: AuditEntry[];
  infrastructure: HealthLine[];
  realm: RealmDetail;
};

export type Protocol = "oidc" | "saml2";
export type ManagedBy = "ui" | "config";

export type ClientSummary = {
  id: string;
  name: string;
  protocol: Protocol;
  status: "active" | "inactive" | "suspended";
  managed_by: ManagedBy;
  client_id?: string;
  entity_id?: string;
  created_at: string;
};

export type ClientScopeChoice = { id: string; name: string; protocol: string; required: boolean };

export type Certificate = {
  fingerprint: string;
  subject: string;
  not_before: string | null;
  not_after: string | null;
  expires_at: string;
  status: "active" | "pending" | "expired";
};

export type Client = ClientSummary & {
  require_consent: boolean;
  subject_type: "public" | "pairwise";
  mfa_policy: "inherit" | "required";
  mfa_methods: string[];
  client_scopes: ClientScopeChoice[];
  allowed_roles: NameRef[];
  allowed_groups: NameRef[];
  /** Roles of the client's own service account (client_credentials grant). */
  service_roles: NameRef[];
  oidc?: {
    client_type: "confidential" | "public";
    has_secret: boolean;
    redirect_uris: string[];
    post_logout_redirect_uris: string[];
    /** Browser origins allowed to read the token endpoints' responses (CORS); empty: those of the redirect URIs. */
    web_origins: string[];
    /** OIDC Back-Channel Logout: where a logout token is POSTed when a session ends; "": none. */
    backchannel_logout_uri: string;
    /** OIDC Front-Channel Logout: the page loaded in an iframe at sign-out; "": none. */
    frontchannel_logout_uri: string;
    standard_scopes: string[];
    grant_types: string[];
    token_endpoint_auth_method: string;
    /** private_key_jwt: the client's public keys (JWK set), or the URL it publishes them at. */
    jwks: string;
    jwks_uri: string;
    require_pkce: boolean;
    /** Authorization requests only through /par (RFC 9126). */
    require_par: boolean;
    /** Token requests only with a DPoP proof: tokens bound to the app's key (RFC 9449). */
    dpop_bound_access_tokens: boolean;
    access_token_ttl: number;
    refresh_token_ttl: number;
    /** Seconds during which a used refresh token still works; 0: off. */
    refresh_token_reuse_interval: number;
    id_token_ttl: number;
  };
  saml?: {
    entity_id: string;
    acs_url: string;
    /** Indexed ACS an AuthnRequest may name instead of acs_url. */
    acs_endpoints: AcsEndpoint[];
    slo_url: string;
    name_id_format: string;
    want_assertion_signed: boolean;
    want_response_signed: boolean;
    default_relay_state: string;
    /** The IdP may sign users in without an AuthnRequest: the portal lists it. */
    idp_initiated_sso: boolean;
    /** Opens the application (portals); absent when idp_initiated_sso is off. */
    idp_initiated_url?: string;
    certificates: Certificate[];
    /** PEM of the provider's encryption key; "": assertions not encrypted. */
    encryption_certificate: string;
    /** Where the provider publishes its metadata, fetched again periodically; "": never. */
    metadata_url: string;
    /** true: a refresh applies what it finds; false: it waits for review (metadata_pending). */
    metadata_auto_apply: boolean;
    metadata_refreshed_at: string | null;
    metadata_error: string;
    metadata_pending: boolean;
    /** What the metadata waiting for review would change (acs_url, certificates…). */
    metadata_pending_changes: string[] | null;
  };
  attribute_mappings: Record<string, unknown> | null;
};

export type ClientCreated = { client: Client; secret?: string };

/** Body of POST/PATCH /clients (absent fields: unchanged or default). */
export type ClientBody = {
  protocol?: Protocol;
  name?: string;
  active?: boolean;
  client_id?: string;
  public?: boolean;
  redirect_uris?: string[];
  post_logout_redirect_uris?: string[];
  web_origins?: string[];
  backchannel_logout_uri?: string;
  frontchannel_logout_uri?: string;
  standard_scopes?: string[];
  token_endpoint_auth_method?: string;
  jwks?: string;
  jwks_uri?: string;
  require_pkce?: boolean;
  require_par?: boolean;
  dpop_bound_access_tokens?: boolean;
  grant_types?: string[];
  service_role_ids?: string[];
  access_token_ttl?: number;
  refresh_token_ttl?: number;
  refresh_token_reuse_interval?: number;
  id_token_ttl?: number;
  entity_id?: string;
  acs_url?: string;
  acs_endpoints?: AcsEndpoint[];
  slo_url?: string;
  name_id_format?: string;
  want_response_signed?: boolean;
  default_relay_state?: string;
  idp_initiated_sso?: boolean;
  encryption_certificate?: string;
  metadata_url?: string;
  metadata_auto_apply?: boolean;
  pairwise?: boolean;
  certificates?: { pem: string; not_before: string | null; not_after: string | null }[];
  client_scopes?: { id: string; required: boolean }[];
  allowed_role_ids?: string[];
  allowed_group_ids?: string[];
  require_consent?: boolean;
  mfa_policy?: string;
  mfa_methods?: string[];
};

export type ClaimMapper = { source_attribute: string; claim_name: string; token_location: string[] };

export type ClientScope = {
  id: string;
  name: string;
  description: string;
  protocol: "oidc" | "saml2" | "both";
  is_default: boolean;
  claim_mappers: ClaimMapper[];
  clients: number;
  created_at: string;
};

/** An API that accepts the realm's access tokens (RFC 8707 "resource"). */
export type ApiResource = {
  id: string;
  /** The tokens' "aud": an absolute URI, never changes. */
  identifier: string;
  name: string;
  description: string;
  scopes: NameRef[];
  created_at: string;
};

/** A device's sign-in (RFC 8628) that waits for its user to type the code. */
export type DeviceAuthorizationRow = {
  id: string;
  client: NameRef;
  scopes: string[];
  ip_address: string;
  user_agent: string;
  /** "curl", "Firefox on Windows"…: the device's own request. */
  device: string;
  created_at: string;
  expires_at: string;
};

export type SessionRow = {
  id: string;
  user: NameRef;
  user_email: string;
  ip_address: string;
  user_agent: string;
  device: string;
  auth_method: string;
  mfa_verified: boolean;
  mfa_method: string;
  /** "Keep me signed in" was ticked: long-lived session, persistent cookie. */
  remember_me: boolean;
  /** The second factor was skipped: the device is trusted ("Don't ask again on this device"). */
  trusted_device: boolean;
  /** A session of the offline_access scope (an application's refresh tokens), not a browser one. */
  offline: boolean;
  clients: NameRef[];
  created_at: string;
  last_activity_at: string;
  expires_at: string;
};

export type UserStatus = "active" | "inactive" | "suspended";

/** What a user must do at sign-in before any application accepts them, in the order they do it. */
export const REQUIRED_ACTIONS = ["update_password", "configure_mfa", "verify_email", "complete_profile"] as const;
export type RequiredAction = (typeof REQUIRED_ACTIONS)[number];

export type UserSummary = {
  id: string;
  username: string;
  email: string;
  /** The user proved they read the address, or an administrator said so. */
  email_verified: boolean;
  email_verified_at: string | null;
  name: string;
  status: UserStatus;
  has_password: boolean;
  /** Signs in at an identity provider: no password is no pending invitation. */
  linked: boolean;
  mfa_enrolled: boolean;
  locked: boolean;
  /** A forced password reset is waiting. */
  must_change_password: boolean;
  /** What an administrator requires of the account, done or not. */
  required_actions: RequiredAction[];
  /** The user asked for the account to be deleted: it is, at this time. */
  deletion_scheduled_at: string | null;
  failed_logins: number;
  locked_until: string | null;
  last_login_at: string | null;
  created_at: string;
  groups: NameRef[];
  roles: NameRef[];
};

export type Factor = { id: string; type: string; name: string; created_at: string; last_used_at: string | null };

/** A device where the user ticked "Don't ask again on this device", still trusted. */
export type TrustedDevice = {
  id: string;
  /** Of the last sign-in that used it (first: where the box was ticked). */
  ip_address: string;
  user_agent: string;
  /** "Firefox on Windows". */
  device: string;
  created_at: string;
  expires_at: string;
  last_used_at: string | null;
};

/** The account of a user at an external identity provider. */
export type LinkedAccount = {
  id: string;
  provider_name: string;
  /** The user's id there. */
  subject: string;
  linked_at: string;
  last_login_at: string | null;
};
export type EffectiveGrant = { id: string; name: string; sources: string[] };

/** An e-mail of the outbox: what became of it. Never its link. */
export type OutboxEmail = {
  id: string;
  /** The notification kind: account_invite, password_reset... */
  kind: string;
  status: "pending" | "sent" | "failed" | "cancelled";
  attempts: number;
  recipient?: string;
  last_error?: string;
  created_at: string;
  sent_at: string | null;
  /** Pending only. */
  next_attempt_at: string | null;
  /** Given up after it. */
  deadline: string;
  /** "Send again" makes sense: failed or waiting, link (if any) still valid. */
  can_resend: boolean;
};

/** A profile key used in the realm, and how many users have it (GET /users/attribute-keys). */
export type AttributeKey = { key: string; count: number };

export type UserDetail = UserSummary & {
  profile: Record<string, unknown>;
  failed_logins: number;
  locked_until: string | null;
  factors: Factor[];
  backup_codes_left: number;
  effective: { permissions: EffectiveGrant[]; client_scopes: EffectiveGrant[] };
  trusted_devices: TrustedDevice[];
  linked_accounts: LinkedAccount[];
  /** The latest e-mails of the account, newest first. */
  emails: OutboxEmail[];
};

export type InviteResult = { user: UserDetail; emailed: boolean; activation_url?: string; expires_at: string };

export type UserImportRow = {
  line: number;
  email: string;
  username: string;
  status: "valid" | "created" | "failed";
  error?: string;
  emailed: boolean;
  /** The e-mailed invitation, once the import is over. */
  delivery?: "pending" | "sent" | "failed";
};

export type UserImportPreview = {
  total: number;
  valid: number;
  invalid: number;
  profile_columns: string[];
  ignored_columns: string[];
  rows: UserImportRow[];
  email_enabled: boolean;
};

export type UserImport = {
  id: string;
  status: "running" | "completed" | "interrupted";
  file_name: string;
  requested_by_name: string;
  send_email: boolean;
  notify_when_done: boolean;
  total: number;
  processed: number;
  created: number;
  failed: number;
  ignored_columns: string[];
  /** Once it is over. */
  rows?: UserImportRow[];
  without_email: number;
  /** E-mailed invitations that did not get through / still waiting. */
  email_failed: number;
  email_pending: number;
  created_at: string;
  finished_at: string | null;
};

export type UserImportLinks = {
  links: { line: number; email: string; username: string; activation_url: string }[];
  expires_at: string | null;
};

export type Access = {
  id: string;
  kind: "role" | "group";
  name: string;
  description: string;
  status: string;
  managed_by: ManagedBy;
  members: number;
  permission_ids: string[];
  client_scope_ids: string[];
  created_at: string;
  notice?: string;
};

export type Permission = {
  id: string;
  name: string;
  description: string;
  resource: string;
  action: string;
  system: boolean;
};

export type SigningKey = {
  kid: string;
  key_type: "RSA" | "EC" | "AES";
  algorithm: string;
  /** envelope_encryption: an AES key encrypting MFA secrets at rest (not a signature key). */
  purpose: "jwt_signing" | "saml_signing" | "saml_encryption" | "envelope_encryption";
  status: "active" | "pending" | "rotating" | "retired";
  kms_backend: string;
  created_at: string;
  retire_after?: string;
  retired_at?: string;
};

export type SigningKeys = { keys: SigningKey[]; jwks_url: string; saml_metadata_url: string };

export type RotateResult = {
  new_key: SigningKey;
  rotating: SigningKey[];
  retired: SigningKey[];
  grace_hours: number;
  warning?: string;
};

export type RolePolicy = {
  role: NameRef;
  configured: boolean;
  required: boolean;
  allowed_methods: string[];
  enrollment_grace_days: number;
  step_up_for_sensitive_actions: boolean;
  managed_by: ManagedBy;
};

export type MfaPolicies = {
  required_globally: boolean;
  step_up_max_age_minutes: number;
  /** "Don't ask again on this device" is offered after a second factor. */
  trusted_devices_enabled: boolean;
  trusted_device_days: number;
  roles: RolePolicy[];
  clients: { client: NameRef; policy: string; methods: string[] }[];
  known_methods: string[];
};

export type Settings = {
  managed_by: ManagedBy;
  min_password_length: number;
  /** Days before a password must be replaced; 0: never. Needs e-mail. */
  password_expiry_days: number;
  /** A new password must differ from the last N; 0: off (10 at most), 5 by default. */
  password_history_count: number;
  /** New passwords are checked against Have I Been Pwned (k-anonymity). */
  password_breach_check_enabled: boolean;
  /** Users may ask for their account to be deleted (never in master). */
  account_deletion_enabled: boolean;
  /** Users may change their e-mail address, once the new one is confirmed. */
  email_change_allowed: boolean;
  /** No application until the user confirmed their e-mail address. */
  require_verified_email: boolean;
  /** No application until the user filled these profile fields (given_name, family_name). */
  required_profile_fields: string[];
  /** Every OIDC client must use pushed authorization requests (RFC 9126). */
  require_par: boolean;
  password_reset_ttl_minutes: number;
  invite_ttl_hours: number;
  session_idle_minutes: number;
  session_max_hours: number;
  remember_me_enabled: boolean;
  remember_me_idle_days: number;
  remember_me_max_days: number;
  /** An offline session (offline_access) ends after this many days without a refresh. */
  offline_session_idle_days: number;
  /** An offline session lasts this many days at most. */
  offline_session_max_days: number;
  /** How long a device's sign-in (RFC 8628) waits for its user, in seconds (60 to 3600). */
  device_code_lifetime_seconds: number;
  /** How often a device may ask whether it is signed in, in seconds (1 to 60). */
  device_poll_interval_seconds: number;
  lockout_threshold: number;
  lockout_duration_minutes: number;
  ip_allowlist: string[];
  mfa_required_globally: boolean;
  mfa_step_up_max_age_minutes: number;
  key_rotation_grace_hours: number;
  /** Age (days) at which the signing key is rotated automatically; 0: never. */
  key_rotation_interval_days: number;
  /** How often (hours) SAML metadata URLs are fetched again; 0: never. */
  saml_metadata_refresh_hours: number;
  /** The most items one bulk action may touch (1 to 500). */
  bulk_limit: number;
  /** How long ended sessions, tokens, links, sign-in attempts… are kept before they are deleted (7 to 3650 days). */
  expired_data_retention_days: number;
  /** How long audit log entries are kept before they are deleted (30 to 3650 days); 0 keeps them forever. */
  audit_log_retention_days: number;
  notification_email_enabled: boolean;
  suspicious_login_email_enabled: boolean;
  updated_at: string;
  updated_by: string;
  email_enabled: boolean;
  /** The language of the sign-in pages and e-mails when a user did not choose one. */
  default_locale: string;
  /** Sender of the realm's e-mails; "" keeps the server's SMTP_FROM. */
  mail_from_name: string;
  mail_from_address: string;
  mail_reply_to: string;
  /** https image shown in the header of every e-mail; "" = the product initial. */
  mail_logo_url: string;
  webhook_image_url: string;
  /** Administrator alerts (master realm only): addresses e-mailed and a URL posted to. */
  alert_emails: string[];
  alert_webhook_url: string;
  alert_webhook_format: WebhookFormat;
  /** A webhook secret is stored (it is never sent back). */
  alert_webhook_secret_set: boolean;
  /** The languages the IdP can show (its translation files), English first. */
  languages: { tag: string; name: string }[];
};

export type TimeoutTargetType = "user" | "group" | "client";
export type TimeoutStatus = "scheduled" | "active" | "ended" | "lifted";

export type Timeout = {
  id: string;
  target_type: TimeoutTargetType;
  target: NameRef;
  starts_at: string;
  ends_at: string | null; // null: no end, until lifted
  reason: string;
  created_by: string; // administrator's username, or "cli:<os user>"
  created_at: string;
  status: TimeoutStatus;
  active: boolean;
  lifted_at: string | null;
  lifted_by: string;
  enforced_at: string | null; // when the targets were signed out
  // Only in the answer to a create that started at once.
  sign_out?: { users: number; sessions: number; tokens: number };
  sign_out_pending?: boolean;
};

export type AcsEndpoint = { index: number; url: string };
