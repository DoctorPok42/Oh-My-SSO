# Roadmap

What is shipped and what is planned. Releases and their manual steps: [CHANGELOG.md](../CHANGELOG.md).

Work is grouped in numbered **lots**: features that touch the same code and ship together. A lot's number is its
rank, set by what matters most for a self-hosted SSO: first what can leave an installation unrecoverable or a failure
invisible, then what weakens a security promise, then what blocks a use case, then comfort. The maintainer works
top-down, one pull request per feature. `F-xx` ids are the maintainer's internal feature audit; effort is
S (small), M (medium) or L (large).

## Shipped

| Milestone | Theme | Lots | Last release |
| --- | --- | --- | --- |
| 1.0 to 3.0 | Console, audit log, i18n, mail, bulk actions, data purge, production blockers | | 1.0.0 |
| 3.1 | Production readiness | 1 backup / restore and releases · 2 logs, `/metrics`, `idp doctor` · 3 signing-key rotation · 4 phishing-resistant MFA for admins · 5 password denylist, HIBP, history, expiry · 6 e-mail change, GDPR export / deletion · 7 `SECURITY.md`, threat model, fuzzing | 1.0.0 |
| 3.2 | OIDC / OAuth / SAML standards | 8 `client_credentials`, `private_key_jwt`, API audiences · 9 offline sessions, refresh-token reuse · 10 back / front-channel logout, `acr_values`, CORS origins · 11 SAML encryption, several ACS, IdP-initiated SSO, metadata refresh · 12 PAR, DPoP · 13 device grant, token exchange | 1.1.0 |
| 3.3 (part) | Integrations | 14 administrator alerts, signed webhooks, tamper-evident audit log and SIEM export · 15 required actions at sign-in | 1.2.0-rc.2 |

## 3.3 — Integrations and account lifecycle

### Lot 15 — Required actions at sign-in
Forced password change and MFA enrolment are two special cases in the sign-in flow. A general mechanism comes first:
it is a prerequisite of self-registration (lot 17), of the profile to complete after JIT provisioning (lot 16) and of
terms of service (lot 27).
- [x] Required actions, as in Keycloak: take over forced password change and MFA enrolment, then add "verify your
  address" and "complete your profile". Each new rule becomes an action, not a special case. (F-13, L)

### Lot 16 — External identity providers
The most requested integration: sign in with the company account.
- [x] Generic OIDC providers, with Microsoft Entra ID (one tenant) and Google: sign-in through them, linking to an
  existing account by verified e-mail address, automatic creation on first sign-in (JIT), a default provider that
  skips the password form. (L)
- [ ] GitHub (OAuth 2, no ID token) and Entra ID multi-tenant (`common`, issuer per tenant). (M)
- [ ] SAML identity providers. (L)

### Lot 17 — Captcha and self-registration
The captcha comes first: it already protects sign-in and password reset, and registration does not open without it.
Depends on lots 5 (HIBP), 6 (e-mail address) and 15 (address verification at sign-in).
- [ ] Adaptive captcha after N failures (Turnstile, hCaptcha or a self-hosted proof of work) on sign-in, password
  reset and registration. (M)
- [ ] Self-registration, per realm: mandatory address verification, allowed domains, default role and group, rate
  limit and captcha. (F-12, L)

### Lot 18 — Directories: attribute schema, SCIM, LDAP
SCIM and LDAP map attributes, so the schema comes first.
- [ ] User attribute schema, per realm: attributes, type, validation, who can read and edit them (user,
  administrator), which are required. Replaces the free-form `profile` JSON. (F-14, L)
- [ ] SCIM 2.0 server to provision users and groups from a directory. (L)
- [ ] LDAP / Active Directory federation (authentication and user synchronisation). (L)

## 3.4 — Admin, automation and customization

### Lot 19 — Admin API
A stable API contract and limited rights for automation, instead of a full administrator session. The specification
comes before the tokens, and the SDKs are generated from it. The tokens build on `client_credentials`.
- [ ] OpenAPI specification of the Admin API, with a compatibility rule for `/api/v1`. (F-29, M)
- [ ] Scoped admin API tokens (per realm and per right) to configure from a CI or scripts. (M)
- [ ] TypeScript and Go SDKs for the Admin API and for integrating the SSO into an application, generated from the
  OpenAPI specification. (M)

### Lot 20 — Onboarding
Shortens the time from `git clone` to a first connected application.
- [ ] Client templates (web app, SPA, mobile, service to service, generic SAML), presets for common applications
  (GitLab, Grafana, Nextcloud, AWS), a configuration snippet to copy, and a "test the connection" button. (F-31, M)
- [ ] Token preview of a user for a client (Keycloak's "Evaluate"): ID token, access token and SAML assertion computed
  without a real sign-in. (F-32, M)
- [ ] One-time first-install web wizard protected by a token shown in the logs, instead of `idp-admin bootstrap`
  and a secret to copy into `.env`. (F-30, L)

### Lot 21 — Configuration as code and export
- [ ] YAML / JSON configuration of realms, clients, client scopes, groups, roles and users, applied at start. The
  objects it manages are read-only in the console ("Managed by configuration"). The same format serves full realm
  export / import (backup, migration, duplicating environments). (L)
- [ ] User export (CSV import exists, export does not) and realm deletion (no route today). (F-33, S)

### Lot 22 — Delegation, impersonation and history
Three ways to limit and trace what an administrator does; they touch the Admin API access control and the audit log.
- [ ] Fine-grained delegated administration: a realm admin limited to a group of users or to some clients. (L)
- [ ] Impersonation ("sign in as") for super-admins only, with a mandatory reason, audit and a visible banner. (M)
- [ ] Change history of an object (before / after diff) on its page, built from the audit log. (M)

### Lot 23 — Branding and themes
Per-realm branding covers most requests for little cost, so it comes before full themes.
- [ ] Per-realm branding: logo, accent colour and display name (`mail_logo_url` already exists for e-mails). (F-36, S)
- [ ] Per-realm themes for the sign-in, registration, MFA and password-reset screens (HTML / CSS / JS templates, like
  Keycloak themes), with a preview in the console. (L)

## 4.0 — Multi-tenant and high availability

### Lot 24 — High availability and load
- [ ] Validate and document running several instances behind a load balancer (lockout, Valkey rate limits, timeout
  enforcer, key rotation, mail outbox, degraded mode without Valkey). (M)
- [ ] Load tests and sizing guide: a k6 scenario (sign-in, code exchange, refresh, userinfo), results on a reference
  machine, an "N users, this machine" table. Throughput is bounded by `PASSWORD_HASH_CONCURRENCY` and one KMS call
  per signature. (F-40, M)

### Lot 25 — Organizations (B2B)
- [ ] Organizations in a realm: members, invitations, per-organization roles and an `org` claim in tokens. (L)

### Lot 26 — Deployment: Kubernetes, traces, no-Valkey mode
- [ ] Helm chart and Kubernetes manifests, from the probes and the `migrate` image. (F-28, M)
- [ ] OpenTelemetry traces, on top of the Prometheus metrics, enabled only when `OTEL_EXPORTER_OTLP_ENDPOINT` is
  set. (F-24, M)
- [ ] To be decided: a mode without Valkey for small installs (state in memory or PostgreSQL, one instance, refuses
  to start with several). To weigh against lot 24; the in-memory fallback of the degraded mode
  (`internal/cache/fallback`) can be the base. (F-27, L)

## 4.1 — Comfort and niche use cases

### Lot 27 — Sign-in and sessions
- [ ] Maximum number of sessions per user, per realm, closing the oldest. (F-18, S)
- [ ] Magic link or e-mail code: passwordless sign-in for users without a passkey, and a way back when the second
  factor is lost. Limited per realm, it is weaker than a passkey. (F-16, M)
- [ ] Versioned terms of service: links on the sign-in pages, acceptance recorded with its version, new acceptance
  required when the text changes. Builds on required actions (lot 15). (F-37, M)

### Lot 28 — Console and accessibility
- [ ] Global search (Ctrl+K) over users, clients, roles and groups. (S)
- [ ] Dashboard charts: sign-ins and failures over time, active users, most used applications. (F-35, M)
- [ ] German and Spanish besides English and French, sign-in pages checked with a keyboard and a screen reader
  (WCAG 2.2 AA), right-to-left writing. (F-42, M)
