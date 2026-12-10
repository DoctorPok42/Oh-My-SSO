# Oh-My-SSO

Oh My SSO - OMSO (Pronouncing "Home So") is a simple, self-hosted, and customizable Single Sign-On (SSO) solution for your applications. It allows you to manage user authentication and authorization across multiple services with ease.

**Status:** release candidate `1.2.0-rc.2` ([changelog](CHANGELOG.md)). Built and run by one maintainer, deployed with
Docker Compose on a single host. What is planned: [roadmap](docs/ROADMAP.md).

## Features

- **OpenID Connect provider**: authorization code with PKCE, refresh and offline tokens, `client_credentials` with
  service accounts, device authorization (RFC 8628), token exchange (RFC 8693), pushed authorization requests,
  DPoP, `private_key_jwt`, API audiences (RFC 8707), back-channel and front-channel logout, `acr_values` and `claims`.
- **SAML 2.0 identity provider**: SSO and logout, signed and encrypted assertions, several ACS endpoints,
  IdP-initiated sign-in with an app portal, periodic metadata refresh.
- **Sign-in and accounts**: passwords (denylist, breach check, history, expiry), passkeys, TOTP, backup codes,
  passwordless, lockout, per-realm policies, an account console with sessions, your data export and account deletion
  (GDPR).
- **Administration**: realms (isolated tenants), clients, users, groups, roles and permissions, bulk actions, CSV
  import, mail templates, languages (English, French), a Next.js admin console and an Admin API.
- **Audit and operations**: audit log with retention, signed webhooks, administrator alerts, a tamper-evident log
  sent to a SIEM, Prometheus metrics, `idp doctor`, automatic signing-key rotation, backup and restore scripts, signed
  images with SBOM.
- **Keys**: private keys stay in OVH KMS or HashiCorp Vault Transit.

## Quick start

```bash
git clone https://github.com/DoctorPok42/Oh-My-SSO.git && cd Oh-My-SSO
cp .env.example .env && cp admin/.env.example admin/.env.local
make dev && make run          # databases in Docker, then the IdP on :8080
```

Then the Admin API and the console, and the first administrator: [Getting started](docs/GETTING-STARTED.md).

## Documentation

- [Getting started](docs/GETTING-STARTED.md): run it from a fresh clone (local development, Docker Compose on a server), troubleshooting.
- [Production deployment](docs/PRODUCTION.md): Docker Compose on one host (`compose.example.yml`, `.env.example`), OVH KMS or Vault, TLS reverse proxy, first deployment, updates (`scripts/deploy.sh`), backups, checklist.
- [Languages](docs/I18N.md): how the language is chosen, adding a language.
- [Roadmap](docs/ROADMAP.md): what is shipped, what comes next.
- [Changelog](CHANGELOG.md): releases and the manual steps of each update.
- [Security policy](SECURITY.md) and [threat model](docs/THREAT_MODEL.md): how to report a flaw, what is protected and what is not.
- [Contributing](CONTRIBUTING.md)
- [Admin console](admin/README.md)
- `make help`: every command, grouped.

## Licence

[Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for third-party components.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.png">
    <img src="docs/assets/banner-light.png" alt="Oh My SSO: single sign-on for your apps, on your own servers" width="100%">
  </picture>
</p>
