# Production deployment

One host with Docker Compose: `compose.example.yml` and `.env.example`, the images the CI publishes on Docker Hub,
and a TLS reverse proxy (nginx) on the host. Read [GETTING-STARTED.md](GETTING-STARTED.md) first.

## Target topology

```
internet ──443──▶ nginx on the host (TLS) ──▶ 127.0.0.1:8080  idp    https://sso.example.com
                                         └──▶ 127.0.0.1:3000  admin  https://admin.example.com  (VPN / IP allow-list, or private network: section 4)

networks of compose.yml:
  edge   172.30.20.0/24  idp, idp-admin, admin: egress (OVH KMS, SMTP, api.pwnedpasswords.com, clients' jwks_uri). Gateway 172.30.20.1 = TRUSTED_PROXIES
  admin  172.30.10.0/24  internal: admin 172.30.10.10 ──▶ idp-admin 172.30.10.20:8090 (ADMIN_API_ALLOWED_CIDRS)
  data   internal        idp, idp-admin ──▶ postgres, valkey
```

Never published: `idp-admin` (8090), PostgreSQL, Valkey. `idp` and the console are published on `127.0.0.1` only.

**Outbound access to `api.pwnedpasswords.com` (HTTPS, port 443).** On by default for every realm, it checks new passwords against Have I Been Pwned. Only the first 5 characters of the password's SHA-1 leave the server (k-anonymity). If the host cannot reach that API, passwords are still accepted: the 100,000 most common passwords stay refused locally, and each attempt logs a warning and waits up to 3 s. To keep the server off the Internet, turn the check off per realm: `docker compose run --rm idp settings set --realm <realm> --password-breach-check=false`.

Two files, in the checkout and never committed (both are in `.gitignore`), hold the whole deployment:

| File | Copied from | Holds |
| --- | --- | --- |
| `.env` (`chmod 600`) | `.env.example` | every setting and secret. `idp` and `idp-admin` read it whole; compose takes the values of the other services from it (`${...}`) |
| `compose.yml` | `compose.example.yml` | the services. No secret, one line to edit |

## 1. Prerequisites

- Docker Engine 28+ with Compose v2.33+ (`gw_priority` in `compose.example.yml`).
- Two DNS names and their certificates: `sso.example.com` (public IdP) and `admin.example.com` (console).
- nginx on the host (or as a service of `compose.yml`, section 4).
- **OVH KMS**: an OKMS domain and an access certificate (other key managers: section 2).
- An **SMTP server** with a mailbox for the IdP. `SMTP_SECURITY=none` is refused in production except to localhost.
- PostgreSQL and Valkey run in `compose.yml` (volumes `db-data`, `valkey-data`), on the internal `data` network.
  Valkey requires `VALKEY_PASSWORD` (`idp` and `idp-admin` refuse to start in production without it). An external
  PostgreSQL works too: its URL in `DATABASE_URL`, with `sslmode=require` or stricter. So does an external Valkey
  (managed or shared): an ACL user (`VALKEY_USERNAME`), TLS (`VALKEY_TLS`, `VALKEY_TLS_CA_FILE`), a logical database
  of its own (`VALKEY_DB`), or Sentinel (`VALKEY_ADDR` lists the sentinels, `VALKEY_SENTINEL_MASTER`); see
  `.env.example`. A cluster is detected from its nodes in `VALKEY_ADDR`. Sentinel and cluster are not covered by the
  tests of this repository.

## 2. Key manager

The IdP signs tokens and encrypts secrets (TOTP, ...) through the key manager: private keys never leave it.

**OVH KMS** (`KEYMANAGER_BACKEND=ovhkms`): in the OVHcloud manager, create an OKMS domain and an access certificate
for it. Put the certificate and its private key in `./certs/` of the checkout (mounted read-only on `/certs`; the
containers run as uid 65532, which must be able to read them), then set `OVHKMS_ENDPOINT`, `OVHKMS_DOMAIN_ID`,
`OVHKMS_CLIENT_CERT_FILE=/certs/...` and `OVHKMS_CLIENT_KEY_FILE=/certs/...` in `.env`.

**Other key managers.** OVH KMS is the one used here. Also supported: a real **Vault**
(`KEYMANAGER_BACKEND=vault`: initialised, unsealed, with its own storage and backups), with the Transit engine:

```bash
vault secrets enable transit          # another mount path: set VAULT_TRANSIT_MOUNT (and edit the policy paths)
vault policy write oh-my-sso - <<'POLICY'
path "transit/keys/*"    { capabilities = ["create", "read", "update"] }
path "transit/sign/*"    { capabilities = ["update"] }
path "transit/encrypt/*" { capabilities = ["update"] }
path "transit/decrypt/*" { capabilities = ["update"] }
POLICY
vault token create -policy=oh-my-sso -period=768h -orphan   # -> VAULT_TOKEN
```

Set `VAULT_ADDR` and `VAULT_TOKEN` in `.env`. A static `VAULT_TOKEN` is never renewed by the servers: use a
**periodic token** that you renew (Vault Agent, cron) or a long-lived one, and alert before it expires, otherwise
signing stops.

Preferred: **AppRole**, which the servers renew (or replace by a new login) on their own, so no token expires:

```bash
vault auth enable approle
vault write auth/approle/role/oh-my-sso token_policies=oh-my-sso token_ttl=1h token_max_ttl=24h
vault read -field=role_id auth/approle/role/oh-my-sso/role-id                    # -> VAULT_APPROLE_ROLE_ID
vault write -f -field=secret_id auth/approle/role/oh-my-sso/secret-id            # -> VAULT_APPROLE_SECRET_ID
```

Set `VAULT_APPROLE_ROLE_ID` and `VAULT_APPROLE_SECRET_ID` (or `VAULT_APPROLE_SECRET_ID_FILE`, a file re-read at each
login, which lets you rotate the secret id) instead of `VAULT_TOKEN`. Optional: `VAULT_APPROLE_MOUNT` (default
`approle`), `VAULT_TRANSIT_MOUNT` (default `transit`), `VAULT_NAMESPACE` (Vault Enterprise / HCP). A failing login
at startup stops the server; later failures are logged and retried. `local_dev` keeps the keys in memory: development only, never in production.

## 3. Configure

```bash
git clone https://github.com/DoctorPok42/Oh-My-SSO.git oh-my-sso && cd oh-my-sso
cp compose.example.yml compose.yml
cp .env.example .env && chmod 600 .env
```

**`.env`**: under each setting that differs, `.env.example` gives its production value (`# Production:`). In short:

| Settings | Production value |
| --- | --- |
| `APP_ENV` | `production` |
| `PUBLIC_URL` | `https://sso.example.com`. The console's issuer is `PUBLIC_URL/r/master` |
| `WEBAUTHN_RP_ID`, `WEBAUTHN_RP_ORIGINS` | `sso.example.com`, `https://sso.example.com`. **Required**: the master realm accepts only passkeys and security keys. Changing the RP ID later invalidates every registered passkey: choose it once |
| `POSTGRES_PASSWORD`, `POSTGRES_HOST` | `openssl rand -hex 32`, `postgres`. `DATABASE_URL` is built from them |
| `VALKEY_ADDR`, `VALKEY_PASSWORD` | `valkey:6379`, `openssl rand -hex 32`. The `valkey` service of `compose.yml` takes the same password |
| `KEYMANAGER_BACKEND`, `OVHKMS_*` | `ovhkms` and the KMS access (section 2); delete the `VAULT_*` lines |
| `TRUSTED_PROXIES` | `172.30.20.1` (section 4) |
| `SMTP_*` | your mail server |
| `ADMIN_API_ALLOWED_CIDRS` | `172.30.10.10/32`: the console's address in `compose.yml` (required in production) |
| `ADMIN_PANEL_URL`, `IDP_INTERNAL_URL` | `https://admin.example.com`, `http://idp:8080` |
| `ADMIN_SESSION_SECRET` | `openssl rand -base64 32`. Changing it signs every admin out |
| `ADMIN_OIDC_CLIENT_SECRET` | empty for now: the bootstrap prints it (section 5) |
| `IMAGE_IDP`, `IMAGE_IDP_ADMIN`, `IMAGE_ADMIN` | a release (`1.2.3`), or a commit sha (below) |

**`compose.yml`**: one line to edit, the `extra_hosts` of `admin`: the host name of `PUBLIC_URL`. The console's
server calls the IdP at its public URL (the OIDC issuer must match exactly), through nginx on the host
(`host-gateway`) and its valid certificate. Optional, commented in the file:

- a mail server of another compose project on the same host (e.g. Mailcow): join its network, and map the host
  name of `SMTP_HOST` to its SMTP container with `extra_hosts`;
- extra languages: the `./locales` and `./admin-locales` volumes ([I18N.md](I18N.md));
- nginx as a service of the file (section 4);
- `build:` instead of `image:`, to build the images from the checkout.

The `dev-*` services at the end of the file (profile `dev`) are for local development only: they never start in
production, and you may delete them from `compose.yml`.

**Images.** Every push on `main` that passes CI publishes `doctorpok/omsso:<image>-<commit sha>` and
`doctorpok/omsso:<image>-latest`, for `idp`, `idp-admin`, `migrate` and `admin`. `IMAGE_IDP`, `IMAGE_IDP_ADMIN`,
`IMAGE_MIGRATE` and `IMAGE_ADMIN` choose the tag of each image. Pin a release (`1.2.3`, with the manual steps of [CHANGELOG.md](../CHANGELOG.md)) or a commit (its full sha), the
same one for `idp`, `idp-admin` and `migrate`: the `migrate` image holds the database migrations of that commit,
which must match the code of the other two. `idp` and `idp-admin` refuse to start on a database that lacks a
migration they need. The checkout plays no part in the migrations. The console image has no build-time setting:
everything comes from its environment.

A release (`vX.Y.Z` tag) re-tags the images of its commit as `<image>-X.Y.Z`; they are signed with cosign (keyless,
by the `Release` workflow) and carry an SBOM. Check one before deploying it:

```bash
cosign verify doctorpok/omsso:idp-1.2.3 \n  --certificate-identity-regexp '^https://github.com/DoctorPok42/Oh-My-SSO/.github/workflows/release.yml@refs/tags/v' \n  --certificate-oidc-issuer https://token.actions.githubusercontent.com
# the SBOM: cosign verify-attestation --type spdxjson (same flags) doctorpok/omsso:idp-1.2.3
```

## 4. Reverse proxy (nginx on the host)

nginx terminates TLS and forwards to the ports `compose.yml` publishes on `127.0.0.1`.

```nginx
# /etc/nginx/conf.d/oh-my-sso.conf
server {
    listen 80;
    server_name sso.example.com admin.example.com;
    return 301 https://$host$request_uri;
}

# --- public IdP --------------------------------------------------------------
server {
    listen 443 ssl;
    http2 on;
    server_name sso.example.com;

    ssl_certificate     /etc/letsencrypt/live/sso.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/sso.example.com/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

    client_max_body_size 1m;

    # For the orchestrator (the HEALTHCHECK of the images reaches the container
    # directly): it tells anyone that the database or Valkey is down.
    location = /readyz { return 404; }

    location / {
        proxy_pass         http://127.0.0.1:8080;
        proxy_set_header   Host              $host;
        # Overwrite, never append ($proxy_add_x_forwarded_for would keep what the client sent):
        proxy_set_header   X-Forwarded-For   $remote_addr;
        proxy_set_header   X-Forwarded-Proto $scheme;
    }
}

# --- admin console: restricted -----------------------------------------------
server {
    listen 443 ssl;
    http2 on;
    server_name admin.example.com;

    ssl_certificate     /etc/letsencrypt/live/admin.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/admin.example.com/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

    allow 203.0.113.0/24;   # your VPN / office range
    deny  all;

    location / {
        proxy_pass         http://127.0.0.1:3000;
        proxy_set_header   Host              $host;
        proxy_set_header   X-Forwarded-For   $remote_addr;
        proxy_set_header   X-Forwarded-Proto $scheme;
    }
}
```

Then:

- **`TRUSTED_PROXIES`**: nginx reaches `idp` through its published port, so `idp` sees every request coming from the
  gateway of the network that carries its default route: `edge` (`gw_priority: 1`), gateway `172.30.20.1`. That is
  the value of `TRUSTED_PROXIES`, safe because the port is bound to `127.0.0.1`. Check it once: the audit log must
  show the clients' addresses, not a `172.x.x.1`. If it shows the gateway of another network of `idp` (e.g.
  `172.29.1.1` with a Mailcow network), add that one too. A network's gateway:
  `docker network inspect oh-my-sso_edge -f '{{(index .IPAM.Config 0).Gateway}}'`. Because nginx overwrites
  `X-Forwarded-For` with `$remote_addr`, the default header is right; use `CLIENT_IP_HEADER` only if you forward the
  address in another header.
- **Rate limits** (per client address, so `TRUSTED_PROXIES` must be right): `/token`, `/par`, `/introspect` and `/revoke`
  count the requests that authenticate no client (600/min per address) and the failed secrets of a client_id
  (10/15 min per address); a client that proves its secret is never limited by them. `/userinfo` counts the calls without a live access token under the same 600/min. A `client_assertion`
  (`private_key_jwt`) counts as a secret. A client's own service account
  gets 60 `client_credentials` tokens per minute, whatever the address (only requests with the right secret count).
  The SAML endpoints allow 300 requests per
  minute per address. The sign-in page allows 20 failed sign-ins per 15 minutes per address; a sign-in that succeeds is
  not counted, so the users of an office behind one address do not block each other. A refusal is `429` with
  `Retry-After`: applications should wait that long before retrying. The `RATE_LIMIT_*` variables of `.env.example`
  change these values.
- **The console reaches the IdP through nginx**: its `extra_hosts` sends the host name of `PUBLIC_URL` to the host.
  nginx must listen on every address (`listen 443`, as above), and the firewall must accept connections from the
  Docker networks to the host's port 443.
- Certificates: `certbot certonly --webroot` (or the DNS challenge) for both names; reload nginx after renewal
  (`nginx -s reload`). Test the config before reloading: `nginx -t`.

**nginx in `compose.yml` instead**: uncomment its service; remove the `ports:` of `idp` and `admin` and the
`extra_hosts` of `admin`; set `TRUSTED_PROXIES=172.30.20.10` (its fixed address). Its alias, the host name of
`PUBLIC_URL` on `edge` (in the commented service), lets the console reach the IdP through it. In its configuration,
`proxy_pass http://idp:8080;` and `proxy_pass http://admin:3000;`.

**Console on a private network only** (Twingate, Tailscale…) instead of `allow`/`deny`. Example: Twingate connector
in Docker on `bridge`, host gateway `172.17.0.1` (`docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}'`).

```nginx
# Port 80 block: server_name sso.example.com only.
# IdP server block: add listen 172.17.0.1:443 ssl; (the console reaches it through host-gateway, 172.17.0.1).
server {                        # any other name on 443: TLS refused (nginx 1.19.4+)
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    ssl_reject_handshake on;
}
server {
    listen 172.17.0.1:443 ssl;  # no [::] listener, no allow/deny; the rest as above
    server_name admin.example.com;
}
```

- Twingate Resource: `172.17.0.1`, TCP 443, alias `admin.example.com` (or the name, with
  `extra_hosts: ["admin.example.com:172.17.0.1"]` on the connector), for the administrators' group.
- `ufw allow from 172.17.0.0/16 to any port 443 proto tcp`; `systemctl edit nginx`: `After=docker.service`,
  `Wants=docker.service` (Docker creates `172.17.0.1`). `ss` shows only `0.0.0.0:443`: expected.
- Certificate by DNS challenge (`certbot --dns-cloudflare`, …), then delete the name's public DNS record.
- Check: `curl -sI --resolve admin.example.com:443:172.17.0.1 https://admin.example.com` answers; with the public
  address, the TLS handshake fails.
- Sign-in stays on `PUBLIC_URL`: the master realm's IP allowlist (section 7) lists public addresses. Console audit
  entries show the connector's address (`172.17.0.x`).

## 5. First deployment

```bash
docker compose pull
docker compose up -d       # migrations first, then idp, idp-admin and the console
# exec, not run: `run` would start a second idp-admin with the same fixed IP ("Address already in use")
docker compose exec idp-admin /usr/local/bin/idp-admin bootstrap --email you@example.com --admin-url https://admin.example.com
```

The bootstrap creates the `master` realm, the `sso-admin` client and the first admin, and prints, once, an activation
link and `OIDC_CLIENT_SECRET=...`. Copy the secret into `.env` as **`ADMIN_OIDC_CLIENT_SECRET`**, then
`docker compose up -d admin`: the console is recreated with it (until then it answers every request with a
configuration error). Open the activation link (it points at `https://sso.example.com`), choose the password, enrol
an authenticator app, sign in on `https://admin.example.com`.

Then create your real realm and clients from the console. Do **not** run `dev seed` (demo user and secret) or the
SAML test service provider in production.

## 6. Verify

```bash
docker compose run --rm --no-deps idp doctor                   # every setting and dependency at once
curl -fsS https://sso.example.com/health                       # the process runs
docker compose ps                                              # idp, idp-admin, valkey: healthy
curl -fsS https://sso.example.com/r/master/.well-known/openid-configuration | head
docker compose run --rm idp keys list --realm master          # a signing key must be listed
docker compose run --rm idp mail test --to you@example.com    # SMTP works
docker compose run --rm idp settings set --realm <realm> --notification-email=true --suspicious-login-email=true   # security alerts
```

The issuer must read `https://sso.example.com/r/<realm>` everywhere.

## 7. Operate

- **Update**: wait for the CI of the commit to be green (its `docker` job pushes the images), then:
  ```bash
  scripts/deploy.sh --package all --version <release or commit sha>   # or --package idp|idp-admin|admin, --version 1.2.3
  ```
  It pulls the images of that tag (a tag the CI has not pushed yet stops it there, nothing changed), writes the
  `IMAGE_*` lines of `.env`, dumps the database to `./backups/` (the last ten are kept; `--no-backup` skips it; the
  migrations are not automatically reversible), then runs `docker compose up -d`: only the containers whose image or
  settings changed are recreated, and `migrate` applies the pending migrations before `idp` and `idp-admin` start.
  `--package idp` or `idp-admin` also moves `migrate` to that tag. `idp` and `idp-admin` then report healthy only
  once the database and Valkey answer (`GET /readyz`, the `HEALTHCHECK` of the images, not published by the nginx
  above), and the console waits for them. Rollback: deploy the previous sha. The older version starts on the newer database and logs a warning, which
  is safe only when the migrations in between did not remove or rename anything; otherwise restore the dump taken
  by the deploy (`scripts/restore.sh`, [BACKUP.md](BACKUP.md)).
  Recreating `idp-admin` during a bulk action or a CSV import is safe: on `SIGTERM` it finishes the requests in flight
  (15 s at most), then the job stops **at the item it is on** (an item is never left half done), lists the items it did
  not get to as _not processed_ in its report, and writes a `bulk.interrupted` audit entry naming them (an import ends
  as _interrupted_). The container is given 30 s to do so (`stop_grace_period` of `compose.example.yml`: keep it if
  you write your own compose file; Docker's default of 10 s is too short). Start the action again on the items left. A
  process that is killed anyway leaves a job that another `idp-admin` marks as interrupted once it has been silent for
  2 minutes (a bulk action) or 10 minutes (an import); the realm takes no new one before.
  `idp` is given the same 30 s: it finishes the requests in flight (15 s at most) before it closes the database.
  Usernames and e-mail addresses are stored in lower case: signing in does not depend on the case typed. The migration
  that converts them (`normalize_user_identifiers`) stops, changing nothing, when two accounts of a realm differ only
  by case, and names them: rename or delete one, then deploy again.
  Over https, the IdP's security cookies (session, sign-in steps, device, OIDC/SAML binding) are named
  `__Host-<name>-<realm>`, with `Path=/` and no `Domain`: a neighbouring subdomain can no longer plant a session of
  its choice. Upgrading signs nobody out: the former cookies (`sso_session`, `sso_device`...) are still read by this
  version and replaced at the browser's next visit; the next version stops reading them. Password expiry is off
  (`password_expiry_days: 0`) until a realm sets it, in the console or the Admin API, and only when e-mail is
  configured: an expired password must be replaced at sign-in (see **Required actions**). An earlier upgrade set
  the former default (90 days, never applied) back to 0, and passwords count as changed on the day of the upgrade
  that brought the expiry: no realm starts expiring passwords on upgrade.
  **Valkey password**: from this version, `idp` and `idp-admin` refuse to start in production without
  `VALKEY_PASSWORD`. Before deploying it, set `VALKEY_PASSWORD=<openssl rand -hex 32>` in `.env` and copy the
  `command`, `environment` and `healthcheck` of the `valkey` service of `compose.example.yml` into `compose.yml`;
  `deploy.sh` stops, changing nothing, while either is missing. The deploy then restarts Valkey with the password
  (its data are kept in `valkey-data`). Rolling back to an older version afterwards: remove `--requirepass` from
  `compose.yml` first, older versions send no password.
  **E-mail verification**: the claim `email_verified` now comes from the account's verified state (a link e-mailed
  to the address was used, or an administrator marked it), no longer from a profile key. The upgrade moves the
  `email_verified: true` that administrators had put in profiles to that state and removes the key; every other
  address starts **not verified**: applications that require `email_verified = true` refuse those users until they
  confirm their address (account console > Profile > "Send a verification e-mail", or the console's user drawer), or
  until an administrator marks it verified. Choosing a password with an e-mailed invitation or reset link verifies the
  address too.
- **Required actions**: what a user must do at sign-in before any application accepts them, in this order: a new
  password (forced by an administrator, or expired), a second factor, a confirmed e-mail address, first and last
  name. They are set per user (console > Users > Required at sign-in) or per realm (Settings > Security, MFA page).
  Requiring a new password of a user signs them out everywhere and e-mails them a link.
  Until they are done, no authorization code, token or SAML assertion is issued, the tokens already out are refused
  (`/userinfo`, `/introspect`, refresh: `invalid_grant`, and the refresh works again afterwards), and the session
  does not open the account console, nor add a second factor before a new password. Turning a realm rule on therefore also stops the users
  already signed in, offline sessions included, until they come back through the sign-in page. A password that
  expires during a session does not stop it.
  Whoever holds a stolen password cannot replace it: one an administrator forced only changes through the link sent
  by e-mail, whatever the second factors of the account (the thief may have added one: reset its MFA too). An expired
  one is changed on the spot after a recent second factor (or passkey), else through a link too. Nobody is asked to confirm an address while
  `SMTP_HOST` is not set; if the links do not arrive (administrators included),
  `idp settings set --realm <realm> --require-verified-email=false` lets everyone in again within a minute.
  An application that signs users in through `POST /auth/login` itself must send `"required_actions": true`, then
  send the browser back to its authorization request: the 403 `password_change_required` and `password_expired` it
  gets without it go away in the next version.
- **Settings**: after a change of `.env`, `docker compose up -d` recreates the containers that use it.
- **Realms**: the public server keeps each realm it serves for a minute: disabling a realm, or enabling it again,
  takes effect there within a minute (as the realm settings do).
- **E-mails**: every e-mail goes through an outbox, a table of the database (`email_outbox`): the request that asks for
  it writes a row, and the dispatchers of `idp` and `idp-admin` send the rows that are due (each row by one server,
  `FOR UPDATE SKIP LOCKED`). When the mail server fails, the e-mail is tried again 30 s later, then after a delay that
  doubles up to every 2 h, for 24 h, or until the link it carries expires (activation: `invite_ttl_hours`, reset:
  `password_reset_ttl_minutes`), whichever comes first; a refusal of the mail server (bad address) ends it at once. A
  restart or an SMTP outage loses nothing: the rows wait, and a server stopping in the middle of an e-mail leaves it
  due for the next one. An e-mail whose link was used or replaced meanwhile, or whose account was deleted, is
  cancelled rather than sent. The link of a reset, activation or verification e-mail is kept encrypted with the key
  manager (envelope, like the TOTP secrets). Delivery is at least once: a server killed between the mail server's
  answer and the update of the row sends that e-mail again. The logs say `e-mail not sent, will try again` (warning)
  at each failed attempt and `e-mail not sent` (error) when it gives up: alert on the second. Each e-mail writes one
  `notification.sent` audit entry when it ends (sent or failed). The console shows the latest e-mails of an account
  in its drawer (status, attempts, last error) with **Send again** for a failed one, and an import's report counts its
  invitations sent, waiting and not delivered, with **Send these invitations again**. Ended e-mails are purged with
  the realm's data retention.
- **Valkey outage**: the servers go on in a degraded mode. While Valkey does not answer, each server keeps the
  short-lived state of sign-ins in its own memory: rate limits, lockout counters of unknown identifiers and of
  devices, second-factor challenges, OIDC and SAML flows. Sessions and tokens are in PostgreSQL and keep working (the
  lockout of accounts too). The sign-ins in progress when Valkey stopped must start again; new ones work, and those
  started during the outage finish after it. `GET /readyz` answers 200 `{"status":"degraded"}` (the containers stay
  healthy), the dashboard shows Valkey down, and the logs say `valkey: unreachable, degraded mode` (an error, repeated
  every 5 minutes), then `valkey: reachable again` with the duration: alert on the first. With several servers, the
  degraded mode is per server: limits and counters apply per server, and a sign-in started on one server fails on
  another unless the load balancer keeps each browser, and each application's code exchange, on the same server.
  Replay protection (SAML requests, authorization codes) then covers what a server saw itself during the outage
  only. In the console, administrators' rights are checked in the database, and changes to the master realm are
  refused until Valkey answers (the other admins' tokens could otherwise keep a right just withdrawn). Valkey must
  answer when a server starts.
- **Backups**: `scripts/backup.sh` dumps PostgreSQL (users, clients, audit log) to `./backups/`
  (the last ten are kept; `deploy.sh` runs it before a deploy with migrations); `scripts/restore.sh <dump> --yes`
  puts it back. The key manager (Vault's Transit keys, or the OKMS domain and its access certificate) is backed up
  separately: without it, encrypted secrets and signing keys are lost even with a good dump. What each loss costs, and
  how to rehearse a restore: [BACKUP.md](BACKUP.md).
- **Purge**: every hour, `idp` and `idp-admin` delete what has ended longer ago than the realm's retention (Settings >
  General > Data retention, 90 days by default): expired or revoked sessions and tokens, used or expired reset and
  activation links, address verification links, e-mails of the outbox that were sent, failed or cancelled, sign-in
  attempts, remembered accounts and trusted devices unused for that long. Each row is
  deleted by one server (batches of 1000, `FOR UPDATE SKIP LOCKED`); the logs show `purge: expired data deleted` with
  the counts.
- **Copies of personal data** (account console > Your data, GDPR articles 15 and 20): a user asks for one after
  confirming it's them; `idp` makes it in the background (profile, groups and roles, second factors without their
  secrets, sessions, applications and consents, trusted devices, sign-in history, the audit entries about the account,
  without the names of the administrators who acted on it), keeps it in the database (`data_exports`, one per user)
  and e-mails a link to the page where it is downloaded, after a new confirmation. The sign-in history and the audit
  entries keep their 10 000 newest rows each; the document names the lists it cut under `truncated`. The purge deletes it 7 days after it was made, whatever the realm's retention (`purge: data exports
  deleted`), and deleting the account deletes it at once. Asking for it and downloading it are in the audit log
  (`user.data_export_requested`, `user.data_exported`) and in the user's account activity.
- **Deleting an account** (GDPR article 17): whoever deletes it (an administrator, a bulk action, or its owner),
  the account goes with every row of its own (sessions and tokens, factors, consents, devices, e-mails waiting,
  copies of its data) and with what still names it elsewhere, in one transaction: its sign-in attempts are deleted;
  in the audit log the network addresses and browsers of what it did, and of the sign-ins made with its name, are
  cleared, and its username and e-mail address become `[deleted]` (details included, and in the entries about it,
  the names and addresses it had or asked for and the recipients of its e-mails); the same in the reports of
  bulk actions and user imports. The entries keep their action, date and the account's id: what was done stays
  visible, without saying who. `user.deleted` lists the applications that received the account's data: tell them
  (article 19). Out of reach: database backups (they expire with their rotation; after a restore, delete again the
  accounts deleted since the dump), copies already sent elsewhere (e-mails, applications), and the `user.import_finished`
  entries written before this version, which list the accounts they created without their id: a name or an address
  that such an account changed since stays there. Kept on purpose: the suspensions (Timeouts) that targeted the
  account, with the reason an administrator typed (also in the audit log): write reasons without personal data.
- **Deletion by its owner**, per realm (Settings > General > "Let users delete their account", off by default,
  never in `master`; `idp settings set --account-deletion`): from the account console (Your data), after
  confirming it's them. The account is signed out everywhere and deleted 14 days later by the hourly purge (`purge:
  accounts deleted at their owner's request`); the user is e-mailed the date. In between, applications refuse it
  (the browser shows why and leads to the account console) and the user may sign in there and keep it; an
  administrator may cancel too (user drawer). Audit: `user.deletion_requested`, `user.deletion_cancelled`,
  `user.deleted` (actor system, reason `user_request`).
- **E-mail change by the user** (GDPR article 16), per realm (Settings > General > "Let users change their e-mail
  address", off by default; `idp settings set --email-change`): from the account console (Profile), after
  confirming it's them. A link goes to the new address; the account keeps the old one until it is opened, then
  switches to the new one, verified, and the old address is e-mailed (`email_changed`). A new request, a
  verification e-mail or an administrator changing the address cancels a pending change. A password reset link
  e-mailed to the old address stops working once the address changed, whoever changed it. Needs e-mail: without
  SMTP the setting cannot be turned on. Audit:
  `user.email_change_requested`, `user.email_changed`, `user.email_change_cancelled`.
  **Before turning it on, check how your applications recognize their users.** The OIDC `sub` never changes (it is
  the account id, or a pairwise value derived from it), nor does a SAML NameID in the persistent format. An
  application that matches accounts by e-mail address instead (a SAML client with the NameID `emailAddress`, or one
  that reads the `email` claim rather than `sub`) sees a new user after a change: a second account, or none. Switch
  those SAML clients to the persistent NameID first (Clients > the client > NameID format).
- **Audit log retention**: 1 year by default, per realm (Settings > Audit: 30 days to 10 years, or unlimited; any
  value from 30 to 3650 days through the Admin API, `audit_log_retention_days`, 0 = unlimited). **Upgrading applies the
  1-year default to every existing realm**: set Unlimited (or a longer period) before the first purge if older entries
  must stay. The same
  purge then deletes the older entries of that realm once a day (`purge: audit log entries deleted`). Shortening it
  deletes entries for good within a day: export the audit log first (Audit Log > Export) or rely on the database
  backups if a copy must be kept. The change itself is in the audit log (`settings.updated`), and so is what each daily
  purge deletes: one `audit_log.purged` entry per realm and day that deleted something (count, date limit, retention).
  A purge that did not finish (server stopping, database error) still records what it deleted, with the status
  failure and `interrupted`; the next hourly pass finishes it, with an entry of its own.
- **Audit log webhooks** (Audit Log > Webhooks): per realm, an endpoint receives the entries of the actions it picks
  (or all of them) as a JSON `POST`: `{"type": "<action>", "timestamp": ..., "data": <the entry, as the audit export
  shows it>}`, signed as [Standard Webhooks](https://www.standardwebhooks.com): `webhook-id` (the delivery, the same at
  every attempt: deduplicate on it), `webhook-timestamp` (Unix seconds) and `webhook-signature: v1,<base64
  HMAC-SHA256 of "id.timestamp.body">`, keyed with the base64 part of the `whsec_...` secret shown once at creation (or
  at **Regenerate**). Check it with any Standard Webhooks library and refuse old timestamps. Writing the entry queues a
  row in `webhook_deliveries` (idp or idp-admin); every idp server posts the queue, 4 at a time (every 5 s), waits
  10 s per attempt, tries again after 10 s, 30 s, 1 min... up to 1 h apart on anything but a 2xx (redirects are not
  followed), and gives up after 24 h. An endpoint that is down (no answer, 5xx, 408, 429) holds its other deliveries
  back as long, so it does not delay the other webhooks; one that refuses an entry (another 4xx) holds back only
  that one. The drawer lists the deliveries (status, HTTP answer,
  error) with **Send again**. Delivery is at least once, in no guaranteed order; a bulk action is one delivery
  (`bulk.completed`). The body is built when it is posted: an account erased meanwhile is already anonymized in it.
  Changing a webhook takes `realm:write` and `audit_log:read`; the page, its log and **Send again** take
  `audit_log:read`, and show the URL without its query string (`?…`: it may hold a key of the endpoint; type the
  whole URL again to change it). https and public addresses only, unless `WEBHOOK_PRIVATE_NETWORKS=true` (then http
  and private addresses too, e.g. a collector next to the IdP). Delivered and failed rows go with
  `expired_data_retention_days`; deleting a webhook deletes its log.
- **External identity providers** (console *Identity providers*, per realm). Kinds, set at creation: generic OIDC
  (Entra ID single tenant, Google, any OpenID Connect provider), **GitHub**, **Entra ID multi-tenant**.
  - Register the **Redirect URI** shown in the drawer (`<PUBLIC_URL>/r/<realm>/federation/<alias>/callback`), then set
    the issuer (Entra ID single tenant: `https://login.microsoftonline.com/<tenant id>/v2.0`; Google:
    `https://accounts.google.com`), client id and secret (stored encrypted). Changing a provider needs `realm:write`
    and `user:write`. https only, unless `FEDERATION_PRIVATE_NETWORKS=true`. Starts per address:
    `RATE_LIMIT_FEDERATION_PER_IP` (300/1m).
  - Account, in order: already linked; else the one with the same e-mail address (**Link**); else a new one (**Create**);
    else refused. Linking and creating need a verified address: `email_verified`, or **Trust its e-mail addresses**
    (only for a provider that checks them: a single Entra tenant, Google Workspace).
  - One person per provider; the issuer cannot change. To re-link a person whose account the provider made again,
    unlink it in the user drawer. For a new Entra client id, tick **Unlink every user**.
  - Generic Entra ID: add the optional claim `auth_time` to the ID token (needed to sign in again) and `email` if it
    is not in the token; otherwise `/userinfo` is asked.
  - Without `auth_time`, a new account can add its first factor only in the step-up window after its creation: prefer
    a provider that sends it. Second factor and required actions apply after the provider, as after a password.
    Disabling an account at the provider does not end its sessions here.
  - **Send users straight to this provider** (one per realm) skips the form, except after sign-out. If the provider is
    down: `<PUBLIC_URL>/r/<realm>/account?local=1`, then the password.
  - **GitHub**: an OAuth app (or GitHub App) with the Redirect URI as callback; scopes `read:user user:email`. The
    account is the numeric id, not the login. The address is the primary one GitHub verified; without `user:email`,
    there is none (no link, no creation). A new sign-in cannot be asked: a step-up is refused (`reauth_unproven`) and
    sessions are *unproven*, so applications sending `prompt=login`, `max_age` or SAML `ForceAuthn` cannot sign in
    through GitHub. github.com only, not GitHub Enterprise Server.
  - **Entra ID multi-tenant**: an app registration with *Accounts in any organizational directory* (personal accounts
    optional). It signs in at `common`; each tenant's issuer is checked, and the token's `tid` must match it.
    **Accepted tenants** (tenant ids) limit them; empty: any tenant, personal accounts included. Entra ID does not verify
    `email`, which any tenant's administrator can set (nOAuth): an address counts as verified only with the optional
    claim `xms_edov` (add it with `email` and `auth_time` in *Token configuration*), and **Trust its e-mail addresses**
    is refused. Without `xms_edov`, linking by address and creation are refused. For a single tenant whose addresses
    are checked, use a generic OIDC provider at its own issuer.
- **Audit log integrity** (F-38): each entry is hashed when written, then chained to the previous entry of its
  realm a few seconds later (one server at a time). A deleted, changed or added entry breaks the chain; the retention
  purge and a GDPR erasure do not. Every chain is checked daily; an anomaly is logged and raises the `audit_tampered`
  alert. `idp audit verify [--realm <name>]` lists them and exits 1 if there is one.
  - **Key**: `AUDIT_CHAIN_KEY` (base64, 32 bytes or more: `openssl rand -base64 32`), the same for idp, idp-admin and
    the `idp` commands, kept out of the database and its backups. With it the hashes are HMACs that someone who can
    only write to the database cannot forge; without it they are plain SHA-256 (`idp doctor` warns in production).
    Rotation: `AUDIT_CHAIN_KEY=old,new` everywhere, then `new,old`, then `new` once the retention has deleted what
    `old` signed. Set it before the first start, or run `idp audit verify` only after the servers restarted with it.
  - **Upgrade**: existing entries are sealed as they are, in the background (a log of millions takes a while); what happened to
    them before is not provable.
  - **Limits**: an entry is protected only by its own hash until sealed (seconds). Someone holding the key can rewrite
    everything, and an old head can be replayed: the SIEM copy is the proof then.
- **SIEM** (F-38): `AUDIT_SIEM_URL` sends every sealed entry, in order, at least once (duplicates share an `id`):
  `syslog+tls://host:6514` (`AUDIT_SIEM_CA_FILE`; `AUDIT_SIEM_CERT_FILE` + `AUDIT_SIEM_KEY_FILE` for a client
  certificate), `syslog+tcp://host:601`, `syslog+udp://host:514`, or OTLP/HTTP `https://host:4318/v1/logs`
  (`AUDIT_SIEM_HEADERS=Authorization=Bearer%20xyz`). The entry is JSON with `seq` and the hashes. Only OTLP is
  acknowledged: syslog can lose entries, and UDP cuts those over 64 KiB. While the collector fails, entries wait in
  the database and the `siem_failing` alert goes after 5 minutes. idp and idp-admin both send: the collector must be
  reachable from both. `idp doctor` connects to it. The SIEM keeps what it received: a GDPR erasure does not reach it.
- **Sign-in networks** (Settings > Security > IP allowlist, per realm): when the list is set, signing in (password
  or passkey) is only possible from its addresses; elsewhere the sign-in page says so (403 `network_not_allowed`)
  before any password is checked, so those attempts do not count towards the lockout. Sessions already open and the
  applications' servers (token, userinfo, JWKS, metadata) are not filtered. Set it on the **master** realm to the
  administrators' office or VPN addresses: nobody elsewhere can then lock an administrator out. The address checked is
  the one `TRUSTED_PROXIES` gives (the audit log shows it). Changes apply within a minute. Locked out of the console
  by a list that leaves you out: `docker compose exec idp-admin /usr/local/bin/idp-admin recover ip-allowlist`
  empties the master realm's list (break-glass, every administrator alerted).
- **Account lockout** (Settings > Security > Brute-force protection): after that many wrong passwords, an account is
  locked for every device, except the devices its owner signed in from in the last 90 days (the `sso_device`
  cookie of a past session): someone who only knows the identifier can no longer keep its owner out. A known device
  that typed the wrong passwords itself has its own counter and stays locked too. The "account locked" e-mail, the
  console status and **Unlock** are unchanged; unlocking lifts the lock everywhere.
- **Key rotation**: the signing key of each realm is rotated by itself once it is `key_rotation_interval_days` old
  (Settings > Security; 90 by default, 0 = never) and the old one is retired after its grace period. By hand:
  `docker compose run --rm idp keys rotate --realm <realm> [--bits 3072]`, wait for tokens to expire, then
  `keys retire`. SAML: `keys rotate --purpose saml_signing`, share the new metadata with service providers, then
  `keys activate --purpose saml_signing`.
- **SAML metadata refresh**: a SAML client given a metadata URL (console, or `--metadata-url` of the CLI) has it fetched
  again every `saml_metadata_refresh_hours` (Settings > Security; 24 by default, 0 = never), by every instance but once
  per client. Endpoints (ACS, SLO) and certificates follow the metadata; the certificates mirror it, so one the
  provider stops publishing is removed. The entity ID and the NameID format never change, and a document for another
  entity, with no certificate or unreadable is refused (the error shows in the client drawer and the audit log). The
  encryption certificate is only replaced when encryption is already on. Per client, "Apply changes automatically"
  (default) applies what the provider published; turned off (`--metadata-review`), the changes wait in the drawer for
  **Apply** or **Discard**. **Refresh now** fetches at once. Only https URLs on public addresses are fetched, without
  redirects and up to 1 MiB; `BACKCHANNEL_LOGOUT_PRIVATE_NETWORKS=true` also allows http and private addresses. When the
  last certificate of the provider is 30 then 7 days from its end, a `client.certificate_expiring` audit entry and a
  warning log are written (e-mail comes with the admin alerts).
- **Encrypted SAML assertions**: set the service provider's RSA encryption certificate (console: Advanced SAML
  settings; CLI: `--encryption-cert-file`; or its metadata, `KeyDescriptor use="encryption"`). Assertions are then
  sent encrypted with AES-256-GCM, which the provider must support. Empty the field to stop.
- **Several SAML ACS**: besides the default ACS URL, a SAML client lists indexed ACS (console: Indexed ACS; CLI:
  `--acs-endpoint <index>=<url>`, repeatable; metadata: every HTTP-POST `AssertionConsumerService` with its `index`).
  An AuthnRequest naming one of them, by URL or by `AssertionConsumerServiceIndex`, is answered there; an ACS that is
  not registered is refused. Without either, the response goes to the default ACS URL; given both, the URL decides.
  A client without indexed ACS answers any index at its ACS URL, as before.
- **IdP-initiated SAML sign-in (application portal)**: a SAML client with Open from the application portal (Advanced
  SAML settings, off by default) is listed, for the users its roles and groups allow, in their account (Connected
  apps > Open an application); a portal of your own links to the launch URL shown under the box
  (`/r/<realm>/saml/idp-init?entity_id=<entity ID>`). The user signs in as usual, then an unsolicited response (no
  `InResponseTo`) goes to the default ACS with the default RelayState. A `RelayState` parameter of the link is only
  accepted for a page of the application: a path, or a URL on the origin of its ACS or default RelayState. Errors
  (cancelled, access refused) stay on the IdP's page, nothing is posted to the provider. Turn it on only for a service
  provider that accepts unsolicited responses.
- **Clients without a secret** (`private_key_jwt`, RFC 7523): a confidential client can prove itself with a short JWT
  signed by its own key instead of a secret (console: client > Token endpoint auth method; CLI: `idp oidc clients
  create --auth-method private_key_jwt --jwks-file keys.json` or `--jwks-uri https://...`). Give either its public
  keys (a JWK set: 1 to 10 RSA keys of 2048 bits or more, distinct `kid`s when there are several) or the https URL
  where it publishes them. The assertion goes in `client_assertion` on `/token`, `/introspect` and `/revoke`, with
  `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`. Its `iss` and `sub` are the
  client_id, its `aud` the realm's issuer (`PUBLIC_URL/r/<realm>`), and it needs a `jti` and an `exp` within the hour.
  Each assertion works once: its `jti` is remembered until it expires. Only RS256 is accepted for now (PS256 and ES256
  come with the FAPI profiles). Such a client has no secret: "Regenerate secret" is refused, and a secret left from
  before the switch no longer works. A `jwks_uri` is read when needed and kept 5 minutes; an unknown `kid` reads it
  again. It is read at most once a minute: when it cannot be read, the keys read before stay in use (a warning is
  logged with its host) and it is tried again a minute later. It must be a public https address: private, loopback
  and link-local addresses are refused when connecting, IPv4 ones inside IPv6 too (a NAT64 address, as DNS64 gives
  for an IPv4-only host, is checked as the IPv4 it carries; 6to4 is refused), redirects are not followed, and the
  document is limited to 64 KiB. `idp` needs outbound HTTPS to it. Without that access, paste
  the keys instead.
- **Pushed authorization requests** (PAR, RFC 9126): a client posts the parameters of its authorization request to
  `/r/<realm>/oidc/par` (announced as `pushed_authorization_request_endpoint`), authenticated as on `/token` (a public
  client sends only its `client_id`). The request is checked as `/authorize` would, then the answer (`201`) holds a
  `request_uri` valid 60 seconds; the browser goes to `/authorize?client_id=...&request_uri=...`, which works once and
  ignores any other parameter. The parameters thus never travel through the browser. Require it per client (console:
  client > Require pushed authorization requests; CLI: `idp oidc clients create --require-par`) or for every OIDC
  client of a realm (Settings > Security; CLI: `idp settings set --require-par=true`, announced by discovery as
  `require_pushed_authorization_requests`): an `/authorize` request without `request_uri` is then sent back to the
  application with `invalid_request`. The admin console always signs in through PAR, so the master realm may require
  it too.
- **DPoP** (RFC 9449, tokens bound to a key): a client that sends a `DPoP` header to `/token`, a proof signed by a key
  of its own (a JWT of type `dpop+jwt`, the public key in its `jwk` header, an algorithm of
  `dpop_signing_alg_values_supported`: ES, RS, PS 256/384/512 or EdDSA; RSA of 2048 bits or more), gets
  `"token_type": "DPoP"` and an access token whose `cnf.jkt` is the key's SHA-256 thumbprint; a public client's
  refresh token then only works with a proof of the same key. Without the header, tokens stay bearer ones. A proof
  works once, for its method and URL (`htm`, `htu`, query left aside), within a minute of its `iat` (30 seconds
  ahead at most). `/userinfo`
  takes `Authorization: DPoP <token>` with a proof that also carries the token's hash (`ath`), and refuses a bound
  token sent as `Bearer`; `/introspect` answers `"token_type": "DPoP"` and the `cnf`. `dpop_jkt` on `/authorize`, or a
  proof sent with a pushed request to `/par`, binds the code to a key. Require it per client (console: client >
  Require DPoP-bound tokens; CLI: `idp oidc clients create --require-dpop`): its token requests without a proof get
  `invalid_dpop_proof`. An API that accepts these tokens must check the proof itself (signature, `htm`, `htu`, `iat`,
  `ath`, the key's thumbprint equal to `cnf.jkt`, each `jti` once) or ask `/introspect`; one that cannot must refuse
  tokens with a `cnf` claim, as the Admin API does. Server nonces (`DPoP-Nonce`) are not used.
- **Device authorization grant** (RFC 8628: CLI, TV, connected object): allow the grant per client (console: Grant
  types > Device code; CLI: `--grant urn:ietf:params:oauth:grant-type:device_code`), no redirect URI needed. The device
  posts `client_id` and `scope` (with `openid`) to `/r/<realm>/oidc/device_authorization`, authenticated as on
  `/token`, shows the `user_code`, then polls `/token` (`grant_type=urn:ietf:params:oauth:grant-type:device_code`) with
  its `device_code`: `authorization_pending`, `slow_down` (faster than the interval), `access_denied`, `expired_token`,
  or its tokens, once (DPoP, `offline_access` and ID token as for a code; without `offline_access` they end with the
  approving browser session). The user types the code at `/r/<realm>/oidc/device` (case and dashes ignored), signs in,
  and approves on a consent page always shown, warning against codes sent by others, never remembered. Settings >
  Sessions: `device_code_lifetime_seconds` (600, 60–3600), `device_poll_interval_seconds` (5, 1–60). Sessions >
  Devices (pending) lists waiting requests with the device's IP and cancels them (`access_denied`). Audited:
  `device.approved`, `device.denied`, `device.cancelled` (not the requests: any public `client_id` can make one). Both
  endpoints count against `RATE_LIMIT_OIDC_PER_IP`, bounding user code guesses (8 letters of 20). No `resource`
  indicator on this grant yet.
- **Token exchange** (RFC 8693): allow the grant on a confidential client (console: Grant types > Token exchange;
  CLI: `--grant urn:ietf:params:oauth:grant-type:token-exchange`; never `sso-admin`). It posts to `/token` the user's
  access token as `subject_token` (`subject_token_type=urn:ietf:params:oauth:token-type:access_token`), with optional
  `scope` and `resource` (or `audience`). It gets its own access token for the same session: scopes among the subject
  token's, never longer-lived, revoked with it, and only if the user may use the client (roles, MFA, consent). Any live
  user token of the realm is accepted: allow the grant only to trusted services. Audited once per client and grant
  (`token.exchanged`). Exchanges count against `RATE_LIMIT_OIDC_PER_IP`: keep the token until `expires_in`.
- **API resources** (RFC 8707, console: Applications > API Resources; API: `/api-resources`): declare each API that
  accepts the realm's access tokens with its identifier (an absolute URI, usually its base URL, which cannot change)
  and its scopes (OIDC client scopes, one at least). A client asks for a token meant for it with `resource=<identifier>`
  on `/authorize` (code flow) or `/token` (`client_credentials`); the access token then has the identifier as `aud`
  and only the API's scopes besides `openid`, `profile`, `email` and `offline_access`. The ID token keeps the client as
  audience. A client may ask for an API only if it may have one of its scopes (for a service account, through its
  roles); otherwise, or for an unknown identifier, the answer is `invalid_target`. The code exchange and a refresh may
  name some of the resources of the authorization, not new ones; without `resource` they get all of them. Without
  `resource` nothing changes: the token's `aud` is the client_id. An API checks `aud` (and `scope`) in each token,
  or calls `/introspect`, whose `aud` is the same. A client scope of an API cannot be deleted while the API uses
  it. Deleting an API leaves its access tokens valid until they expire, but every refresh of an authorization that
  included it gets `invalid_target`: the users of those applications sign in again.
- **Offline sessions** (`offline_access`, needs the `refresh_token` grant): the refresh token belongs to a session of its
  own, so it survives a browser sign-out and the 8 h SSO session. It ends after `offline_session_idle_days` without a
  refresh (30) or `offline_session_max_days` after creation (365); the refresh token lasts the idle period, not the
  client's `refresh_token_ttl`. Set them in Settings > Sessions, `/settings` or `idp settings set
  --offline-session-idle-days/--offline-session-max-days`. Users list and end them in the account console (Sessions),
  admins in Sessions > Apps (offline) (`GET /sessions?offline=true`). A password or MFA reset or change, a timeout, a
  suspension, an account deletion or "sign out everywhere" ends them; a browser sign-out does not. Audited as
  `session.offline_started`. Older refresh tokens keep following their browser session; `sid` after a refresh is the
  offline session's.
- **Refresh token reuse interval** (`refresh_token_reuse_interval`, per OIDC client, 0 to 10 s, 0 by default): a used
  refresh token sent again is a replay that revokes the whole authorization (`token.reuse_detected`), unless it comes
  back within N seconds of its first use (lost response, parallel requests): it then gets new tokens, logged but not
  audited; the lost refresh token stays valid, a revoked one stays revoked. Cost: a theft used within N s of the app's
  own refresh goes undetected and keeps its own token chain until the session ends (about 6% of thefts at 10 s with
  5-minute access tokens). Set in the client drawer or `PATCH /clients/{id}`, audited in `client.updated`.
- **Web origins** (`web_origins`, per OIDC client, CORS): a page reads the response of `/token`, `/userinfo`,
  `/introspect` or `/revoke` only from one of the client's web origins (`https://host[:port]`, or `http` on localhost;
  no path, no wildcard), by default those of its redirect URIs. The client is the one the request names; never cookies.
  A preflight accepts the origins of every active client of the realm (cached 30 s). Other `/oidc/` endpoints answer
  no cross-origin read; the JWKS and rate-limit errors stay open. Set in the drawer, `PATCH /clients/{id}` or
  `--web-origin`, audited in `client.updated`.
- **Back-channel and front-channel logout** (OIDC Back-/Front-Channel Logout 1.0): per OIDC client,
  `backchannel_logout_uri` and `frontchannel_logout_uri` (client drawer or `PATCH /clients/{id}`). The discovery
  announces both, with `sid`. The clients that got an ID token of a session are told when it ends: sign-out,
  RP-initiated logout, an admin, a timeout, a password or MFA reset, a suspension, an account deletion, "sign out
  everywhere". Not when it only expires: the application's own session runs out too.
  - Back channel: a `logout+jwt` (`iss`, `aud`, `sub`, `sid`, `events`, no `nonce`) signed with the realm's ID token
    key, POSTed as `logout_token`; 200 or 204 is success. The revocation queues it in `logout_outbox` (idp or
    idp-admin); every idp server sends the queue, 4 at a time (at once for its own revocations, else every 5 s),
    waits 5 s per attempt, tries again after 10 s, 30 s, 1 min... up to 1 h apart, and gives up after 24 h or at once
    on an HTTP 3xx or 4xx except 408, 425, 429 (redirects are not followed), with a
    `client.backchannel_logout_failed` audit entry. The URI is https (http on loopback only). idp reaches public
    addresses only, unless `BACKCHANNEL_LOGOUT_PRIVATE_NETWORKS=true`; in `compose.yml` it goes out through `edge`.
  - Front channel: the URI must have the origin of a redirect URI. When the user signs out in the browser
    (RP-initiated logout, account console), a "Signing you out" page loads it in a hidden iframe with `iss` and `sid`
    (4 s at most). Browsers that block third-party cookies defeat it: prefer the back channel.
- **Open Graph image**: `GET /og-image.png` (`?theme=dark` for the dark one) serves the `docs/assets` banner, built into
  the binary. No page links it: use its absolute URL in an `og:image` tag. Cached a day.
- **Break-glass** (lost admin access or console secret):
  `docker compose exec idp-admin /usr/local/bin/idp-admin recover admin --email ...` or `recover client-secret` (then
  the new secret in `ADMIN_OIDC_CLIENT_SECRET` and `docker compose up -d admin`), `recover timeouts`, `recover
  ip-allowlist` (the master realm's IP allowlist left everyone out). Every admin is alerted by e-mail.
- **Logs**: `docker compose logs -f idp idp-admin`. `LOG_FORMAT=json` writes one JSON object per line for a log
  collector; `LOG_LEVEL` (default `info`) sets the level. `idp` logs one line per request (method, path without its
  query string, status, duration, realm, client address). Every line of a request carries its `request_id`, and so
  do its audit entries (`details.request_id`): from an entry, find what the server logged. A proxy's `X-Request-Id`
  is kept when it looks like an ID. `ADMIN_API_LOG_REQUESTS=true` logs each Admin API call with its duration.
  Docker keeps at most 5 files of 50 MB per service (`x-logging` in `compose.yml`: change `max-size` and `max-file`
  there, then `docker compose up -d`); a log collector reads them from `/var/lib/docker/containers/*/*-json.log`.
- **Diagnosis**: `docker compose run --rm --no-deps idp doctor` checks everything at once, one `OK` / `OFF` /
  `WARN` / `FAIL` line each, and exits 1 on a `FAIL` (`--no-deps`: without it, Compose starts `migrate` first and
  applies the migrations, without the backup `deploy.sh` takes): database and schema version, clock drift against PostgreSQL, Valkey, the key
  manager (a real signature with the master realm's key), SMTP (connection, STARTTLS and AUTH, nothing sent), SPF and
  DKIM of the `SMTP_FROM` domain (DKIM only under the usual selectors), `PUBLIC_URL` (the master realm's discovery
  answers with the same issuer, TLS certificate valid for 14 more days), `TRUSTED_PROXIES`, WebAuthn (RP ID and
  origins against `PUBLIC_URL`, and the MFA policies of master that allow no passkey), the GeoIP database.
  Run it after each change of `.env`, and when something fails.
- **Metrics**: `METRICS_ADDR=:9100` serves Prometheus `GET /metrics` on that port of `idp` and `idp-admin`, outside
  the public server: scrape it from a Prometheus on their Docker network, never through nginx. Metrics:
  `omsso_http_request_duration_seconds{method,route,code}` (requests of `idp`, by route pattern: count, errors,
  latency), `omsso_audit_events_total{action,status}` (sign-ins `auth.login`, failures `auth.login_failed` and
  `auth.mfa_failed`, lockouts `user.locked`… every action of the audit log), `omsso_tokens_issued_total{type}`,
  `omsso_dependency_up{dependency}` (`postgresql`, `valkey`, `kms` with a real signature, `smtp` connection; checked
  at each scrape; absent when not configured), and the Go runtime and process metrics (`go_*`, `process_*`).
- **Administrator alerts** (master realm, Settings > General): expiring SAML certificates, failed or overdue key
  rotation, failing e-mails, a locked master account, a failed purge or an unreachable KMS are e-mailed and posted as
  JSON to the webhook, each at most once a day (hourly for outages). With a secret, posts carry
  `X-OMSSO-Signature: t=<unix>,v1=<hex HMAC-SHA256 of "<unix>.<body>">`. Private webhook addresses need
  `BACKCHANNEL_LOGOUT_PRIVATE_NETWORKS=true`.
- **Sizing**: Argon2id uses 64 MiB of RAM per password hash; `PASSWORD_HASH_CONCURRENCY` (default 4) caps parallel
  hashes. Each Go process opens at most 25 database connections.
- Optional `GEOIP_DB_PATH` (MaxMind / DB-IP country `.mmdb`, mounted read-only in `idp`) enables the "sign-in from a
  new country" signal.

## Pre-launch checklist

- [ ] `APP_ENV=production`, `PUBLIC_URL` in https, the startup logs show no "development only" warning
- [ ] `idp doctor` reports no `FAIL`, and every `WARN` is understood
- [ ] `.env` is `chmod 600` and the only file with secrets: none in `compose.yml`
- [ ] `KEYMANAGER_BACKEND=ovhkms`, the OKMS domain and its access certificate backed up
- [ ] PostgreSQL backed up, restore tested; PostgreSQL, Valkey and the Admin API unreachable from the internet
- [ ] `VALKEY_PASSWORD` set, and required by the `valkey` service of `compose.yml` (`--requirepass`)
- [ ] `TRUSTED_PROXIES` set, the audit log shows the clients' addresses; the proxy overwrites `X-Forwarded-For`
- [ ] `ADMIN_API_ALLOWED_CIDRS` = the console only; console restricted (VPN / allow-list)
- [ ] Master realm: IP allowlist set to the administrators' networks (Settings > Security), your own address in it
- [ ] SMTP with TLS, `mail test` received, alerts enabled on each realm
- [ ] `AUDIT_CHAIN_KEY` set on every server, stored out of the database and its backups; `AUDIT_SIEM_URL` set (TLS or
  OTLP), `idp doctor` reaches the collector, and `idp audit verify` reports `OK`
- [ ] Outbound HTTPS to `api.pwnedpasswords.com` allowed from the `edge` network, or the breach check turned off on each realm (`settings set --password-breach-check=false`, see section 2)
- [ ] `WEBAUTHN_RP_ID` final, with `WEBAUTHN_RP_ORIGINS` = `PUBLIC_URL`: every account of the master realm signs in with a
  passkey or a security key only, so without them nobody can open the console (`idp doctor` checks this, and the
  MFA policies of master). A lost key is replaced with `idp-admin recover admin`: backup codes do not work there
- [ ] `SECURITY_CONTACT` set, so `/.well-known/security.txt` tells researchers whom to write to (optional; 404 without it)
- [ ] `IMAGE_*` pinned to a commit sha, the same one for `idp`, `idp-admin` and `migrate`
- [ ] `dev seed`, the test SAML SP, default passwords and `dev-root-token` all gone
