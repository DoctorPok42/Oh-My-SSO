# OpenID conformance suite

`make conformance` (or `conformance/run.sh [filter]`) runs the
[OpenID Foundation's conformance suite](https://gitlab.com/openid/conformance-suite) against this checkout, on one
Docker network, and exits non-zero on a failure or a warning that is not expected. Needs Docker, curl, openssl and
python3; the first run pulls the suite's images and builds `idp` (a few minutes).

| Plan | Certification profile | Alias (filter) |
| --- | --- | --- |
| `oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]` | Basic OP | `omso-basic` |
| `oidcc-config-certification-test-plan` | Config OP | `omso-config` |
| `oidcc-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=static_client]` | RP-Initiated OP | `omso-rpi-logout` |
| `oidcc-backchannel-rp-initiated-logout-certification-test-plan[...]` | Back-Channel OP | `omso-bc-logout` |
| `oidcc-frontchannel-rp-initiated-logout-certification-test-plan[...]` | Front-Channel OP | `omso-fc-logout` |

`make conformance plan=logout` runs the plans whose alias contains `logout`. Not run: the implicit, hybrid and form
post plans (only the `code` flow is served), dynamic registration (not offered), session management (no
`check_session_iframe`).

## Results (release-v5.3.5, 2026-12-02)

| Plan | Modules | Failures | Warnings |
| --- | --- | --- | --- |
| Basic OP | 36 | 1 (`oidcc-refresh-token`) | 7 |
| Config OP | 2 | 0 | 0 |
| RP-Initiated OP | 12 | 0 | 0 |
| Back-Channel OP | 3 | 0 | 0 |
| Front-Channel OP | 3 | 0 | 0 |

- `oidcc-refresh-token`: the ID token of a refresh has the `auth_time` of the offline session (created at the code
  exchange), not of the sign-in (OIDC Core, section 12.2). Fixing it needs the sign-in time stored on the offline
  session (see the `shortcut:` of `SessionService.CreateOffline`).
- Warnings, accepted: `client_id` in the ID token (added by the OIDC library); `email` in the ID token for
  `scope=email`; the `profile` claims a user has no value for (`name`...); no `acr` claim for `acr_values` (todo,
  lot 10).
- REVIEW: the modules that keep a screenshot for a human (error pages, "Sign out of...?", "You are signed out",
  `prompt=login`, `max_age=1`); the browser steps check the page's text before taking it.
- The clients are created with `--no-pkce`: Oh-My-SSO requires PKCE by default, OpenID Connect Core does not and the
  suite's clients do not send it.
- The suite's browser is HtmlUnit, whose JavaScript engine cannot read the login page's scripts (`async`/`await`,
  `Intl.PluralRules`): `es5-assets.sh` gives it an ES5 copy, served by the `omso` proxy only.

## How it works

- `compose.yml`: the suite (`nginx`, `server`, `mongodb`, the images of `SUITE_VERSION`, `release-v5.3.5` by
  default) and a throwaway Oh-My-SSO (`idp` built from this checkout, PostgreSQL and Valkey in memory, a Vault dev
  server, `omso`: TLS in front of idp as `https://omso.test`).
- `run.sh` makes a CA in `.certs/` (certificates of `omso.test` and of the suite's
  `localhost.emobix.co.uk`; idp trusts it through `SSL_CERT_FILE` to post the back-channel logout tokens), downloads
  the suite's scripts at the same version into `.suite/`, starts a fresh stack, creates the realm `conformance`, its
  user and the clients with `idp dev seed` and `idp oidc clients create`, writes the plans' configurations
  (`make_configs.py`: clients, and the browser steps that sign in through the login page), then runs
  `run-test-plan.py`.
- Results: `results/<date>/` (configurations, `run.log`, the exported plans). The stack stays up: the suite's pages
  are on `https://localhost.emobix.co.uk:8443` (resolves to 127.0.0.1). Stop it with
  `docker compose -f conformance/compose.yml down -v`.

A local run is not a certification: that one is made on `https://www.certification.openid.net` against a public
deployment, then submitted to the OpenID Foundation.
