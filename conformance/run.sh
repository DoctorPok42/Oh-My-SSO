#!/usr/bin/env bash
# Runs the OpenID conformance suite against this checkout (conformance/README.md):
#   conformance/run.sh             every plan
#   conformance/run.sh basic       the plans whose alias contains "basic"
# Needs Docker, curl, openssl and python3. Results: conformance/results/<date>/.
# The stack stays up to browse https://localhost.emobix.co.uk:8443 (127.0.0.1);
# stop it with: docker compose -f conformance/compose.yml down -v
set -euo pipefail
cd "$(dirname "$0")"

export SUITE_VERSION="${SUITE_VERSION:-release-v5.3.5}"
SUITE_SRC="https://gitlab.com/openid/conformance-suite/-/archive/${SUITE_VERSION}/conformance-suite-${SUITE_VERSION}.tar.gz"
SUITE_URL="https://localhost.emobix.co.uk:8443" # as the suite and idp see it
ALIASES="omso-basic omso-config omso-rpi-logout omso-bc-logout omso-fc-logout"
COMPOSE=(docker compose -f compose.yml)
RESULTS="results/$(date +%Y%m%d-%H%M%S)"
FILTER="${1:-}"

log() { printf '\n== %s\n' "$*"; }

# --- 1. Certificates: one CA, trusted by idp, for the suite and omso.test ---
make_certs() {
  [[ -f .certs/omso.crt ]] && return
  log "certificates (.certs/)"
  mkdir -p .certs
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=OMSO conformance CA" \
    -keyout .certs/ca.key -out .certs/ca.crt 2>/dev/null
  leaf() { # name san
    local name="$1" san="$2"
    openssl req -newkey rsa:2048 -nodes -subj "/CN=$name" -keyout ".certs/$name.key" -out ".certs/$name.csr" 2>/dev/null
    printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$san" > ".certs/$name.ext"
    openssl x509 -req -in ".certs/$name.csr" -CA .certs/ca.crt -CAkey .certs/ca.key -CAcreateserial \
      -days 825 -extfile ".certs/$name.ext" -out ".certs/$name.crt" 2>/dev/null
  }
  leaf suite "DNS:localhost.emobix.co.uk,DNS:localhost"
  leaf omso "DNS:omso.test"
  chmod 644 .certs/*.key # read by nginx and idp, which do not run as this user
}

# --- 2. The suite's scripts (run-test-plan.py) and their Python packages ---
fetch_suite_scripts() {
  local dir=".suite/${SUITE_VERSION}"
  if [[ ! -f "$dir/scripts/run-test-plan.py" ]]; then
    log "conformance suite scripts ${SUITE_VERSION}"
    mkdir -p "$dir"
    # https only, also across redirects
    curl -fsSL --proto '=https' --proto-redir '=https' "$SUITE_SRC" |
      tar xz -C "$dir" --strip-components=1 "conformance-suite-${SUITE_VERSION}/scripts"
  fi
  if [[ ! -x .suite/venv/bin/python ]]; then
    python3 -m venv .suite/venv
    .suite/venv/bin/pip install -q -r "$dir/scripts/requirements.txt"
  fi
  RUNNER="$PWD/$dir/scripts/run-test-plan.py"
}

# --- 3. The login scripts in ES5 for the suite's browser (es5-assets.sh) ---
build_es5_assets() {
  log "login scripts for the suite's browser (.es5/)"
  mkdir -p .es5/work .es5/out
  docker run --rm -v "$PWD/es5-assets.sh:/es5-assets.sh:ro" -v "$PWD/.es5/work:/work" -v "$PWD/.es5/out:/out" \
    -v "$PWD/../internal/adapters/loginui/web:/src:ro" node:22-alpine sh /es5-assets.sh
}

# --- 4. A fresh stack (the data is in memory) ---
start_stack() {
  log "stack (docker compose -f conformance/compose.yml)"
  "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  "${COMPOSE[@]}" up -d --build
  local id
  id="$("${COMPOSE[@]}" ps -q idp)"
  for _ in $(seq 1 90); do
    [[ "$(docker inspect -f '{{.State.Health.Status}}' "$id")" == healthy ]] && return
    sleep 2
  done
  "${COMPOSE[@]}" logs idp | tail -30
  echo "idp did not become healthy" >&2
  exit 1
}

idp() { "${COMPOSE[@]}" run --rm --no-deps -T idp "$@"; }

# --- 5. The realm, its user and the suite's clients ---
seed() {
  log "realm \"conformance\", user and clients"
  PASSWORD="Conformance-$(openssl rand -hex 8)"
  idp dev seed --realm conformance --user conformance --password "$PASSWORD" >/dev/null
  local common=() a
  for a in $ALIASES; do
    common+=(--redirect-uri "$SUITE_URL/test/a/$a/callback" --post-logout-uri "$SUITE_URL/test/a/$a/post_logout_redirect")
  done
  # PKCE stays optional for these clients: OpenID Connect Core does not use
  # it, the suite's clients do not send it (one test checks it works).
  common+=(--allow-role employees --scope profile,email,offline_access --no-pkce)
  SECRETS="{}"
  create() { # client_id [flags]
    local id="$1" out secret
    shift
    out="$(idp oidc clients create --realm conformance --client-id "$id" --name "$id" "${common[@]}" "$@")"
    secret="$(sed -n 's/^client_secret: //p' <<<"$out")"
    [[ -n "$secret" ]] || { echo "$out" >&2; exit 1; }
    SECRETS="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); d[sys.argv[2]]=sys.argv[3]; print(json.dumps(d))' \
      "$SECRETS" "$id" "$secret")"
  }
  create conformance-1
  create conformance-2
  create conformance-post --auth-method client_secret_post
  create conformance-bc --backchannel-logout-uri "$SUITE_URL/test/a/omso-bc-logout/backchannel_logout"
  create conformance-fc --frontchannel-logout-uri "$SUITE_URL/test/a/omso-fc-logout/frontchannel_logout"
}

wait_suite() {
  for _ in $(seq 1 90); do
    curl -fsk -o /dev/null https://localhost:8443/api/runner/available && return
    sleep 2
  done
  echo "the conformance suite did not start" >&2
  exit 1
}

make_certs
fetch_suite_scripts
build_es5_assets
start_stack
seed

mkdir -p "$RESULTS"
plans=()
while read -r plan config; do
  case "$(basename "$config")" in *"$FILTER"*) plans+=("$plan" "$config") ;; esac
done < <(python3 make_configs.py "$RESULTS/configs" <<<"{\"password\": \"$PASSWORD\", \"secrets\": $SECRETS}")

log "waiting for the suite"
wait_suite
log "running ${#plans[@]} arguments: results in conformance/$RESULTS"
set +e
CONFORMANCE_SERVER=https://localhost:8443/ CONFORMANCE_DEV_MODE=1 \
  .suite/venv/bin/python "$RUNNER" --no-parallel --export-dir "$RESULTS" "${plans[@]}" 2>&1 | tee "$RESULTS/run.log"
status=${PIPESTATUS[0]}
set -e
log "done (exit $status). Details: $SUITE_URL (stop: docker compose -f conformance/compose.yml down -v)"
exit "$status"
