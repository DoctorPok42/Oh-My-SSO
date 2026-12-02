#!/usr/bin/env python3
"""Writes the conformance suite's test plan configurations (conformance/run.sh).

Usage: make_configs.py <out-dir>, with on stdin the JSON that run.sh builds:
{"password": "...", "secrets": {"conformance-1": "...", ...}}.
Prints one line per plan: "<plan name with variants> <config file>".
"""

import json
import os
import sys

SUITE = "https://localhost.emobix.co.uk:8443"
ISSUER = "https://omso.test/r/conformance"
USER = "conformance"

# One alias per plan: they can run side by side, and each client registers
# the URLs of the aliases it is used with (run.sh).
PLANS = [
    ("oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]",
     "omso-basic", "conformance-1"),
    ("oidcc-config-certification-test-plan",
     "omso-config", "conformance-1"),
    ("oidcc-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=static_client]",
     "omso-rpi-logout", "conformance-1"),
    ("oidcc-backchannel-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=static_client]",
     "omso-bc-logout", "conformance-bc"),
    ("oidcc-frontchannel-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=static_client]",
     "omso-fc-logout", "conformance-fc"),
]


def browser(password):
    """The suite's browser: signs in on the login page (login.js posts the
    form, then reloads the page: consent or the callback), and goes through
    the sign-out pages."""
    login = f"{ISSUER}/oidc/login*"
    return [
        {
            "comment": "authorization request: sign in when asked",
            "match": f"{ISSUER}/oidc/authorize*",
            "tasks": [
                {
                    "task": "Pick the account",
                    "optional": True,
                    "match": login,
                    "commands": [
                        # The screenshot prompt=login and max_age=1 ask for.
                        ["wait", "xpath", "//*", 10, "Sign in|Pick an account|Allow", "update-image-placeholder-optional"],
                        ["click", "css", "button.account-pick", "optional"],
                    ],
                },
                {
                    "task": "Sign in",
                    "optional": True,
                    "match": login,
                    "commands": [
                        ["text", "id", "identifier", USER, "optional"],
                        # Optional: already signed in, the page is the consent one.
                        ["text", "id", "password", password, "optional"],
                        ["click", "id", "password-submit", "optional"],
                        # The reload is asynchronous: consent, or the callback.
                        ["wait", "xpath", "//button[@value='allow'] | //*[@id='submission_complete']", 10],
                    ],
                },
                {
                    "task": "Consent (offline_access)",
                    "optional": True,
                    "match": f"{ISSUER}/*",
                    "commands": [["click", "css", "button[value=allow]", "optional"]],
                },
                {
                    "task": "Verify Complete",
                    "commands": [["wait", "id", "submission_complete", 10]],
                },
            ],
        },
        {
            "comment": "RP-initiated logout",
            "match": f"{ISSUER}/oidc/logout*",
            "tasks": [
                {
                    "task": "Confirm the sign-out",
                    "optional": True,
                    "match": f"{ISSUER}/oidc/logout/confirm*",
                    "commands": [["click", "css", "button[value=signout]"], ["wait", "contains", "/test/", 10]],
                },
                {
                    "task": "Front-channel page",
                    "optional": True,
                    "match": f"{ISSUER}/oidc/logout/frontchannel*",
                    "commands": [["wait", "contains", "/test/", 10]],
                },
                {
                    "task": "Verify Complete",
                    "optional": True,
                    "match": "*/test/*/post_logout_redirect*",
                },
            ],
        },
    ]


# Tests where the OP must show an error page instead of redirecting: the
# suite keeps a screenshot of it.
REDIRECT_URI_ERROR_MODULES = ["oidcc-ensure-registered-redirect-uri", "oidcc-ensure-request-object-with-redirect-uri"]


def error_page(text):
    return [{
        "comment": "expect an error page, no redirect",
        "match": f"{ISSUER}/oidc/authorize*",
        "tasks": [{
            "task": "Expect an error page",
            "commands": [["wait", "xpath", "//*", 10, text, "update-image-placeholder"]],
        }],
    }]


def logout_page(password, *commands):
    """Signs in as usual, then runs commands on the sign-out page."""
    return [browser(password)[0], {
        "comment": "RP-initiated logout",
        "match": f"{ISSUER}/oidc/logout*",
        "tasks": [{"task": "Sign-out page", "commands": list(commands)}],
    }]


def overrides(password):
    """The modules whose browser steps differ (the suite's own CI does the same)."""
    shot = lambda text: ["wait", "xpath", "//*", 10, text, "update-image-placeholder"]
    out = {m: {"browser": error_page("redirect_uri")} for m in REDIRECT_URI_ERROR_MODULES}
    logout = "oidcc-rp-initiated-logout-"
    for m in ("bad-post-logout-redirect-uri", "query-added-to-post-logout-redirect-uri",
              "modified-id-token-hint", "bad-id-token-hint"):
        out[logout + m] = {"browser": logout_page(password, shot("error"))}  # refused: an error, no redirect
    # No id_token_hint: the user confirms first (an error is allowed too).
    out[logout + "no-id-token-hint"] = {"browser": logout_page(password, shot("Sign out of|error"))}
    for m in ("no-params", "only-state"):
        out[logout + m] = {"browser": logout_page(
            password, ["click", "css", "button[value=signout]"], shot("You are signed out"))}
    out[logout + "no-post-logout-redirect-uri"] = {"browser": logout_page(password, shot("You are signed out"))}
    return out


def main():
    # The configs go under the current directory (conformance/), nowhere else.
    root = os.path.realpath(os.getcwd())
    out = os.path.realpath(sys.argv[1])
    if os.path.commonpath([root, out]) != root:
        sys.exit(f"make_configs.py: {sys.argv[1]} is outside {root}")
    data = json.load(sys.stdin)
    secrets = data["secrets"]
    os.makedirs(out, exist_ok=True)
    for plan, alias, client in PLANS:
        cfg = {
            "alias": alias,
            "description": f"Oh-My-SSO, {alias}",
            "server": {"discoveryUrl": f"{ISSUER}/.well-known/openid-configuration"},
            "client": {"client_id": client, "client_secret": secrets[client]},
            "client2": {"client_id": "conformance-2", "client_secret": secrets["conformance-2"]},
            "client_secret_post": {"client_id": "conformance-post", "client_secret": secrets["conformance-post"]},
            "browser": browser(data["password"]),
            "override": overrides(data["password"]),
            # Tests do not depend on how pages look: faster.
            "options": {"browsercontrol_css_enable": False},
        }
        path = os.path.join(out, f"{alias}.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        print(f"{plan} {path}")


if __name__ == "__main__":
    main()
