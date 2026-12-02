#!/bin/sh
# Runs in node:22-alpine (conformance/run.sh): writes to /out an ES5 copy of
# the login pages' scripts, for the suite's browser. It is HtmlUnit, whose
# JavaScript engine cannot read async/await: without this the suite could
# not sign in. Real browsers get the original files; only the "omso" proxy
# of conformance/compose.yml serves these.
set -eu
cd /work
if [ ! -d node_modules/@babel/preset-env ]; then
  npm init -y >/dev/null
  npm install --silent --no-audit --no-fund --ignore-scripts @babel/core@7 @babel/cli@7 @babel/preset-env@7 whatwg-fetch@3
fi
printf '{"presets": [["@babel/preset-env", {"targets": "ie 11", "modules": false}]]}\n' > babel.config.json
for f in login.js password.js autopost.js frontchannel.js; do
  {
    cat node_modules/whatwg-fetch/dist/fetch.umd.js
    # HtmlUnit has no Intl.PluralRules: English plural rules are enough.
    echo 'if (typeof Intl === "undefined") { Intl = {}; } if (!Intl.PluralRules) { Intl.PluralRules = function () { this.select = function (n) { return n === 1 ? "one" : "other"; }; }; }'
    npx babel --config-file /work/babel.config.json "/src/$f"
  } > "/out/$f"
done
