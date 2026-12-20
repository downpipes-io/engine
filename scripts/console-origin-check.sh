#!/bin/sh
# CONSOLE ORIGIN CHECK for scripts/deploy.sh, which sources this file straight after the Node floor, from the
# repo root, before anything else runs. CONSOLE_ORIGIN under [vars] in wrangler.toml is the one address the
# engine accepts console requests from, compared exactly with the browser's Origin header. The file ships with
# the vendor's own console address, which is not a console you run: left as it is, your console is refused at
# sign-in. scripts/console-origin-check.mjs reads the value with the TOML parser in node_modules and refuses
# the deploy (exit 2, with the line to set) until it is the exact https origin of YOUR console. There is no
# override, because a console cannot be hosted on the vendor's domain.
# test/validate-deploy-console-origin.ts drives this file.
node ./scripts/console-origin-check.mjs ./wrangler.toml || exit $?
# END CONSOLE ORIGIN CHECK
