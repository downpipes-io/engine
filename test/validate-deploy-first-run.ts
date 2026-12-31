// Validates the first deploy as a customer meets it: the sign-in check, the refusal when there is no
// Cloudflare session, and the first-Owner step on a deploy with no terminal.
//
// WHAT THIS PINS, for a deploy on a machine with no Cloudflare session or with no terminal:
//   1. `npm run deploy` asks wrangler for its session BEFORE the 5 to 12 minute preflight, and stops in
//      seconds when there is none. `npx wrangler whoami` exits 0 with no session, so the check reads its words.
//   2. The binding reconcile, when it meets no session, says only "sign in". It does not print the
//      DOWNPIPE_ALLOW_BINDING_RESET=1 override (the deploy page says a first deploy must not use it, and it
//      cannot make a deploy with no session work), and it prints wrangler's text without colour codes.
//      Cloudflare's "Authentication error" (code 10000) and HTTP 401/403 are NOT treated as "not signed in":
//      they also come back for a wrong account id or a token without Workers Scripts:Edit, so that refusal
//      names all three causes and keeps the account and permission hint.
//   3. The first-Owner question takes its answer from --admin-token, --owner-email=<address> or a piped
//      answer. With none of them and no terminal it stops at that step, names the two flags, and makes and
//      prints no admin token (a token printed there would land in a CI log nobody chose).
//
// It drives the REAL deploy.sh, extracted by anchor (as test/validate-deploy-resumable.ts does), under
// /bin/sh with `npx`, `npm`, `node` and `openssl` shadowed as recording shell functions. It drives the REAL
// scripts/sync-bindings.mjs with a fake `npx` first on PATH, and for the token path with `fetch` replaced
// by a canned answer through `node --import`. No real wrangler call, no network, no account and no key
// material.
// Run: node test/validate-deploy-first-run.ts

import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { verdictReached } from "./lib/verdict-guard.ts";

let failures = 0;
let checks = 0;
function ok(label: string, cond: boolean): void {
  checks++;
  console.log(cond ? `  ok   ${label}` : `  FAIL ${label}`);
  if (!cond) failures++;
}

const ENGINE_DIR = join(dirname(fileURLToPath(import.meta.url)), "..");
const DEPLOY_SH = readFileSync(join(ENGINE_DIR, "scripts", "deploy.sh"), "utf8");
const README = readFileSync(join(ENGINE_DIR, "README.md"), "utf8");
const LINES = DEPLOY_SH.split("\n");

function anchorLine(anchor: string): number {
  const hits: number[] = [];
  LINES.forEach((l, i) => {
    if (l.includes(anchor)) hits.push(i);
  });
  if (hits.length !== 1) throw new Error(`extraction anchor "${anchor}" matched ${hits.length} lines in deploy.sh (expected exactly 1); update this test's anchors`);
  return hits[0]!;
}

// From the line after the CONSOLE_ORIGIN check to the line before the binding reconcile: the sign-in check,
// the flags, their refusals and the preflight. (The CONSOLE_ORIGIN check has its own validator.)
const FRONT = LINES.slice(anchorLine(". ./scripts/console-origin-check.sh") + 1, anchorLine("node scripts/sync-bindings.mjs")).join("\n");
// The flag parsing alone, ending where the custody contradiction check begins.
const FLAGS = LINES.slice(anchorLine("ENABLE_OPERATIONAL=0"), anchorLine('if [ "$ENABLE_OPERATIONAL" = "1" ] && [ "$BREAK_GLASS_ONLY" = "1" ]; then')).join("\n");
// The first-Owner step, to the end of the script.
const BOOTSTRAP = LINES.slice(anchorLine(`if printf "%s" "$SECRETS" | grep -q '"BOOTSTRAP_OWNER_EMAIL"'; then`)).join("\n");

// From the secret list read to the end of the script: the secret list, every key step and the first-Owner step.
const KEYS_AND_AFTER = LINES.slice(anchorLine("trap deployfix_report_state_on_exit EXIT") + 1).join("\n");
// The same, with the exit trap included, to be run as if the deploy had landed and no key was settled yet.
const TRAP_AND_AFTER = `DEPLOY_LANDED=1\nKEYS_SETTLED=0\n${LINES.slice(anchorLine("deployfix_report_state_on_exit() {")).join("\n")}`;

// CAPTURED from wrangler 4.140.0, not written from memory: `npx wrangler whoami` with no session, exit 0.
const WHOAMI_NO_SESSION = [
  " ⛅️ wrangler 4.140.0 (update available 4.160.0)",
  "───────────────────────────────────────────────",
  "Getting User settings...",
  "You are not authenticated. Please run `wrangler login`.",
  "To deploy without logging in, run a command like `wrangler deploy --temporary` to use a temporary preview account.",
].join("\n");

// CAPTURED from wrangler 4.140.0: the stderr of `wrangler deployments status` with no session and no terminal,
// colour codes included, cut at its first 300 characters.
const ESC = "\u001b";
const DEPLOYMENTS_NO_SESSION = [
  "  ⛅️ wrangler 4.140.0 (update available 4.160.0)",
  "───────────────────────────────────────────────",
  "",
  "",
  `${ESC}[31m✘ ${ESC}[41;31m[${ESC}[41;97mERROR${ESC}[41;31m]${ESC}[0m ${ESC}[1mIn a non-interactive environment, it's necessary to set a CLOUDFLARE_API_TOKEN environment variable for wrangler to work. Please go to https://developers.cl`,
].join("\n");

// REPRESENTATIVE, not captured: wrangler 4's signed-in answer.
// Only its "You are logged in" sentence is relied on.
const WHOAMI_SIGNED_IN = [
  " ⛅️ wrangler 4.140.0",
  "───────────────────",
  "Getting User settings...",
  "👋 You are logged in with an OAuth Token, associated with the email owner@example.com.",
  "┌──────────────┬──────────────────────────────────┐",
  "│ Account Name │ Account ID                       │",
  "├──────────────┼──────────────────────────────────┤",
  "│ Example      │ 0123456789abcdef0123456789abcdef │",
  "└──────────────┴──────────────────────────────────┘",
].join("\n");

interface ShellRun {
  output: string;
  exitCode: number;
  calls: string[];
  puts: Record<string, string>;
}

// HAND-WRITTEN, not captured: an "Authentication error" answer in the Cloudflare API's own form. Cloudflare
// gives code 10000 for credentials it does not accept AND for working credentials with the wrong account or
// too little permission (wrangler 4's own text for this code names the last two), so no check may read it
// as "not signed in".
const AUTH_ERROR_10000 = `${ESC}[31m✘ [ERROR]${ESC}[0m A request to the Cloudflare API (/accounts/0123456789abcdef0123456789abcdef/workers/deployments/by-script/first-run-engine) failed.\n  Authentication error [code: 10000]`;

/**
 * Runs `body` under /bin/sh with no terminal: stdin is /dev/null, or a pipe carrying `stdin` when given.
 * `npx wrangler whoami` prints the WHOAMI file and exits WHOAMI_EXIT; `npx wrangler secret put NAME` records
 * its stdin under NAME; every other npx, npm and node call is recorded and succeeds. `openssl rand` prints a
 * fixed test token.
 */
function runShell(body: string, opts: { args?: string[]; whoami?: string; whoamiExit?: number; secretList?: string; secretListExit?: number; stdin?: string | undefined } = {}): ShellRun {
  const scratch = mkdtempSync(join(tmpdir(), "dp-deploy-first-run-"));
  const callLog = join(scratch, "calls.log");
  const whoamiFile = join(scratch, "whoami.txt");
  const secretListFile = join(scratch, "secret-list.txt");
  writeFileSync(secretListFile, opts.secretList ?? "[]");
  writeFileSync(callLog, "");
  writeFileSync(whoamiFile, opts.whoami ?? WHOAMI_SIGNED_IN);
  const setArgs = (opts.args ?? []).map((a) => JSON.stringify(a)).join(" ");
  const harness = `
set -e
set -- ${setArgs}
cd ${JSON.stringify(scratch)}
CALL_LOG=${JSON.stringify(callLog)}
SCRATCH=${JSON.stringify(scratch)}
node() { printf '%s\\n' "node $*" >> "$CALL_LOG"; return 0; }
npm() { printf '%s\\n' "npm $*" >> "$CALL_LOG"; return 0; }
openssl() { printf '%s\\n' "TEST-ADMIN-TOKEN-VALUE"; }
npx() {
  printf '%s\\n' "npx $*" >> "$CALL_LOG"
  case "$*" in
    *"wrangler whoami"*)
      cat ${JSON.stringify(whoamiFile)}
      return ${opts.whoamiExit ?? 0}
      ;;
    *"wrangler secret put "*)
      cat > "$SCRATCH/put-$4"
      return 0
      ;;
    *"wrangler secret list"*)
      cat ${JSON.stringify(secretListFile)}
      return ${opts.secretListExit ?? 0}
      ;;
  esac
  return 0
}
${body}
`;
  let output = "";
  let exitCode = 0;
  try {
    output =
      opts.stdin === undefined
        ? execFileSync("/bin/sh", ["-c", harness], { encoding: "utf8", cwd: scratch, stdio: ["ignore", "pipe", "pipe"] })
        : execFileSync("/bin/sh", ["-c", harness], { encoding: "utf8", cwd: scratch, stdio: ["pipe", "pipe", "pipe"], input: opts.stdin });
  } catch (e) {
    const err = e as { stdout?: string; stderr?: string; status?: number };
    output = `${err.stdout ?? ""}${err.stderr ?? ""}`;
    exitCode = err.status ?? 1;
  }
  const calls = readFileSync(callLog, "utf8")
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l !== "");
  const puts: Record<string, string> = {};
  for (const name of ["ADMIN_TOKEN", "BOOTSTRAP_OWNER_EMAIL"]) {
    const f = join(scratch, `put-${name}`);
    if (existsSync(f)) puts[name] = readFileSync(f, "utf8");
  }
  rmSync(scratch, { recursive: true, force: true });
  return { output, exitCode, calls, puts };
}

/**
 * Runs the real sync-bindings.mjs against a scratch wrangler.toml, with a fake npx that prints `stderr` and
 * exits 1. With `api`, a token and account id are set (the settings-API path) and `fetch` is replaced, before
 * the script loads, by one that records the call and answers with `api.status` and `api.body`.
 */
function runSync(
  stderr: string,
  env: Record<string, string> = {},
  api?: { status: number; body: unknown },
): { output: string; exitCode: number; generated: boolean; npxCalls: number; fetchCalls: number } {
  const scratch = mkdtempSync(join(tmpdir(), "dp-sync-first-run-"));
  const bin = join(scratch, "bin");
  const callLog = join(scratch, "npx-calls.log");
  const errFile = join(scratch, "npx-stderr.txt");
  mkdirSync(bin);
  writeFileSync(callLog, "");
  writeFileSync(errFile, stderr);
  writeFileSync(join(bin, "npx"), `#!/bin/sh\nprintf '%s\\n' "$*" >> ${JSON.stringify(callLog)}\ncat ${JSON.stringify(errFile)} >&2\nexit 1\n`);
  chmodSync(join(bin, "npx"), 0o755);
  const toml = join(scratch, "wrangler.toml");
  writeFileSync(toml, 'name = "first-run-engine"\nmain = "src/index.ts"\n');
  const childEnv: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v === undefined) continue;
    if (["CLOUDFLARE_API_TOKEN", "CF_API_TOKEN", "CLOUDFLARE_ACCOUNT_ID", "CF_ACCOUNT_ID", "DOWNPIPE_ALLOW_BINDING_RESET"].includes(k)) continue;
    childEnv[k] = v;
  }
  childEnv.PATH = `${bin}:${process.env.PATH ?? ""}`;
  const fetchLog = join(scratch, "fetch-calls.log");
  writeFileSync(fetchLog, "");
  const nodeArgs: string[] = [];
  if (api) {
    const stub = join(scratch, "fetch-stub.mjs");
    writeFileSync(
      stub,
      `import { appendFileSync } from "node:fs";\n` +
        `globalThis.fetch = async (url) => {\n` +
        `  appendFileSync(${JSON.stringify(fetchLog)}, String(url) + "\\n");\n` +
        `  return new Response(${JSON.stringify(JSON.stringify(api.body))}, { status: ${api.status}, headers: { "content-type": "application/json" } });\n` +
        `};\n`,
    );
    nodeArgs.push("--import", pathToFileURL(stub).href);
    childEnv.CLOUDFLARE_API_TOKEN = "test-token-not-real";
    childEnv.CLOUDFLARE_ACCOUNT_ID = "0123456789abcdef0123456789abcdef";
  }
  Object.assign(childEnv, env);
  let output = "";
  let exitCode = 0;
  try {
    output = execFileSync(process.execPath, [...nodeArgs, join(ENGINE_DIR, "scripts", "sync-bindings.mjs"), "--config", toml], { encoding: "utf8", env: childEnv, stdio: ["ignore", "pipe", "pipe"] });
  } catch (e) {
    const err = e as { stdout?: string; stderr?: string; status?: number };
    output = `${err.stdout ?? ""}${err.stderr ?? ""}`;
    exitCode = err.status ?? 1;
  }
  const generated = existsSync(join(scratch, "wrangler.deploy.toml"));
  const npxCalls = readFileSync(callLog, "utf8").split("\n").filter((l) => l.trim() !== "").length;
  const fetchCalls = readFileSync(fetchLog, "utf8").split("\n").filter((l) => l.trim() !== "").length;
  rmSync(scratch, { recursive: true, force: true });
  return { output, exitCode, generated, npxCalls, fetchCalls };
}

const preflightCalls = (calls: string[]): string[] => calls.filter((c) => c.startsWith("npm run ") || c.includes("--dry-run"));
const OVERRIDE = /DOWNPIPE_ALLOW_BINDING_RESET/;

function main(): void {
  console.log("-- R1-2: no Cloudflare session stops the deploy in seconds, BEFORE the preflight --");
  {
    const r = runShell(FRONT, { whoami: WHOAMI_NO_SESSION });
    ok("the deploy stops (exit 1)", r.exitCode === 1);
    ok("no preflight member ran", preflightCalls(r.calls).length === 0);
    ok("wrangler whoami was asked", r.calls.some((c) => c.includes("wrangler whoami")));
    ok("it says NOT SIGNED IN and names `npx wrangler login`", /NOT SIGNED IN/.test(r.output) && /npx wrangler login/.test(r.output));
    ok("it says nothing was deployed or changed", /NOTHING WAS DEPLOYED AND NOTHING WAS CHANGED/.test(r.output));
    ok("it does NOT offer the binding-reset override", !OVERRIDE.test(r.output));
  }
  {
    const r = runShell(FRONT, { whoami: DEPLOYMENTS_NO_SESSION });
    ok("the no-terminal wording (CLOUDFLARE_API_TOKEN needed) stops it the same way", r.exitCode === 1 && preflightCalls(r.calls).length === 0);
  }
  {
    const r = runShell(FRONT, { whoami: AUTH_ERROR_10000, whoamiExit: 1 });
    ok("an Authentication error (code 10000) stops before the preflight with could-not-check (exit 2)", r.exitCode === 2 && preflightCalls(r.calls).length === 0 && /COULD NOT CHECK THE CLOUDFLARE SIGN-IN/.test(r.output));
    ok("...it does NOT claim the operator is signed out (the code also means wrong account or permission)", !/NOT SIGNED IN/.test(r.output));
    ok("...and it names the account and the Workers Scripts:Edit permission", /belong to the account/.test(r.output) && /Workers Scripts:Edit/.test(r.output));
  }
  {
    const r = runShell(FRONT, { whoami: AUTH_ERROR_10000, whoamiExit: 0 });
    ok("an Authentication error with exit 0 is not read as NOT SIGNED IN either", r.exitCode === 0 && !/NOT SIGNED IN/.test(r.output));
  }
  {
    const r = runShell(FRONT, { whoami: WHOAMI_NO_SESSION, args: ["--skip-preflight"] });
    ok("--skip-preflight does not skip the sign-in check", r.exitCode === 1 && /NOT SIGNED IN/.test(r.output));
  }
  {
    const r = runShell(FRONT, { whoami: "fetch failed: getaddrinfo ENOTFOUND api.cloudflare.com", whoamiExit: 1 });
    ok("a whoami that exits non-zero stops before the preflight with could-not-check (exit 2)", r.exitCode === 2 && preflightCalls(r.calls).length === 0 && /COULD NOT CHECK THE CLOUDFLARE SIGN-IN/.test(r.output));
  }

  console.log("\n-- R1-2 controls: a signed-in session goes on to the preflight --");
  {
    const r = runShell(FRONT, { whoami: WHOAMI_SIGNED_IN });
    ok("it exits 0 through the preflight", r.exitCode === 0);
    const whoamiAt = r.calls.findIndex((c) => c.includes("wrangler whoami"));
    const firstPreflight = r.calls.findIndex((c) => c.startsWith("npm run "));
    ok("whoami runs first, then the preflight", whoamiAt >= 0 && firstPreflight > whoamiAt);
    ok("it names the account it is signed in to", /Signed in to Cloudflare/.test(r.output) && /0123456789abcdef0123456789abcdef/.test(r.output));
  }
  {
    const r = runShell(FRONT, { whoami: "some wording this script has never seen" });
    ok("an unreadable answer does not block the deploy (the reconcile still refuses later)", r.exitCode === 0 && preflightCalls(r.calls).length > 0 && /not in a form this script reads/.test(r.output));
  }

  console.log("\n-- R1-3 and R1-11: the reconcile's refusal with no session says only 'sign in', in plain text --");
  {
    const r = runSync(DEPLOYMENTS_NO_SESSION);
    ok("the fake wrangler was called (the test drives the real read path)", r.npxCalls >= 1);
    ok("it refuses (exit 1) and writes no deploy config", r.exitCode === 1 && !r.generated);
    ok("it says not signed in and names `npx wrangler login`", /not signed in to Cloudflare/.test(r.output) && /npx wrangler login/.test(r.output));
    ok("it does NOT print the binding-reset override", !OVERRIDE.test(r.output));
    ok("no raw colour codes reach the output", !r.output.includes(ESC));
    ok("wrangler's own error sentence survives the cut", /non-interactive environment/.test(r.output));
  }
  {
    const r = runSync(DEPLOYMENTS_NO_SESSION, { DOWNPIPE_ALLOW_BINDING_RESET: "1" });
    ok("with no session the override is not honoured either: it refuses and writes nothing", r.exitCode === 1 && !r.generated);
  }
  {
    const r = runSync(`${ESC}[31m✘ ${ESC}[41;31m[${ESC}[41;97mERROR${ESC}[41;31m]${ESC}[0m You are not authenticated. Please run \`wrangler login\`.`);
    ok("the terminal wording 'You are not authenticated' is treated the same", r.exitCode === 1 && /not signed in to Cloudflare/.test(r.output) && !OVERRIDE.test(r.output));
  }

  console.log("\n-- R1-3 controls: a working session whose read fails keeps the override text --");
  {
    const r = runSync(`${ESC}[31m✘ [ERROR]${ESC}[0m A request to the Cloudflare API failed. Internal server error [code: 7003]`);
    ok("it refuses (exit 1)", r.exitCode === 1 && !r.generated);
    ok("the override is still named for that case", OVERRIDE.test(r.output));
    ok("and does not claim the operator is signed out", !/not signed in/.test(r.output));
    ok("no raw colour codes there either", !r.output.includes(ESC));
  }
  {
    const r = runSync("✘ [ERROR] This Worker does not exist on your account. [code: 10007]");
    ok("a worker that does not exist yet is still a first deploy that proceeds", r.exitCode === 0 && r.generated);
  }

  console.log("\n-- R1-3: an Authentication error is a refusal with three causes, not 'not signed in' --");
  const THREE_CAUSES = (out: string): boolean => /credentials are not valid/.test(out) && /not an account these credentials belong to/.test(out) && /Workers Scripts:Edit/.test(out);
  {
    const r = runSync(AUTH_ERROR_10000);
    ok("wrangler path, code 10000: it refuses (exit 1) and writes no deploy config", r.npxCalls >= 1 && r.exitCode === 1 && !r.generated);
    ok("...it does NOT say not signed in", !/not signed in/.test(r.output));
    ok("...it names the three causes: invalid credentials, wrong account, missing Workers Scripts:Edit", THREE_CAUSES(r.output));
    ok("...it points at account_id in the config and CLOUDFLARE_ACCOUNT_ID", /account_id in /.test(r.output) && /CLOUDFLARE_ACCOUNT_ID/.test(r.output));
    ok("...it does not offer the binding-reset override (the deploy needs the same access)", !OVERRIDE.test(r.output));
    ok("...wrangler's own words survive, without colour codes", /Authentication error \[code: 10000\]/.test(r.output) && !r.output.includes(ESC));
  }
  const ACCOUNT = "0123456789abcdef0123456789abcdef";
  {
    const r = runSync("", {}, { status: 403, body: { success: false, errors: [{ code: 10000, message: "Authentication error" }] } });
    ok("token path, HTTP 403 code 10000: the settings API was asked (the test drives the real token path)", r.fetchCalls === 1 && r.npxCalls === 0);
    ok("...it refuses (exit 1) and writes no deploy config", r.exitCode === 1 && !r.generated);
    ok("...it does NOT say not signed in", !/not signed in/.test(r.output));
    ok("...it keeps the account and permission hint: the account id and Workers Scripts:Edit", THREE_CAUSES(r.output) && r.output.includes(`account ${ACCOUNT}`));
    ok("...it quotes Cloudflare's code", /\[code: 10000\] Authentication error/.test(r.output));
    ok("...and no override", !OVERRIDE.test(r.output));
  }
  {
    const r = runSync("", {}, { status: 401, body: { success: false, errors: [{ code: 9109, message: "Invalid access token" }] } });
    ok("token path, HTTP 401: the same three-cause refusal, not 'not signed in'", r.fetchCalls === 1 && r.exitCode === 1 && !r.generated && THREE_CAUSES(r.output) && !/not signed in/.test(r.output));
  }
  {
    const r = runSync("", {}, { status: 500, body: { success: false, errors: [{ code: 7003, message: "Internal server error" }] } });
    ok("token path control, HTTP 500: a read failure keeps the scope hint and the override", r.fetchCalls === 1 && r.exitCode === 1 && !r.generated && /Workers Scripts:Edit/.test(r.output) && OVERRIDE.test(r.output));
    ok("...and is not called a refusal or a missing session", !/refused access/.test(r.output) && !/not signed in/.test(r.output));
  }
  {
    const r = runSync("", {}, { status: 404, body: { success: false, errors: [{ code: 10007, message: "workers.api.error.script_not_found" }] } });
    ok("token path control, HTTP 404: a first deploy that proceeds", r.fetchCalls === 1 && r.exitCode === 0 && r.generated);
  }

  console.log("\n-- R1-4: the first-Owner step with no terminal never ends at a bare question --");
  const bootstrap = (args: string[], secrets = "", stdin?: string): ShellRun => runShell(`${FLAGS}\nSECRETS=${JSON.stringify(secrets)}\n${BOOTSTRAP}`, { args, stdin });
  const NO_TOKEN = (r: ShellRun): boolean => Object.keys(r.puts).length === 0 && !/TEST-ADMIN-TOKEN-VALUE/.test(r.output);
  {
    const r = bootstrap([]);
    ok("no flag, no terminal, nothing piped: it stops at this step (exit 2)", r.exitCode === 2);
    ok("...it makes, installs and prints NO admin token, and sets no owner email", NO_TOKEN(r));
    ok("...it says why it stopped", /FIRST-OWNER SET-UP NEEDS AN ANSWER/.test(r.output) && /nothing was piped in/.test(r.output));
    ok("...it names both flags as the way to finish", /npm run deploy -- --owner-email=<address>/.test(r.output) && /npm run deploy -- --admin-token/.test(r.output));
  }
  {
    const r = bootstrap([], "", "2\n");
    ok("a piped 2: it installs ADMIN_TOKEN and prints it once (the operator asked for it)", r.exitCode === 0 && r.puts.ADMIN_TOKEN === "TEST-ADMIN-TOKEN-VALUE" && r.output.split("TEST-ADMIN-TOKEN-VALUE").length - 1 === 1);
  }
  {
    const r = bootstrap([], "", "1\nowner@example.com\n");
    ok("a piped 1 and an address: it installs that address and no token", r.exitCode === 0 && r.puts.BOOTSTRAP_OWNER_EMAIL === "owner@example.com" && r.puts.ADMIN_TOKEN === undefined && !/TEST-ADMIN-TOKEN-VALUE/.test(r.output));
  }
  {
    const r = bootstrap([], "", "");
    ok("an empty pipe: it stops (exit 2) with no token", r.exitCode === 2 && NO_TOKEN(r) && /neither 1 nor 2/.test(r.output));
  }
  {
    const r = bootstrap([], "", "\n");
    ok("a piped empty line (no default on a pipe): it stops (exit 2) with no token", r.exitCode === 2 && NO_TOKEN(r));
  }
  {
    const r = bootstrap([], "", "1\n");
    ok("a piped 1 with no address: it stops (exit 2) with no token, not the admin-token fallback", r.exitCode === 2 && NO_TOKEN(r) && /gave no address/.test(r.output));
  }
  {
    const r = bootstrap([], "", "1\nnot an address\n");
    ok("a piped 1 with a malformed address: it stops (exit 2) with nothing installed", r.exitCode === 2 && NO_TOKEN(r) && /not one email address/.test(r.output));
  }
  {
    const r = bootstrap(["--owner-email=owner@example.com"]);
    ok("--owner-email=<address>: it exits 0 and installs that address", r.exitCode === 0 && r.puts.BOOTSTRAP_OWNER_EMAIL === "owner@example.com");
    ok("...and no admin token", r.puts.ADMIN_TOKEN === undefined && !/TEST-ADMIN-TOKEN-VALUE/.test(r.output));
  }
  {
    const r = bootstrap(["--admin-token"]);
    ok("--admin-token: it exits 0 and installs ADMIN_TOKEN", r.exitCode === 0 && r.puts.ADMIN_TOKEN === "TEST-ADMIN-TOKEN-VALUE");
    ok("...without the needs-an-answer stop, because the flag answered", !/NEEDS AN ANSWER/.test(r.output));
  }
  {
    const r = bootstrap(["--admin-token", "--owner-email=owner@example.com"]);
    ok("both flags: refused (exit 2) before anything is installed", r.exitCode === 2 && Object.keys(r.puts).length === 0);
  }
  {
    const r = bootstrap(["--owner-email="]);
    ok("an empty --owner-email= is refused (exit 2)", r.exitCode === 2 && Object.keys(r.puts).length === 0);
  }
  {
    const r = bootstrap(["--owner-email=not-an-address"]);
    ok("a value with no @ is refused (exit 2)", r.exitCode === 2 && Object.keys(r.puts).length === 0);
  }
  {
    const r = bootstrap(["--owner-email=owner@example.com"], '[{"name":"ADMIN_TOKEN","type":"secret_text"}]');
    ok("an engine that already has its first-Owner set-up keeps it: nothing installed, exit 0", r.exitCode === 0 && Object.keys(r.puts).length === 0);
    ok("...and it says the flag changed nothing", /change nothing on this deploy/.test(r.output.replace(/\n/g, " ")));
  }

  console.log("\n-- B-681: an unreadable secret list stops the deploy before any key step --");
  const keySteps = (calls: string[]): string[] => calls.filter((c) => c.includes("generate-keys") || c.includes("secret put") || c.includes("secret delete"));
  const listRun = (secretList: string, secretListExit: number): ShellRun => runShell(`${FLAGS}\n${KEYS_AND_AFTER}`, { args: ["--owner-email=owner@example.com"], secretList, secretListExit });
  {
    const r = listRun("", 1);
    ok("a secret list that fails (exit 1, no output): the deploy stops with exit 2", r.exitCode === 2);
    ok("...no key was generated and no secret was put or deleted", keySteps(r.calls).length === 0);
    ok("...it says the list could not be read and that nothing was changed", /COULD NOT BE READ/.test(r.output) && /No key was read, generated or written/.test(r.output));
  }
  {
    const r = listRun('[{"name":"SIGNER_PRIVATE","type":"secret_text"}]', 1);
    ok("a secret list that fails after printing a keyed list still stops (exit 2) before any key step", r.exitCode === 2 && keySteps(r.calls).length === 0);
  }
  {
    const r = listRun("Cloudflare is having a bad day, try later", 0);
    ok("a list command that exits 0 with an answer that is not a list stops (exit 2) before any key step", r.exitCode === 2 && keySteps(r.calls).length === 0);
  }
  {
    const r = listRun("[ERROR] fetch failed", 0);
    ok("an error line in square brackets is not read as a list", r.exitCode === 2 && keySteps(r.calls).length === 0);
  }
  {
    const r = listRun("Proxy note [] then an HTML page", 0);
    ok("an exit-0 answer that merely contains [] is not read as an empty list (exit 2, no key step)", r.exitCode === 2 && keySteps(r.calls).length === 0);
    const r2 = listRun('{"errors":[],"success":false}', 0);
    ok("an exit-0 JSON error object with an empty errors array is not read as a list (exit 2, no key step)", r2.exitCode === 2 && keySteps(r2.calls).length === 0);
  }
  {
    const r = runShell(`${FLAGS}\n${TRAP_AND_AFTER}`, { args: ["--owner-email=owner@example.com"], secretList: "", secretListExit: 1 });
    ok("the secret-list stop exits 2 with the exit trap in force", r.exitCode === 2);
    ok("...the trap does not say the engine may have no signer key or break-glass key", !/may have no signer key/.test(r.output) && !/BEFORE THIS ENGINE'S KEYS WERE SETTLED/.test(r.output));
    ok("...it says no key or secret was changed", /no key or secret was changed/.test(r.output.replace(/\n/g, " ")));
  }
  {
    const r = listRun('[{"name":"SIGNER_PRIVATE","type":"secret_text"},{"name":"CONFIG_WRAP_KEY","type":"secret_text"}]', 0);
    ok("control: a readable keyed list skips key generation and exits 0", r.exitCode === 0 && !r.calls.some((c) => c.includes("generate-keys")) && /Keys are set/.test(r.output));
  }
  {
    const r = listRun("[]", 0);
    ok("control: a readable EMPTY list on a first deploy still reaches key generation (the fake node writes no key files, so the run ends there)", r.calls.some((c) => c.includes("generate-keys")));
  }

  console.log("\n-- B-681: generate-keys refuses to overwrite an existing key kit --");
  {
    const dir = mkdtempSync(join(tmpdir(), "dp-genkeys-"));
    const kit = join(dir, "recovery-kit");
    mkdirSync(kit);
    writeFileSync(join(kit, "identity.key"), "ORIGINAL-IDENTITY\n");
    let code = 0;
    let out = "";
    try {
      out = execFileSync(process.execPath, [join(ENGINE_DIR, "scripts", "generate-keys.ts"), kit, "--break-glass-only"], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    } catch (e) {
      const err = e as { stdout?: string; stderr?: string; status?: number };
      out = `${err.stdout ?? ""}${err.stderr ?? ""}`;
      code = err.status ?? 1;
    }
    ok("an existing identity.key: it refuses (exit 2)", code === 2);
    ok("...identity.key is untouched", readFileSync(join(kit, "identity.key"), "utf8") === "ORIGINAL-IDENTITY\n");
    ok("...nothing else was written (no sheet, no staging folder)", !existsSync(join(kit, "recovery-sheet.txt")) && !existsSync(join(kit, ".staging")));
    ok("...it names the file", /identity\.key/.test(out) && /refusing/.test(out));
    rmSync(dir, { recursive: true, force: true });
  }
  for (const name of ["recovery-sheet.txt", "recipient.pub", "signer.pub"]) {
    const dir = mkdtempSync(join(tmpdir(), "dp-genkeys-"));
    const kit = join(dir, "recovery-kit");
    mkdirSync(kit);
    writeFileSync(join(kit, name), "ORIGINAL\n");
    let code = 0;
    let out = "";
    try {
      execFileSync(process.execPath, [join(ENGINE_DIR, "scripts", "generate-keys.ts"), kit, "--break-glass-only"], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    } catch (e) {
      const err = e as { stdout?: string; stderr?: string; status?: number };
      out = `${err.stdout ?? ""}${err.stderr ?? ""}`;
      code = err.status ?? 1;
    }
    ok(`an existing ${name}: it refuses (exit 2), names it, and leaves it untouched`, code === 2 && out.includes(name) && readFileSync(join(kit, name), "utf8") === "ORIGINAL\n");
    ok(`...no identity.key and no staging folder were written (${name})`, !existsSync(join(kit, "identity.key")) && !existsSync(join(kit, ".staging")));
    rmSync(dir, { recursive: true, force: true });
  }
  {
    const dir = mkdtempSync(join(tmpdir(), "dp-genkeys-"));
    const kit = join(dir, "fresh-kit");
    let code = 0;
    try {
      execFileSync(process.execPath, [join(ENGINE_DIR, "scripts", "generate-keys.ts"), kit, "--break-glass-only"], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    } catch (e) {
      code = (e as { status?: number }).status ?? 1;
    }
    ok("control: a folder with no kit gets one (exit 0, identity.key written)", code === 0 && existsSync(join(kit, "identity.key")));
    rmSync(dir, { recursive: true, force: true });
  }

  console.log("\n-- R1-11: the README says, before the command, to sign in and how long the preflight takes --");
  {
    const quick = README.slice(README.indexOf("## Quick start"));
    const login = quick.indexOf("npx wrangler login");
    const deploy = quick.indexOf("npm run deploy");
    ok("the quick start signs in before `npm run deploy`", login >= 0 && deploy > login);
    ok("the quick start states the 5 to 12 minute preflight", /5 to 12 minutes/.test(quick.slice(0, quick.indexOf("\n## ", 3))));
    // The Quick start installs a release tag, so it describes that tag's first-Owner step: a prompt that offers an
    // emailed set-up link or an admin token, with the admin token as the default. It names no flag for that step,
    // because the tag does not read one, and it does not say a deploy with no terminal prints a token unasked.
    ok("the quick start says the first Owner step asks for an emailed set-up link or an admin token", /asks for an emailed set-up link or an admin token/.test(quick));
    ok("the quick start says the admin token is the default", /the admin token is the default/.test(quick));
    ok("the quick start names no first-Owner flag (--admin-token, --owner-email)", !/--admin-token|--owner-email/.test(quick));
    ok("the quick start does not say a deploy with no terminal prints a token unasked", !/with neither, it takes the admin-token path/.test(quick));
  }

  console.log(`\n${failures === 0 ? "PASS" : "FAIL"} validate-deploy-first-run (${failures} failure(s), ${checks} check(s))`);
  verdictReached(failures, checks);
  if (failures > 0) process.exit(1);
}

main();
