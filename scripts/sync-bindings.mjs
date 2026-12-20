// Pre-deploy binding reconcile — the IO shell. Reads the engine's LIVE bindings from the
// Cloudflare script-settings API and writes a deploy config (wrangler.deploy.toml) that is the
// committed wrangler.toml PLUS every live source binding, so `wrangler deploy -c wrangler.deploy.toml`
// cannot drop a source attached from the console. The pure core and the full rationale are in
// src/admin/bindings-sync.ts.
//
// FAIL-SAFE. If it cannot PROVE what the live sources are, it refuses to write a config and exits
// non-zero, so deploy.sh (set -e) STOPS rather than deploy a binding-dropping config. The honest
// exceptions are handled explicitly:
//   * the worker does not exist yet (HTTP 404) -> a first deploy, nothing to preserve -> proceed
//     with wrangler.toml unchanged;
//   * the operator GENUINELY intends a reset / has no sources -> DOWNPIPE_ALLOW_BINDING_RESET=1.
// With no Cloudflare session at all it refuses and says only "sign in": the override is not offered,
// and it is not honoured either, because without a session nothing can be deployed.
//
// Run directly:  node scripts/sync-bindings.mjs    (wired into scripts/deploy.sh before deploy)

import { readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { planReconcile, deployConfigPath } from "../src/admin/bindings-sync.ts";

const execFileAsync = promisify(execFile);

const CF_API = "https://api.cloudflare.com/client/v4";
const engineRoot = join(dirname(fileURLToPath(import.meta.url)), "..");

// --config <path> (default wrangler.toml) selects which committed toml to reconcile. This is what lets an ENV
// deploy (wrangler.dev.toml / .uat.toml / .internal.toml -- each pins its OWN worker name/WORKER_NAME) preserve
// its OWN worker's live sources instead of the default worker's. The generated superset is <config>.deploy.toml
// (wrangler.dev.toml -> wrangler.dev.deploy.toml); the prove-or-refuse guard is identical for every config.
const argv = process.argv.slice(2);
const configArg =
  (() => {
    const i = argv.indexOf("--config");
    if (i >= 0 && argv[i + 1]) return argv[i + 1];
    const eq = argv.find((a) => a.startsWith("--config="));
    return eq ? eq.slice("--config=".length) : "wrangler.toml";
  })();
const COMMITTED = configArg.includes("/") ? configArg : join(engineRoot, configArg);
let GENERATED;
try {
  GENERATED = deployConfigPath(COMMITTED);
} catch (e) {
  console.error(`\n[sync-bindings] REFUSING: --config "${configArg}" ${e instanceof Error ? e.message : String(e)}\n`);
  process.exit(1);
}

function die(msg) {
  console.error(`\n[sync-bindings] REFUSING TO DEPLOY: ${msg}\n`);
  process.exit(1);
}

// wrangler colours its errors even when its output is captured, so a quoted error would reach the operator's
// log as raw escape codes. Every wrangler text this script quotes goes through plain() first.
const ANSI_ESCAPE = /\u001b\[[0-9;]*[A-Za-z]/g;
/** @param {string} text */
function plain(text) {
  return text.replace(ANSI_ESCAPE, "");
}
// quoted() keeps wrangler's own lines (its version line included) but drops the blank lines and the ruled
// line under its banner, so the cut at 600 characters falls after the error rather than inside the banner.
/** @param {string} err */
function quoted(err) {
  return err
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l !== "" && !/^─+$/.test(l))
    .join("\n  ")
    .slice(0, 600);
}

// NO SESSION IS NOT A FAILED READ. When wrangler has no Cloudflare session (or the API rejects the token), it
// cannot read the live worker and it cannot deploy one either, so the only true next step is to sign in.
// The DOWNPIPE_ALLOW_BINDING_RESET=1 override is for a session that works and a read that still fails. It is
// not printed here: it would teach a first-time operator a variable that drops console-attached sources on a
// later deploy, and it would not make this deploy work. The wordings are wrangler 4.140.0's, measured:
// "You are not authenticated" on a terminal, "In a non-interactive environment, it's necessary to set a
// CLOUDFLARE_API_TOKEN" without one. Only wrangler's path meets these: on the token path a token is set, so a
// rejection there is a refusal (below), not a missing session.
const NO_SESSION = /not authenticated|necessary to set a CLOUDFLARE_API_TOKEN/i;
/** @param {string} detail */
function dieNoSession(detail) {
  die(
    `not signed in to Cloudflare: wrangler has no working session, so it cannot read or deploy "${scriptName}".\n` +
      "  Sign in with `npx wrangler login`, or set CLOUDFLARE_API_TOKEN for a deploy with no browser, then run\n" +
      "  `npm run deploy` again. Nothing was deployed.\n" +
      `  ${detail}`,
  );
}

// REFUSED IS NOT SIGNED OUT. Cloudflare's "Authentication error" (code 10000, or 9106) and HTTP 401 or 403 come
// back for more than one cause: credentials it does not accept, credentials that work but belong to no
// account matching the account id, and credentials that lack the permission for this worker. Wrangler's own
// text for this answer names the second and third causes. So the refusal names all three and keeps the
// account and permission hint; it does not say "not signed in". It does not offer
// DOWNPIPE_ALLOW_BINDING_RESET=1 either: the deploy needs the same account and the same Workers Scripts:Edit
// permission as this read, so the override cannot make this deploy work.
const REFUSED = /Authentication error|\[code: (?:10000|9106)\]/i;
/**
 * @param {string} account
 * @param {string} detail
 */
function dieRefused(account, detail) {
  die(
    `Cloudflare refused access to "${scriptName}" (an authentication error). Check all three causes:\n` +
      "  1. the credentials are not valid: sign in again with `npx wrangler login`, or replace CLOUDFLARE_API_TOKEN;\n" +
      `  2. ${account} is not an account these credentials belong to (check account_id in ${configArg},\n` +
      "     or CLOUDFLARE_ACCOUNT_ID);\n" +
      "  3. the credentials lack Workers Scripts:Edit on that account (the \"Edit Cloudflare Workers\" token template).\n" +
      "  Then run `npm run deploy` again. Nothing was deployed.\n" +
      `  ${detail}`,
  );
}
function note(msg) {
  console.log(`[sync-bindings] ${msg}`);
}

const allowReset = process.env.DOWNPIPE_ALLOW_BINDING_RESET === "1";
const token = (process.env.CLOUDFLARE_API_TOKEN ?? process.env.CF_API_TOKEN ?? "").trim();
const accountId = (process.env.CLOUDFLARE_ACCOUNT_ID ?? process.env.CF_ACCOUNT_ID ?? "").trim();

const committed = await readFile(COMMITTED, "utf8").catch(() => die(`could not read ${COMMITTED}`));
const scriptName = committed.match(/^[ \t]*name[ \t]*=[ \t]*["']([^"']+)["']/m)?.[1] ?? "downpipe-engine";

// cannotProve is the ONE escape when we cannot read the live bindings: with DOWNPIPE_ALLOW_BINDING_RESET=1 the
// operator has explicitly accepted a reset (a first deploy / no sources), so deploy the committed config as-is;
// otherwise REFUSE (fail-safe -- never ship a config that might silently drop an attached source). Note this
// only fires on a genuine read FAILURE: a successful read (with a token OR via wrangler) always builds the
// superset and preserves sources, so setting allowReset can never drop a source the read could have preserved.
async function cannotProve(reason) {
  if (allowReset) {
    note(`${reason}\n  DOWNPIPE_ALLOW_BINDING_RESET=1: deploying ${configArg} AS-IS. Any console-attached source not in it WILL be dropped.`);
    await writeFile(GENERATED, committed, "utf8");
    process.exit(0);
  }
  die(`${reason}\n  Refusing to deploy a config that might drop your attached sources. Override (first deploy /\n  a deliberate reset with no sources to preserve): DOWNPIPE_ALLOW_BINDING_RESET=1.`);
}

// Read the LIVE bindings so the deploy can PROVE it preserves every console-attached source. Two ways in, same
// prove-or-refuse guard: an explicit token (CLOUDFLARE_API_TOKEN -> the Cloudflare settings API), or the
// operator's `wrangler` session (OAuth -> `wrangler versions view`) when no token is set. The latter is what
// makes an ENV deploy authenticated only by `wrangler login` (no separate token) still binding-safe. Either
// path returns an array of live bindings, or the sentinel NO_WORKER (a not-yet-deployed worker: first deploy).
const NO_WORKER = Symbol("no-worker");

async function readViaSettingsApi() {
  const url = `${CF_API}/accounts/${accountId}/workers/scripts/${encodeURIComponent(scriptName)}/settings`;
  let resp;
  try {
    resp = await fetch(url, { headers: { authorization: `Bearer ${token}` } });
  } catch (e) {
    die(`could not reach the Cloudflare API to read "${scriptName}"'s live bindings (${e instanceof Error ? e.message : String(e)}). Nothing was deployed.`);
  }
  if (resp.status === 404) return NO_WORKER;
  const body = await resp.json().catch(() => null);
  if (!resp.ok || body?.success !== true) {
    const codes = body?.errors?.map((/** @type {{ code?: number, message?: string }} */ e) => `[code: ${e.code}] ${e.message ?? ""}`).join("; ") ?? "";
    const why = body?.errors?.map((e) => e.message).filter(Boolean).join("; ") || `HTTP ${resp.status}`;
    if (resp.status === 401 || resp.status === 403 || REFUSED.test(codes)) {
      dieRefused(`account ${accountId}`, `Cloudflare answered CLOUDFLARE_API_TOKEN with HTTP ${resp.status}: ${codes || why}.`);
    }
    await cannotProve(
      `could not read "${scriptName}"'s live bindings (Cloudflare: ${why}).\n` +
        `  The token needs Workers Scripts:Edit on account ${accountId} (the "Edit Cloudflare Workers" template),\n` +
        "  scoped to the account that holds the worker.",
    );
  }
  const b = body.result?.bindings;
  if (!Array.isArray(b)) die(`Cloudflare returned settings without a readable bindings list for "${scriptName}"; refusing to deploy blind.`);
  return b;
}

async function readViaWrangler() {
  // Uses the operator's `wrangler login` session (no separate token). `wrangler versions view --json` returns
  // the SAME {name,type,namespace_id,...} binding shape planReconcile reads. First find the ACTIVE version.
  const wr = async (args) => {
    try {
      const { stdout } = await execFileAsync("npx", ["--prefix", engineRoot, "wrangler", ...args], { cwd: engineRoot, maxBuffer: 16 * 1024 * 1024 });
      return { ok: true, stdout, err: "" };
    } catch (e) {
      return { ok: false, stdout: "", err: plain(`${e.stdout ?? ""}\n${e.stderr ?? ""}\n${e.message ?? ""}`) };
    }
  };
  const status = await wr(["deployments", "status", "--config", COMMITTED]);
  if (!status.ok) {
    if (NO_SESSION.test(status.err)) dieNoSession(`wrangler said:\n  ${quoted(status.err)}`);
    if (REFUSED.test(status.err)) dieRefused("the account this deploy targets", `wrangler said:\n  ${quoted(status.err)}`);
    if (/not found|does not exist|script_not_found|\b10007\b/i.test(status.err)) return NO_WORKER;
    await cannotProve(`could not read the active deployment of "${scriptName}" via wrangler (are you on the right account?).\n  ${quoted(status.err)}`);
  }
  const versionId = status.stdout.match(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/)?.[0];
  if (!versionId) await cannotProve(`could not find the active version id of "${scriptName}" in wrangler output.`);
  const view = await wr(["versions", "view", versionId, "--config", COMMITTED, "--json"]);
  if (!view.ok) {
    if (NO_SESSION.test(view.err)) dieNoSession(`wrangler said:\n  ${quoted(view.err)}`);
    if (REFUSED.test(view.err)) dieRefused("the account this deploy targets", `wrangler said:\n  ${quoted(view.err)}`);
    await cannotProve(`could not read version ${versionId} of "${scriptName}" via wrangler.\n  ${quoted(view.err)}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(view.stdout.slice(view.stdout.indexOf("{")));
  } catch {
    die(`wrangler versions view did not return parseable JSON for "${scriptName}"; refusing to deploy blind.`);
  }
  const b = (parsed.resources && parsed.resources.bindings) || parsed.bindings;
  if (!Array.isArray(b)) die(`wrangler returned no readable bindings list for "${scriptName}"; refusing to deploy blind.`);
  return b;
}

const authed = Boolean(token && accountId);
if (!authed) note(`no CLOUDFLARE_API_TOKEN set; reading "${scriptName}"'s live bindings via your \`wrangler\` session.`);
const liveBindings = authed ? await readViaSettingsApi() : await readViaWrangler();
if (liveBindings === NO_WORKER) {
  note(`worker "${scriptName}" does not exist yet: first deploy, nothing to preserve. Using ${configArg} as-is.`);
  await writeFile(GENERATED, committed, "utf8");
  process.exit(0);
}
const bindings = liveBindings;

let plan;
try {
  plan = planReconcile(committed, bindings);
} catch (e) {
  die(`a live source binding could not be rendered for deploy (${e instanceof Error ? e.message : String(e)}). Refusing to drop it silently.`);
}

await writeFile(GENERATED, plan.generatedToml, "utf8");
note(`live bindings read: ${plan.liveSourceCount} source(s), ${plan.nonSourceCount} engine/infra binding(s).`);
if (plan.preserved.length > 0) note(`carried forward (a bare \`wrangler deploy\` WOULD HAVE DROPPED these): ${plan.preserved.join(", ")}`);
if (plan.alreadyPresent.length > 0) note(`already in ${configArg} (left as-is): ${plan.alreadyPresent.join(", ")}`);
if (plan.liveSourceCount === 0) note("no source bindings on the live worker yet.");
note(`wrote ${GENERATED}. Deploy with: npx wrangler deploy -c ${GENERATED.replace(engineRoot + "/", "")}`);
