// Validates the CONSOLE_ORIGIN check that scripts/deploy.sh runs first (scripts/console-origin-check.sh,
// which runs scripts/console-origin-check.mjs).
//
// wrangler.toml ships CONSOLE_ORIGIN = the vendor's own console address. A customer who leaves it gets an
// engine that refuses their console at sign-in until a second deploy. The engine compares the browser's
// Origin header with the value exactly (src/admin/session.ts originFailClass), so the value must also be the
// exact origin form. The deploy reads the TOP-LEVEL [vars] value with the TOML parser in node_modules and
// refuses, in seconds, before the preflight, unless it is the bare https origin of the operator's console.
//
// Two drives. (1) The REAL scripts/deploy.sh, copied with node-floor.sh and the check into a temp tree that
// holds a wrangler.toml and a link to this tree's node_modules, must exit 2 on every bad value with the
// message and before any preflight output. (2) The check alone, under /bin/sh, must let good values through.
//
// Run: node test/validate-deploy-console-origin.ts
//

import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { verdictReached } from "./lib/verdict-guard.ts";

let failures = 0;
function ok(label: string, cond: boolean): void {
  console.log(cond ? `  ok   ${label}` : `  FAIL ${label}`);
  if (!cond) failures++;
}

const ENGINE_DIR = join(dirname(fileURLToPath(import.meta.url)), "..");
const SCRIPTS = join(ENGINE_DIR, "scripts");
const DEPLOY_SH = join(SCRIPTS, "deploy.sh");
const FLOOR_SH = join(SCRIPTS, "node-floor.sh");
const CHECK_SH = join(SCRIPTS, "console-origin-check.sh");
const CHECK_MJS = join(SCRIPTS, "console-origin-check.mjs");

ok("scripts/console-origin-check.sh and .mjs exist", existsSync(CHECK_SH) && existsSync(CHECK_MJS));
const deploy = readFileSync(DEPLOY_SH, "utf8");
const lines = deploy.split("\n");
const sourceAt = lines.findIndex((l) => /^\.\s+\.\/scripts\/console-origin-check\.sh\s*$/.test(l));
const floorAt = lines.findIndex((l) => l.includes(". ./scripts/node-floor.sh"));
const parserAt = lines.findIndex((l) => l.startsWith("ENABLE_OPERATIONAL=0"));
const preflightAt = lines.findIndex((l) => l.includes('preflight_run "typecheck"'));
ok("deploy.sh sources the check after the Node floor and before the flag parser and the preflight", sourceAt > floorAt && floorAt >= 0 && parserAt > sourceAt && preflightAt > sourceAt);

const HEAD = 'name = "downpipe-engine"\n';
const VENDOR = "https://console.downpipes.io";
function varsWith(value: string | null): string {
  if (value === null) return `${HEAD}[vars]\nOTHER = "x"\n`;
  return `${HEAD}[vars]\nCONSOLE_ORIGIN = ${value}\n`;
}

function stage(toml: string, withModules: boolean): string {
  const dir = mkdtempSync(join(tmpdir(), "console-origin-"));
  mkdirSync(join(dir, "scripts"));
  copyFileSync(DEPLOY_SH, join(dir, "scripts", "deploy.sh"));
  copyFileSync(FLOOR_SH, join(dir, "scripts", "node-floor.sh"));
  if (existsSync(CHECK_SH)) copyFileSync(CHECK_SH, join(dir, "scripts", "console-origin-check.sh"));
  if (existsSync(CHECK_MJS)) copyFileSync(CHECK_MJS, join(dir, "scripts", "console-origin-check.mjs"));
  if (withModules) symlinkSync(join(ENGINE_DIR, "node_modules"), join(dir, "node_modules"));
  writeFileSync(join(dir, "wrangler.toml"), toml);
  return dir;
}

// Drive 1: the real deploy.sh in a temp tree.
function runDeploy(toml: string, withModules = true): { code: number; out: string } {
  const dir = stage(toml, withModules);
  try {
    const r = spawnSync("/bin/sh", [join(dir, "scripts", "deploy.sh"), "--skip-preflight"], { cwd: dir, encoding: "utf8", timeout: 60000, stdio: ["ignore", "pipe", "pipe"] });
    return { code: r.status ?? -1, out: `${r.stdout ?? ""}${r.stderr ?? ""}` };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// Drive 2: the check alone.
function runCheck(toml: string): { code: number; err: string; ranOn: boolean } {
  const dir = stage(toml, true);
  try {
    writeFileSync(join(dir, "frag.sh"), `set -e\n. ./scripts/console-origin-check.sh\necho RAN_ON\n`);
    const r = spawnSync("/bin/sh", [join(dir, "frag.sh")], { cwd: dir, encoding: "utf8", timeout: 60000 });
    return { code: r.status ?? -1, err: r.stderr ?? "", ranOn: (r.stdout ?? "").includes("RAN_ON") };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const BAD: Array<[string, string]> = [
  ["the shipped value", varsWith(`"${VENDOR}"`)],
  ["the shipped value with a trailing slash", varsWith(`"${VENDOR}/"`)],
  ["the shipped value in capitals", varsWith('"https://Console.Downpipes.IO"')],
  ["the shipped value with a port", varsWith(`"${VENDOR}:443"`)],
  ["the shipped value in single quotes", varsWith(`'${VENDOR}'`)],
  ["the shipped value with a comment after it", varsWith(`"${VENDOR}" # default`)],
  ["the shipped value with a query", varsWith(`"${VENDOR}?x"`)],
  ["the shipped value with a space inside", varsWith(`"${VENDOR} /x"`)],
  ["the shipped value behind sign-in details", varsWith('"https://u@console.downpipes.io"')],
  ["the shipped value with a trailing dot", varsWith('"https://console.downpipes.io."')],
  ["the shipped value written with full-width letters", varsWith('"https://\\uFF43onsole.downpipes.io"')],
  ["the shipped value written with a TOML escape", varsWith('"https://console\\u002edownpipes.io"')],
  ["the shipped value in an inline table", `${HEAD}vars = { CONSOLE_ORIGIN = "${VENDOR}" }\n`],
  ["the shipped value under a quoted key", varsWith(`"${VENDOR}"`).replace("CONSOLE_ORIGIN", '"CONSOLE_ORIGIN"')],
  ["the shipped value after an env section that holds a good one", `${HEAD}[env.staging.vars]\nCONSOLE_ORIGIN = "https://console.example.com"\n[vars]\nCONSOLE_ORIGIN = "${VENDOR}"\n`],
  ["a good value only in an env section", `${HEAD}[env.staging.vars]\nCONSOLE_ORIGIN = "https://console.example.com"\n[vars]\nOTHER = "x"\n`],
  ["a trailing slash on an own address (sign-in compares exactly)", varsWith('"https://console.example.com/"')],
  ["upper case on an own address (sign-in compares exactly)", varsWith('"https://Console.Example.com"')],
  ["a default port on an own address", varsWith('"https://console.example.com:443"')],
  ["a path on an own address", varsWith('"https://console.example.com/app"')],
  ["a query on an own address", varsWith('"https://console.example.com?x=1"')],
  ["a fragment on an own address", varsWith('"https://console.example.com#top"')],
  ["sign-in details on an own address", varsWith('"https://user:pw@console.example.com"')],
  ["an empty value", varsWith('""')],
  ["a value that is not a string", varsWith("7")],
  ["no CONSOLE_ORIGIN line", varsWith(null)],
  ["no [vars] table", `${HEAD}`],
  ["http instead of https", varsWith('"http://console.example.com"')],
  ["a bare host name", varsWith('"console.example.com"')],
  ["https:// with no host", varsWith('"https://"')],
  ["a file that is not TOML", "this is = = not toml\n"],
];

console.log("\n-- deploy.sh refuses a CONSOLE_ORIGIN that is not the operator's own console, in exact origin form --\n");
for (const [label, toml] of BAD) {
  const r = runDeploy(toml);
  ok(`${label}: exit 2, names CONSOLE_ORIGIN and wrangler.toml, nothing else ran`, r.code === 2 && r.out.includes("CONSOLE_ORIGIN") && r.out.includes("wrangler.toml") && r.out.includes("Refusing to deploy") && r.out.includes("Nothing has been deployed") && !/preflight/i.test(r.out));
}
{
  const r = runDeploy(varsWith(`"${VENDOR}"`));
  ok('the message shows the line to set: CONSOLE_ORIGIN = "https://console.example.com"', r.out.includes('CONSOLE_ORIGIN = "https://console.example.com"'));
}
{
  const r = runDeploy(varsWith('"https://Console.Example.com/"'));
  ok('a value that is not the exact origin is refused with the normalised line: CONSOLE_ORIGIN = "https://console.example.com"', r.code === 2 && r.out.includes('CONSOLE_ORIGIN = "https://console.example.com"'));
}
{
  const r = runDeploy(varsWith('"https://café.example.com"'));
  ok('a Unicode host name is refused with the punycode line: CONSOLE_ORIGIN = "https://xn--caf-dma.example.com"', r.code === 2 && r.out.includes('CONSOLE_ORIGIN = "https://xn--caf-dma.example.com"'));
}
{
  const r = runDeploy(varsWith(`"${VENDOR}"`), false);
  ok("no node_modules: refused with exit 2, telling the operator to run npm ci", r.code === 2 && r.out.includes("npm ci") && r.out.includes("Nothing has been deployed"));
}

console.log("\n-- the check lets an operator's own exact origin through --\n");
const GOOD: Array<[string, string]> = [
  ["a plain own origin", varsWith('"https://console.example.com"')],
  ["a port other than the default", varsWith('"https://dp.acme.net:8443"')],
  ["a workers.dev host", varsWith('"https://downpipes-console.acme.workers.dev"')],
  ["a punycode host", varsWith('"https://xn--caf-dma.example.com"')],
  ["an IPv6 literal with a port", varsWith('"https://[::1]:8443"')],
  ["a literal string", varsWith("'https://backups.acme.org'")],
  ["the vendor name as a prefix of another host", varsWith('"https://console.downpipes.io.example.com"')],
  ["a sibling host under the vendor domain", varsWith('"https://notconsole.downpipes.io"')],
  ["a TOML escape that decodes to an own host", varsWith('"https://console\\u002eexample.com"')],
  ["an inline table", `${HEAD}vars = { CONSOLE_ORIGIN = "https://console.example.com" }\n`],
  ["a quoted key", `${HEAD}[vars]\n"CONSOLE_ORIGIN" = "https://console.example.com"\n`],
  ["a comment after the value", varsWith('"https://console.example.com" # mine')],
  ["a vendor value only in an env section above a good top-level one", `${HEAD}[env.staging.vars]\nCONSOLE_ORIGIN = "${VENDOR}"\n[vars]\nCONSOLE_ORIGIN = "https://console.example.com"\n`],
  ["other keys around it", `${HEAD}[vars]\nA = "1"\nCONSOLE_ORIGIN = "https://console.example.com"\nB = "2"\n`],
];
for (const [label, toml] of GOOD) {
  const r = runCheck(toml);
  ok(`${label}: the deploy continues`, r.code === 0 && r.ranOn && r.err === "");
}

console.log("\n-- the shipped wrangler.toml is the case the check exists for --\n");
{
  const r = runCheck(readFileSync(join(ENGINE_DIR, "wrangler.toml"), "utf8"));
  ok("the wrangler.toml in this tree, untouched, is refused", r.code === 2 && !r.ranOn);
}

console.log(`\n${failures === 0 ? "DEPLOY-CONSOLE-ORIGIN PASS" : `DEPLOY-CONSOLE-ORIGIN: ${failures} FAILED`}`);
verdictReached(failures);
if (failures > 0) process.exit(1);
