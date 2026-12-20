// Reads CONSOLE_ORIGIN from the top-level [vars] table of wrangler.toml with a real TOML parser and refuses
// (exit 2) unless it is the exact https origin of the operator's own console. Run by
// scripts/console-origin-check.sh, which scripts/deploy.sh sources before any other step.
// Usage: node scripts/console-origin-check.mjs [path-to-wrangler.toml]
import { readFileSync } from "node:fs";

const FILE = process.argv[2] ?? "wrangler.toml";
const VENDOR_HOST = "console.downpipes.io";
const EXAMPLE = 'CONSOLE_ORIGIN = "https://console.example.com"';

/**
 * @param {string} reason
 * @param {string} [line]
 * @returns {never}
 */
function refuse(reason, line) {
  console.error(`Refusing to deploy: ${reason}`);
  console.error("Open wrangler.toml, find the line CONSOLE_ORIGIN under [vars], and set it to the address your console will run at, for example:");
  console.error(`  ${line ?? EXAMPLE}`);
  console.error("Use https:// and your own host name, with no path, query or sign-in details. Then run npm run deploy again. Nothing has been deployed.");
  process.exit(2);
}

/** @type {(text: string) => Record<string, unknown>} */
let parse;
try {
  ({ parse } = await import("smol-toml"));
} catch {
  console.error("Refusing to deploy: the installed dependencies are missing, so wrangler.toml cannot be checked. Run npm ci in this folder first, then run npm run deploy again. Nothing has been deployed.");
  process.exit(2);
}

/** @type {Record<string, unknown>} */
let doc = {};
try {
  doc = parse(readFileSync(FILE, "utf8"));
} catch (e) {
  refuse(`wrangler.toml could not be read as TOML (${e instanceof Error ? (e.message.split("\n")[0] ?? "unreadable") : "unreadable"}).`);
}

const vars = doc["vars"];
const raw = vars !== null && typeof vars === "object" ? /** @type {Record<string, unknown>} */ (vars)["CONSOLE_ORIGIN"] : undefined;
if (typeof raw !== "string" || raw.length === 0) {
  refuse("CONSOLE_ORIGIN is not set under [vars] in wrangler.toml, or it is empty.");
}

/** @type {URL | undefined} */
let parsed;
try {
  parsed = new URL(raw);
} catch {
  refuse(`CONSOLE_ORIGIN is "${raw}", which is not a web address.`);
}
const u = /** @type {URL} */ (parsed);

const host = u.hostname.replace(/\.$/, "");
if (host === VENDOR_HOST) {
  refuse("CONSOLE_ORIGIN is still the address that ships in wrangler.toml (https://console.downpipes.io). That is not your console.");
}
if (u.protocol !== "https:") {
  refuse(`CONSOLE_ORIGIN is "${raw}", which does not use https://.`);
}
if (u.hostname === "") {
  refuse(`CONSOLE_ORIGIN is "${raw}", which has no host name.`);
}
if (u.username !== "" || u.password !== "") {
  refuse(`CONSOLE_ORIGIN is "${raw}", which carries sign-in details. Use the bare address.`, `CONSOLE_ORIGIN = "${u.origin}"`);
}
if (u.pathname !== "/" || u.search !== "" || u.hash !== "") {
  refuse(`CONSOLE_ORIGIN is "${raw}", which has a path, query or fragment. The engine compares the whole value with the browser's Origin header, so it must be the bare origin.`, `CONSOLE_ORIGIN = "${u.origin}"`);
}
if (raw !== u.origin) {
  refuse(`CONSOLE_ORIGIN is "${raw}", but the browser sends "${u.origin}" and the engine compares them exactly, so sign-in would fail.`, `CONSOLE_ORIGIN = "${u.origin}"`);
}
