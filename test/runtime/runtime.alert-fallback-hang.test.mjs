// runtime.alert-fallback-hang.test.mjs -- does a security alert still reach the fallback inbox when the scheduler
// Durable Object accepts the request and never answers?
//
// Run: node test/runtime/runtime.alert-fallback-hang.test.mjs
//
// A scheduler that THROWS reaches the resolve catch at once. One that HANGS never does, unless the Worker bounds
// the call. This test runs the production alert routers in a real workerd isolate (Miniflare) against a real
// Durable Object that holds every request open, and reads the fallback email back from the isolate.
//
// Two paths: the resolve call (routeRecoveryAlert) and the outer-limit bound read (routeRecoveryOuterLimitAlert).
// Each runs in a FRESH isolate, so the per-isolate cap and latch of one cannot affect the other. A known positive
// comes first: the probe's /sent reader answers 0 before any alert, so a later 1 is the alert and not the reader.
//
// Exit: 0 both paths sent exactly one email; 1 a path did not.

import { mkdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { Log, LogLevel, Miniflare, convertV4MiniflareOptions } from "miniflare";

const here = dirname(fileURLToPath(import.meta.url));
const ENTRY = join(here, "alert-fallback-hang-worker.ts");
const OUT = join(here, ".bundle", "alert-fallback-hang-worker.js");
const WAIT_MS = 25_000;
// The alert runs inside waitUntil, which Cloudflare ends 30 s after the response. Worst case with every scheduler
// call hanging: each path below is at most three 5 s bounds (resolve path: resolve, counter; outer path: bound read,
// resolve, resolve-stage counter; the latch counter write runs alongside) = 15 s. The first email must not wait.
const SETTLE_LIMIT_MS = 25_000;
/** @type {Array<{ label: string, path: string, firstEmailLimitMs: number }>} */
const CASES = [
  { label: "resolve call to a scheduler that never answers", path: "/alert", firstEmailLimitMs: 7_000 },
  { label: "outer-limit bound read from a scheduler that never answers", path: "/outer", firstEmailLimitMs: 12_000 },
];

async function bundle() {
  mkdirSync(dirname(OUT), { recursive: true });
  const r = await build({
    entryPoints: [ENTRY],
    outfile: OUT,
    bundle: true,
    format: "esm",
    target: "es2022",
    platform: "browser",
    conditions: ["workerd", "browser"],
    external: ["cloudflare:sockets", "cloudflare:workers", "cloudflare:email"],
    keepNames: true,
    legalComments: "none",
    write: true,
    logLevel: "silent",
  });
  if (r.errors.length) throw new Error(r.errors.map((e) => e.text).join("\n"));
  return OUT;
}

let failures = 0;
/**
 * @param {string} label
 * @param {boolean} cond
 */
const ok = (label, cond) => {
  console.log(`  ${cond ? "ok  " : "FAIL"} ${label}`);
  if (!cond) failures++;
};

/**
 * @param {string} script
 * @param {string} bundlePath
 * @param {string} path
 */
async function drive(script, bundlePath, path) {
  const mf = new Miniflare(convertV4MiniflareOptions({
    modules: true,
    script,
    scriptPath: bundlePath,
    compatibilityDate: "2026-06-01",
    durableObjects: { HANG: { className: "HangDO", useSQLite: true } },
    log: new Log(LogLevel.WARN),
  }));
  try {
    await mf.ready;
    const count = async () => JSON.parse(await (await mf.dispatchFetch("https://engine.test/sent")).text());
    const before = await count();
    const started = await mf.dispatchFetch(`https://engine.test${path}`);
    await started.text();
    const t0 = Date.now();
    let after = before;
    while (Date.now() - t0 < WAIT_MS && after.count === 0) {
      await new Promise((r) => setTimeout(r, 250));
      after = await count();
    }
    const firstMs = Date.now() - t0;
    // Then wait for the alert's own promise to settle.
    let settled = after;
    while (Date.now() - t0 < SETTLE_LIMIT_MS && settled.settledAfterMs === null) {
      await new Promise((r) => setTimeout(r, 250));
      settled = await count();
    }
    return { before, after, ms: firstMs, status: started.status, settledAfterMs: settled.settledAfterMs, countAtEnd: settled.count };
  } finally {
    await mf.dispose();
  }
}

async function main() {
  const bundlePath = await bundle();
  const script = readFileSync(bundlePath, "utf8");
  for (const { label, path, firstEmailLimitMs } of CASES) {
    console.log(`\n${label}`);
    const r = await drive(script, bundlePath, path);
    ok("the probe answers 202 and the reader starts at 0 (known positive)", r.status === 202 && r.before.count === 0);
    ok(`exactly one fallback email is sent within ${firstEmailLimitMs} ms (took ${r.ms} ms)`, r.after.count === 1 && r.ms <= firstEmailLimitMs);
    ok(`the alert's waitUntil promise settles within ${SETTLE_LIMIT_MS} ms (took ${r.settledAfterMs} ms)`, r.settledAfterMs !== null && r.settledAfterMs <= SETTLE_LIMIT_MS);
    ok("still exactly one email after the alert settled", r.countAtEnd === 1);
    ok("the email goes to the configured address and says it was not sent to the channels", JSON.stringify(r.after.first?.to) === JSON.stringify(["oncall@example.com"]) && String(r.after.first?.text ?? "").includes("was not sent to your configured notification channels"));
  }
  console.log(failures === 0 ? "\nALERT FALLBACK HANG RUNTIME PASS" : `\n${failures} FAILURE(S)`);
  return failures === 0 ? 0 : 1;
}

main().then(
  (c) => process.exit(c),
  (e) => {
    console.error("ALERT FALLBACK HANG RUNTIME FAILED:", e);
    process.exit(1);
  },
);
