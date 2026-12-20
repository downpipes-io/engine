// validate-recovery-outer-limit-alert: a recovery-code request refused by the OUTER per-IP sign-in limiter
// (or by that limiter failing closed) raises recovery-code-abuse, once per window, and a normal recovery
// request raises no abuse alert.
//
// WHY THIS FILE EXISTS. handleRecovery answered the outer limiter's 429 before the request reached the
// scheduler DO, so the DO's own abuse signal never fired for it: from one source, attempts beyond the outer
// cap were refused with no alert at all. The route now raises the alert itself, bounded to one per window.
//
// The oracle is the one the existing suite uses for "the alert was routed": the alert resolves zero channels
// and so bumps alert-emit-recovery-code-abuse-no-channel, read out of the counters the real recorder writes to.
// Every silence is paired with a positive case, so a missing bump is a decision and not a probe that never
// reached the route.

import { handleRecovery } from "../src/admin/router-auth-flow.ts";
import type { Env } from "../src/env.d.ts";
import { verdictReached } from "./lib/verdict-guard.ts";

let failures = 0;
function ok(label: string, cond: boolean): void {
  console.log(`  ${cond ? "ok  " : "FAIL"} ${label}`);
  if (!cond) failures++;
}

// "down": the WHOLE scheduler DO is unreachable (every fetch throws, the alert bucket included).
// "broken": the whole DO answers a JSON 500 with no verdict on every route.
// "boundDown": the outer limiter refuses, only the alert bound is unreadable, and the scheduler still resolves
// one notification channel, so the alert must be DELIVERED.
type OuterMode = "admit" | "refuse" | "throw" | "down" | "broken" | "boundDown" | "noVerdict";
const CHANNEL = { id: "ch-1", kind: "webhook", name: "ops", url: "https://93.184.216.34/hook", enabled: true, createdAt: "2026-01-01T00:00:00.000Z" };

// The outer limiter's bucket is keyed "ip:..."; the alert bound is keyed "recovery-outer-alert". The stub
// answers each on its own so the test controls the outer verdict and sees the alert bound like the real DO
// (one admit per window).
function makeScheduler(mode: OuterMode) {
  const bumps: string[] = [];
  const emissions: Array<{ event?: string; severity?: string; detail?: string }> = [];
  let alertBoundSpent = false;
  const stub = {
    async fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
      const url = new URL(input instanceof Request ? input.url : String(input));
      const json = (o: unknown, status = 200) => new Response(JSON.stringify(o), { status, headers: { "content-type": "application/json" } });
      if (url.pathname === "/notify/resolve") {
        // An alert attempt is observed here even when the DO then fails: it is the point the alert is raised.
        const b = JSON.parse(String(init?.body ?? "{}")) as { emission?: { event?: string; severity?: string; detail?: string } };
        if (b.emission) emissions.push(b.emission);
      }
      if (mode === "down") throw new Error("scheduler unreachable");
      if (mode === "broken") return json({ error: "internal" }, 500);
      if (url.pathname === "/rate-check") {
        const body = JSON.parse(String(init?.body ?? "{}")) as { key?: string };
        if (body.key?.startsWith("ip:")) {
          if (mode === "throw") throw new Error("limiter store unavailable");
          return mode === "refuse" || mode === "boundDown" || mode === "noVerdict" ? json({ allowed: false, retryAfterMs: 30_000 }) : json({ allowed: true, retryAfterMs: 0 });
        }
        if (body.key === "recovery-outer-alert") {
          if (mode === "boundDown") throw new Error("alert bound unreadable");
          if (mode === "noVerdict") return json({});
          if (alertBoundSpent) return json({ allowed: false, retryAfterMs: 30_000 });
          alertBoundSpent = true;
          return json({ allowed: true, retryAfterMs: 0 });
        }
        return json({ allowed: true, retryAfterMs: 0 });
      }
      if (url.pathname === "/notify/resolve") {
        if (mode === "boundDown" || mode === "noVerdict") return json({ now: [CHANNEL], digestedCount: 0, emission: (JSON.parse(String(init?.body ?? "{}")) as { emission?: unknown }).emission, egressAllowlist: [] });
        return json({ now: [] });
      }
      if (url.pathname === "/diag/admin-counters" || url.pathname === "/admin-counters") {
        const body = JSON.parse(String(init?.body ?? "{}")) as { bumps?: Record<string, number> };
        for (const n of Object.keys(body.bumps ?? {})) bumps.push(n);
        return json({});
      }
      if (url.pathname === "/recovery/recover") return json({ ok: false, alert: null });
      return json({});
    },
  };
  return { stub, bumps, emissions };
}

async function drive(mode: OuterMode, times = 1) {
  const { stub, bumps, emissions } = makeScheduler(mode);
  const fallbackSent: unknown[] = [];
  const env = {
    CONSOLE_ORIGIN: "https://console.example",
    EMAIL: { async send(m: unknown): Promise<void> { fallbackSent.push(m); } },
    EMAIL_FROM: "alerts@example.com",
    ALERT_FALLBACK_EMAIL_TO: "oncall@example.com",
    SCHEDULER: { idFromName: () => "id", get: () => stub },
  } as unknown as Env;
  const statuses: number[] = [];
  // The only global fetch is a channel's webhook POST; the DO routes go through the stub.
  const delivered: string[] = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    delivered.push(String(input instanceof Request ? input.url : input));
    return new Response("ok", { status: 200 });
  }) as typeof fetch;
  try {
  for (let i = 0; i < times; i++) {
    const req = new Request("https://engine.example/admin/auth/recovery", {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": "203.0.113.9" },
      body: JSON.stringify({ email: "a@b.test", code: "00000-00000-00000-00000-00000-00000" }),
    });
    const resp = await handleRecovery(req, env, undefined);
    statuses.push(resp.status);
    await resp.text();
  }
  await new Promise((r) => setTimeout(r, 20)); // the alert and counter writes are detached, best-effort
  } finally {
    globalThis.fetch = realFetch;
  }
  const abuseBumps = bumps.filter((n) => n === "alert-emit-recovery-code-abuse-no-channel").length;
  const resolveBumps = bumps.filter((n) => n === "alert-emit-recovery-code-abuse-resolve").length;
  return { statuses, abuseBumps, resolveBumps, emissions, delivered, fallbackSent };
}

async function main(): Promise<void> {
  console.log("\npositive: the outer limiter refuses a recovery attempt");
  const refused = await drive("refuse");
  ok("the request is refused with 429 (the limiter still sheds it)", refused.statuses[0] === 429);
  ok("recovery-code-abuse was routed (no-channel counter bumped)", refused.abuseBumps === 1);
  ok("the emission is event recovery-code-abuse at critical severity", refused.emissions[0]?.event === "recovery-code-abuse" && refused.emissions[0]?.severity === "critical");
  ok("the detail names no email and no address", !/@|203\.0\.113/.test(refused.emissions[0]?.detail ?? "@"));

  console.log("\npositive: the limiter failing closed is also loud");
  const outage = await drive("throw");
  ok("a limiter outage refuses with 429", outage.statuses[0] === 429);
  ok("a limiter outage routes recovery-code-abuse", outage.abuseBumps === 1);

  console.log("\nbound: a flood raises ONE alert per window, not one per request");
  const flood = await drive("refuse", 12);
  ok("all twelve requests are refused", flood.statuses.every((s) => s === 429));
  ok("exactly one alert is routed for the twelve", flood.abuseBumps === 1);

  // The whole limiter DO fails, the alert bucket included, so the alert's bound cannot come from the DO. A
  // controlled clock steps past the per-isolate latch window between cases.
  const realNow = Date.now;
  let clock = realNow.call(Date);
  Date.now = () => clock;
  try {
    console.log("\noutage: the whole limiter DO is unreachable");
    clock += 61_000;
    const down = await drive("down");
    ok("the request is still refused with 429 (fail closed)", down.statuses[0] === 429);
    ok("exactly one recovery-code-abuse alert is raised", down.emissions.length === 1 && down.emissions[0]?.event === "recovery-code-abuse" && down.emissions[0]?.severity === "critical");
    ok("the alert is emailed to the fallback address, since the DO cannot resolve channels", down.fallbackSent.length === 1);

    console.log("\noutage bound: a burst with the DO unreachable raises one alert per minute per isolate");
    clock += 61_000;
    const downBurst = await drive("down", 12);
    ok("all twelve requests are refused", downBurst.statuses.every((s) => s === 429));
    ok("exactly one alert is raised for the twelve", downBurst.emissions.length === 1);
    clock += 30_000;
    const within = await drive("down", 3);
    ok("no further alert inside the minute", within.emissions.length === 0);
    clock += 31_000;
    const after = await drive("down");
    ok("one alert again once the minute has passed", after.emissions.length === 1);

    console.log("\noutage: the whole limiter DO answers with no verdict");
    clock += 61_000;
    const broken = await drive("broken", 5);
    ok("every request is refused with 429", broken.statuses.every((s) => s === 429));
    ok("exactly one alert is raised for the five", broken.emissions.length === 1 && broken.emissions[0]?.event === "recovery-code-abuse");
    ok("exactly one fallback email is sent for the five", broken.fallbackSent.length === 1);

    console.log("\noutage: only the alert bound is unreadable and a channel resolves");
    clock += 61_000;
    const delivering = await drive("boundDown");
    ok("the request is still refused with 429", delivering.statuses[0] === 429);
    ok("the alert is DELIVERED: exactly one message reaches the channel", delivering.delivered.length === 1 && delivering.delivered[0] === CHANNEL.url);
    ok("no no-channel failure is counted for a delivered alert", delivering.abuseBumps === 0);
    ok("a delivered alert sends no fallback email", delivering.fallbackSent.length === 0);
    ok("the latch-admitted failure is counted once (bound read threw)", delivering.resolveBumps === 1);

    console.log("\noutage: the alert bound answers with no verdict and a channel resolves");
    clock += 61_000;
    const noVerdict = await drive("noVerdict");
    ok("the request is still refused with 429", noVerdict.statuses[0] === 429);
    ok("the alert is DELIVERED: exactly one message reaches the channel", noVerdict.delivered.length === 1 && noVerdict.delivered[0] === CHANNEL.url);
    ok("the latch-admitted failure is counted once (no verdict)", noVerdict.resolveBumps === 1);
  } finally {
    Date.now = realNow;
  }

  console.log("\nnegative control: a normal recovery request raises no outer-limit alert");
  const normal = await drive("admit");
  ok("the request reaches the DO and is refused generically (401), not 429", normal.statuses[0] === 401);
  ok("no recovery-code-abuse alert is routed", normal.abuseBumps === 0 && normal.emissions.length === 0);

  console.log(failures === 0 ? "\nRECOVERY OUTER LIMIT ALERT VECTORS PASS" : `\n${failures} FAILURE(S)`);
  verdictReached(failures);
  if (failures > 0) process.exit(1);
}

void main();
