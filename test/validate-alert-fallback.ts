// validate-alert-fallback: a security alert whose notification channels cannot be read from the scheduler
// (the scheduler Durable Object throws, answers a non-JSON or 500 body, or answers without a channel list) is
// emailed straight from the Worker to ALERT_FALLBACK_EMAIL_TO, bounded to 6 per 10 minutes per isolate, and the
// fault is held in the isolate ledger for the support pack.
//
// WHY THIS FILE EXISTS. routeEmission resolved channels through the scheduler DO and counted a failed resolve on
// the same DO, so with the DO unreachable the only trace of a lost security alert was a Worker log line. Every
// silence here is paired with a positive case, so a missing email is a decision and not a probe that never
// reached the router.

import { handleRecovery } from "../src/admin/router-auth-flow.ts";
import { routeRecoveryAlert } from "../src/admin/router-notify.ts";
import { drainSiteFaultsToScheduler, peekSiteFaults } from "../src/admin/site-faults.ts";
import type { Env } from "../src/env.d.ts";
import { verdictReached } from "./lib/verdict-guard.ts";

let failures = 0;
function ok(label: string, cond: boolean): void {
  console.log(`  ${cond ? "ok  " : "FAIL"} ${label}`);
  if (!cond) failures++;
}

const FALLBACK_SENTENCE = "was not sent to your configured notification channels";
const ABUSE_DETAIL = "Repeated or rate-limited recovery-code attempts detected; a high-value admin credential may be under attack.";
const CHANNEL = { id: "ch-1", kind: "webhook", name: "ops", url: "https://93.184.216.34/hook", enabled: true, createdAt: "2026-01-01T00:00:00.000Z" };

type Mode = "throw" | "json500" | "nolist" | "healthy" | "empty" | "refused" | "deliverFail" | "recordFail" | "recordHang" | "counterHang";

interface Sent { to: unknown; from: unknown; subject: string; text: string }

function makeStub(mode: Mode) {
  const posted: string[] = [];
  const signals: Array<AbortSignal | null | undefined> = [];
  const never = (): Promise<Response> => new Promise<Response>(() => {});
  const stub = {
    async fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
      const url = new URL(input instanceof Request ? input.url : String(input));
      const json = (o: unknown, status = 200) => new Response(JSON.stringify(o), { status, headers: { "content-type": "application/json" } });
      if (url.pathname === "/diag/site-faults") posted.push(String(init?.body ?? ""));
      if (mode === "throw") throw new Error("scheduler unreachable");
      if (mode === "counterHang") {
        // The resolve throws; every other route (the failure counters) accepts the request and never answers.
        if (url.pathname === "/notify/resolve") throw new Error("scheduler unreachable");
        return never();
      }
      if (mode === "recordHang" && url.pathname === "/notify/record") {
        signals.push(init?.signal);
        return never();
      }
      if (mode === "json500") return json({ error: "internal" }, 500);
      if (url.pathname === "/notify/resolve") {
        const emission = (JSON.parse(String(init?.body ?? "{}")) as { emission?: unknown }).emission;
        if (mode === "nolist") return json({ emission });
        if (mode === "empty") return json({ now: [], digestedCount: 0, emission });
        if (mode === "refused") return json({ now: [], digestedCount: 0, emission: null });
        return json({ now: [CHANNEL], digestedCount: 0, emission, egressAllowlist: [] });
      }
      if (url.pathname === "/notify/record") return mode === "recordFail" ? json({ error: "x" }, 500) : json({ recorded: 1, skipped: 0 });
      return json({});
    },
  };
  return { stub: stub as unknown as DurableObjectStub, posted, signals };
}

function makeEnv(stub: DurableObjectStub, over: Record<string, unknown> = {}, sent: Sent[] = [], sendThrows = false) {
  const email = {
    async send(m: Sent): Promise<void> {
      if (sendThrows) throw new Error("send rejected");
      sent.push(m);
    },
  };
  const env = {
    CONSOLE_ORIGIN: "https://console.example",
    EMAIL: email,
    EMAIL_FROM: "alerts@example.com",
    ALERT_FALLBACK_EMAIL_TO: "oncall@example.com",
    SCHEDULER: { idFromName: () => "id", get: () => stub },
    ...over,
  } as unknown as Env;
  return { env, sent };
}

// clearLedger drains whatever the isolate holds into a healthy stub, so each case reads only its own ids.
async function clearLedger(): Promise<void> {
  await drainSiteFaultsToScheduler(makeStub("healthy").stub, true);
}
const ledgerIds = (): string[] => Object.keys(peekSiteFaults());

// A controlled clock steps past the per-isolate cap window between cases.
const realNow = Date.now;
let clock = realNow.call(Date);
Date.now = () => clock;

async function main(): Promise<void> {
  const realFetch = globalThis.fetch;
  const channelPosts: string[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    channelPosts.push(String(input instanceof Request ? input.url : input));
    return new Response("ok", { status: 200 });
  }) as typeof fetch;
  try {
    console.log("\ncase 1: the whole scheduler DO throws on every route");
    clock += 11 * 60_000;
    await clearLedger();
    {
      const { stub } = makeStub("throw");
      const { env, sent } = makeEnv(stub);
      await routeRecoveryAlert(env, stub, "recovery-code-abuse", null);
      ok("exactly one email is sent", sent.length === 1);
      ok("the recipient is the configured address", JSON.stringify(sent[0]?.to) === JSON.stringify(["oncall@example.com"]));
      ok("the body carries the alert detail", (sent[0]?.text ?? "").includes(ABUSE_DETAIL));
      ok("the body says it was not sent to the configured channels", (sent[0]?.text ?? "").includes(FALLBACK_SENTENCE));
      ok("the subject names the event", (sent[0]?.subject ?? "").includes("recovery-code-abuse"));
      ok("the isolate ledger holds notify.alert-fallback-emailed", ledgerIds().includes("notify.alert-fallback-emailed"));
    }

    console.log("\ncase 2: the whole scheduler DO answers a JSON 500 on every route");
    clock += 11 * 60_000;
    await clearLedger();
    {
      const { stub } = makeStub("json500");
      const { env, sent } = makeEnv(stub);
      await routeRecoveryAlert(env, stub, "recovery-code-abuse", null);
      ok("exactly one email is sent", sent.length === 1);
    }

    console.log("\ncase 2b: the resolve answer carries no channel list");
    clock += 11 * 60_000;
    {
      const { stub } = makeStub("nolist");
      const { env, sent } = makeEnv(stub);
      await routeRecoveryAlert(env, stub, "recovery-code-abuse", null);
      ok("exactly one email is sent", sent.length === 1);
    }

    console.log("\ncase 3: the cap is 6 per 10 minutes per isolate");
    clock += 11 * 60_000;
    await clearLedger();
    {
      const { stub } = makeStub("throw");
      const { env, sent } = makeEnv(stub);
      for (let i = 0; i < 8; i++) await routeRecoveryAlert(env, stub, "recovery-code-abuse", null);
      ok("six emails are sent for eight alerts", sent.length === 6);
      ok("the capped alerts are recorded as notify.alert-fallback-capped", ledgerIds().includes("notify.alert-fallback-capped"));
      clock += 10 * 60_000 + 1;
      await routeRecoveryAlert(env, stub, "recovery-code-abuse", null);
      ok("sends resume once the window has passed", sent.length === 7);
    }

    console.log("\ncase 4: the variable is unset");
    clock += 11 * 60_000;
    await clearLedger();
    {
      const { stub } = makeStub("throw");
      const { env, sent } = makeEnv(stub, { ALERT_FALLBACK_EMAIL_TO: undefined });
      await routeRecoveryAlert(env, stub, "recovery-code-abuse", null);
      ok("no email is sent", sent.length === 0);
      ok("the ledger holds notify.alert-fallback-unconfigured", ledgerIds().includes("notify.alert-fallback-unconfigured"));
    }

    console.log("\ncase 5: the EMAIL binding is absent");
    clock += 11 * 60_000;
    await clearLedger();
    {
      const { stub } = makeStub("throw");
      const { env, sent } = makeEnv(stub, { EMAIL: undefined });
      await routeRecoveryAlert(env, stub, "recovery-code-abuse", null);
      ok("no email is sent", sent.length === 0);
      ok("the ledger holds notify.alert-fallback-unconfigured", ledgerIds().includes("notify.alert-fallback-unconfigured"));
    }

    console.log("\ncase 6: the email send throws");
    clock += 11 * 60_000;
    await clearLedger();
    {
      const { stub } = makeStub("throw");
      const { env } = makeEnv(stub, {}, [], true);
      let threw = false;
      try {
        await routeRecoveryAlert(env, stub, "recovery-code-abuse", null);
      } catch {
        threw = true;
      }
      ok("the router still resolves without throwing", !threw);
      ok("the ledger holds notify.alert-fallback-failed", ledgerIds().includes("notify.alert-fallback-failed"));
    }

    console.log("\ncase 7: the variable holds a workers.dev address");
    clock += 11 * 60_000;
    await clearLedger();
    {
      const { stub } = makeStub("throw");
      const { env, sent } = makeEnv(stub, { ALERT_FALLBACK_EMAIL_TO: "ops@team.workers.dev" });
      await routeRecoveryAlert(env, stub, "recovery-code-abuse", null);
      ok("no email is sent", sent.length === 0);
    }

    console.log("\ncase 7b: the variable holds a comma-separated list");
    clock += 11 * 60_000;
    {
      const { stub } = makeStub("throw");
      const { env, sent } = makeEnv(stub, { ALERT_FALLBACK_EMAIL_TO: "a@example.com, b@example.com" });
      await routeRecoveryAlert(env, stub, "recovery-code-abuse", null);
      ok("one email goes to both addresses", sent.length === 1 && JSON.stringify(sent[0]?.to) === JSON.stringify(["a@example.com", "b@example.com"]));
    }

    console.log("\ncase 8: the recovery route with the scheduler DO down");
    clock += 11 * 60_000;
    {
      const { stub } = makeStub("throw");
      const { env, sent } = makeEnv(stub);
      const req = new Request("https://engine.example/admin/auth/recovery", {
        method: "POST",
        headers: { "content-type": "application/json", "cf-connecting-ip": "203.0.113.9" },
        body: JSON.stringify({ email: "a@b.test", code: "00000-00000-00000-00000-00000-00000" }),
      });
      const resp = await handleRecovery(req, env, undefined);
      await resp.text();
      await new Promise((r) => setTimeout(r, 20));
      ok("the request is refused with 429", resp.status === 429);
      ok("exactly one fallback email is sent", sent.length === 1);
    }

    console.log("\ncase 9: the ledger reaches the scheduler once it answers again");
    clock += 11 * 60_000;
    await clearLedger();
    {
      const { stub } = makeStub("throw");
      const { env } = makeEnv(stub);
      await routeRecoveryAlert(env, stub, "recovery-code-abuse", null);
      const healthy = makeStub("healthy");
      clock += 31_000;
      await drainSiteFaultsToScheduler(healthy.stub, true);
      ok("the next drain posts notify.alert-fallback-emailed to /diag/site-faults", healthy.posted.some((b) => b.includes("notify.alert-fallback-emailed")));
    }

    console.log("\ncase 10: the scheduler DO never answers (a hang, not a throw)");
    clock += 11 * 60_000;
    await clearLedger();
    {
      const hangSignals: Array<AbortSignal | null | undefined> = [];
      const hang = {
        fetch: (_u: unknown, init?: RequestInit): Promise<Response> => {
          hangSignals.push(init?.signal);
          return new Promise<Response>(() => {});
        },
      } as unknown as DurableObjectStub;
      const { env, sent } = makeEnv(hang);
      void routeRecoveryAlert(env, hang, "recovery-code-abuse", null);
      await new Promise((r) => setTimeout(r, 5_500));
      ok("the fallback email is sent once the 5 second bound on the scheduler call has passed", sent.length === 1);
      ok("the ledger holds notify.alert-fallback-emailed", ledgerIds().includes("notify.alert-fallback-emailed"));
      ok("the timed-out resolve call was aborted", hangSignals[0] instanceof AbortSignal && hangSignals[0].aborted === true);
    }

    console.log("\ncase 11: the history record call never answers");
    clock += 11 * 60_000;
    await clearLedger();
    {
      const { stub, signals } = makeStub("recordHang");
      const { env } = makeEnv(stub);
      const before = channelPosts.length;
      let settled = false;
      void routeRecoveryAlert(env, stub, "recovery-code-abuse", null).then(() => {
        settled = true;
      });
      await new Promise((r) => setTimeout(r, 6_500));
      ok("the alert settles once the 5 second bound on the record call has passed", settled);
      ok("the channel received the alert", channelPosts.length === before + 1);
      ok("the timed-out record call was aborted", signals[0] instanceof AbortSignal && signals[0].aborted === true);
    }

    console.log("\ncase 12: the failure counter write never answers");
    clock += 11 * 60_000;
    await clearLedger();
    {
      const { stub } = makeStub("counterHang");
      const { env, sent } = makeEnv(stub);
      let settled = false;
      void routeRecoveryAlert(env, stub, "recovery-code-abuse", null).then(() => {
        settled = true;
      });
      await new Promise((r) => setTimeout(r, 6_500));
      ok("the fallback email is sent", sent.length === 1);
      ok("the alert settles once the 5 second bound on the counter write has passed", settled);
    }

    console.log("\nnegative controls: a healthy or answering scheduler sends no fallback email");
    const controls: Array<[string, Mode]> = [
      ["a healthy resolve with one channel", "healthy"],
      ["a resolve that answers now: []", "empty"],
      ["a resolve that answers emission: null", "refused"],
      ["every channel delivery failing", "deliverFail"],
      ["the history record failing", "recordFail"],
    ];
    for (const [label, mode] of controls) {
      clock += 11 * 60_000;
      await clearLedger();
      const { stub } = makeStub(mode);
      const { env, sent } = makeEnv(stub);
      const before = channelPosts.length;
      if (mode === "deliverFail") {
        const prior = globalThis.fetch;
        globalThis.fetch = (async () => new Response("no", { status: 500 })) as typeof fetch;
        try {
          await routeRecoveryAlert(env, stub, "recovery-code-abuse", null);
        } finally {
          globalThis.fetch = prior;
        }
      } else {
        await routeRecoveryAlert(env, stub, "recovery-code-abuse", null);
      }
      ok(`${label}: no fallback email`, sent.length === 0);
      ok(`${label}: no fallback id in the ledger`, !ledgerIds().some((i) => i.startsWith("notify.alert-fallback-")));
      if (mode === "healthy" || mode === "recordFail") ok(`${label}: the channel received the alert`, channelPosts.length === before + 1);
    }
  } finally {
    globalThis.fetch = realFetch;
    Date.now = realNow;
  }

  console.log(failures === 0 ? "\nALERT FALLBACK VECTORS PASS" : `\n${failures} FAILURE(S)`);
  verdictReached(failures);
  if (failures > 0) process.exit(1);
}

void main();
