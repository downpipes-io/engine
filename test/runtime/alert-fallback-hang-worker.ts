// RUNTIME PROBE ENTRY for the alert-fallback hang test. NOT part of the production deploy (the production entry is
// src/index.ts); it is loaded only by test/runtime/runtime.alert-fallback-hang.test.mjs.
//
// It runs the PRODUCTION alert routers (routeRecoveryAlert, routeRecoveryOuterLimitAlert) in a real workerd isolate
// against a REAL Durable Object whose fetch() stays pending for far longer than the test waits. The DO is not a
// mock of the scheduler: it is a Durable Object class that holds every request open on a real timer, which is what
// a scheduler that has stopped answering looks like to the Worker. The only double is the EMAIL binding, which
// records each send in this isolate (workerd has no send_email transport to read back).

import { routeRecoveryAlert, routeRecoveryOuterLimitAlert } from "../../src/admin/router-notify.ts";

// HangDO holds every request open. A timer, not a bare never-settling promise: workerd cancels a request whose
// promise can never settle, and that would turn a hang into a throw, which is the case that already worked.
export class HangDO {
  async fetch(): Promise<Response> {
    await new Promise((r) => setTimeout(r, 120_000));
    return new Response("{}");
  }
}

interface ProbeEnv {
  HANG: DurableObjectNamespace;
}

const sent: Array<{ to: unknown; subject: string; text: string }> = [];
// settledAfterMs is set when the alert's waitUntil promise settles, so the test can assert the alert path ends and
// does not only send its first email.
let startedAt = 0;
let settledAfterMs: number | null = null;

function envOf(env: ProbeEnv): never {
  return {
    CONSOLE_ORIGIN: "https://console.test",
    EMAIL_FROM: "alerts@example.com",
    ALERT_FALLBACK_EMAIL_TO: "oncall@example.com",
    EMAIL: {
      async send(m: { to: unknown; subject: string; text: string }): Promise<void> {
        sent.push(m);
      },
    },
    SCHEDULER: env.HANG,
  } as never;
}

export default {
  async fetch(req: Request, env: ProbeEnv, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(req.url);
    const stub = env.HANG.get(env.HANG.idFromName("hang"));
    if (url.pathname === "/sent") return new Response(JSON.stringify({ count: sent.length, first: sent[0] ?? null, settledAfterMs }), { headers: { "content-type": "application/json" } });
    if (url.pathname === "/alert") {
      startedAt = Date.now();
      ctx.waitUntil(routeRecoveryAlert(envOf(env), stub, "recovery-code-abuse", null).then(() => {
        settledAfterMs = Date.now() - startedAt;
      }));
      return new Response("started", { status: 202 });
    }
    if (url.pathname === "/outer") {
      startedAt = Date.now();
      ctx.waitUntil(routeRecoveryOuterLimitAlert(envOf(env), stub).then(() => {
        settledAfterMs = Date.now() - startedAt;
      }));
      return new Response("started", { status: 202 });
    }
    return new Response("not found", { status: 404 });
  },
};
