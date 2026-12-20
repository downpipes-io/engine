// alert-fallback.ts is the delivery path for a security alert whose notification channels cannot be read.
//
// routeEmission resolves the channels through the scheduler Durable Object. When that resolve fails (the DO
// throws, answers a body that is not JSON, or answers without a channel list), the alert has no channel to go
// to, and the failure counter lives on the same DO. This module emails the alert straight from the Worker to the
// addresses in ALERT_FALLBACK_EMAIL_TO, so a security alert does not depend on the scheduler to be heard.
//
// It is off until the variable and engine email are both configured. It never throws: the caller's operation has
// already succeeded and an alerting fault must not undo it. The outcome is held in the isolate's site-fault
// ledger (admin/site-faults.ts), which reaches the support pack once the scheduler answers again.
//
// The body is the text the configured channels would have received, plus one sentence saying it did not go to
// them. It adds no new data class.

import { sendEmail, validateRecipients } from "../email.ts";
import type { Env } from "../env.d.ts";
import type { NotifyEmission } from "../notify.ts";
import { noteSiteFault } from "./site-faults.ts";

export type FallbackOutcome = "sent" | "unconfigured" | "failed" | "capped";

// At most FALLBACK_CAP emails per FALLBACK_WINDOW_MS in one Worker isolate. There is no cross-isolate cap.
export const FALLBACK_CAP = 6;
export const FALLBACK_WINDOW_MS = 10 * 60_000;
let windowStartedAt = Number.NEGATIVE_INFINITY;
let sentInWindow = 0;

export const FALLBACK_SENTENCE = "This alert was not sent to your configured notification channels and is not in the notification history.";

// fallbackRecipients reads ALERT_FALLBACK_EMAIL_TO (comma separated) and returns the cleaned custom-domain
// list, or null when the variable is unset, empty or holds an address the engine cannot send to.
export function fallbackRecipients(env: Env): string[] | null {
  const raw = env.ALERT_FALLBACK_EMAIL_TO;
  if (typeof raw !== "string") return null;
  const parts = raw.split(",").map((s) => s.trim()).filter((s) => s.length > 0);
  const v = validateRecipients(parts);
  return v.ok ? v.to : null;
}

// admitFallbackSend is the per-isolate cap: true while fewer than FALLBACK_CAP sends have been admitted in the
// window that opened at the first of them.
export function admitFallbackSend(now: number): boolean {
  if (now - windowStartedAt >= FALLBACK_WINDOW_MS) {
    windowStartedAt = now;
    sentInWindow = 0;
  }
  if (sentInWindow >= FALLBACK_CAP) return false;
  sentInWindow++;
  return true;
}

// sendFallbackAlert emails the alert and records the outcome in the isolate ledger. cause is the resolve
// failure; it is read only for its class. Never throws.
export async function sendFallbackAlert(env: Env, emission: NotifyEmission, cause: unknown): Promise<FallbackOutcome> {
  try {
    const to = fallbackRecipients(env);
    if (to === null || !env.EMAIL || typeof env.EMAIL.send !== "function") {
      noteSiteFault("notify.alert-fallback-unconfigured", cause);
      return "unconfigured";
    }
    if (!admitFallbackSend(Date.now())) {
      noteSiteFault("notify.alert-fallback-capped", cause);
      return "capped";
    }
    const result = await sendEmail(env, {
      to,
      subject: `Security alert not sent to your channels: ${emission.event}`,
      text: `${emission.detail}\n\n${FALLBACK_SENTENCE}`,
    });
    if (result.ok) {
      noteSiteFault("notify.alert-fallback-emailed", cause);
      return "sent";
    }
    const reason = result.reason ?? "";
    if (reason === "email-not-configured" || reason.startsWith("email-from-")) {
      noteSiteFault("notify.alert-fallback-unconfigured", cause);
      return "unconfigured";
    }
    noteSiteFault("notify.alert-fallback-failed", cause);
    return "failed";
  } catch (e) {
    noteSiteFault("notify.alert-fallback-failed", e);
    return "failed";
  }
}
