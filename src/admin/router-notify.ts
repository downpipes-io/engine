// router-notify.ts holds the engine's outbound ALERT-ROUTING helpers: the two-phase (resolve channels in
// the DO, deliver via the channel adapters here where env lives, post the redaction-safe outcomes back for
// history) routers for a recovery-code alert, an auth-affecting change, a dual-control disarm, and a
// posture regression. All are fully fail-open. router.ts and its other spokes import them; this module
// imports neither.
import { isCustomDomainAddress } from "../email.ts";
import { renderEngineEmailHtml } from "../email-theme.ts";
import type { Env } from "../env.d.ts";
import { log } from "../log.ts";
import { requireEgressAllowlist } from "../notify/push-egress.ts";
import { type DeliveryRecord, deliverEmission, type NotifyChannel, type NotifyEmission, type NotifyEvent, type Severity, severityOf } from "../notify.ts";
import { recordAuthSignalEdge } from "./router-helpers.ts";
import { type Caller, canonicalEmail, passkeySubject, type Role } from "./identity.ts";
import { isRole } from "./identity-roles.ts";
import { recordAudit } from "./router-audit.ts";
import { bumpAdminCounter } from "./diag-counters.ts";
import type { AdminCounterName } from "./diag-records.ts";
import type { PostureRegression } from "./posture.ts";
import { type AlertClass, alertEmissionCounter, alertEmissionCounterAdmitted, type AlertEmissionStage } from "./posture-counters.ts";
import { doURL } from "../do-url.ts";
import { sendFallbackAlert } from "./alert-fallback.ts";
import { noteSiteFault } from "./site-faults.ts"; import { readJsonOrNull } from "../util/json-body.ts";

// nowStamp is the millisecond-precision ISO timestamp the notify emissions carry.
function nowStamp(): string {
  return new Date().toISOString().replace(/(\.\d{3})\d*Z$/, "$1Z");
}

// routeEmission runs the shared two-phase notify transport: resolve the matching channels in the DO,
// deliver via the channel adapters here (where env lives), and post the per-channel outcomes back so the
// DO appends the redaction-safe history. It is fully fail-open: deliverEmission never throws, and the record
// post and the failure counters swallow their own faults rather than being dropped out of the promise chain,
// so awaiting them cannot escape into the caller's path. label names the alert in the non-critical
// record-failure log line.
//
// EVERY stage below can silently swallow a SECURITY alert. The resolve round trip can throw or answer
// unusably; the resolved channel set can be EMPTY (nobody wired a rule for this event, so the takeover
// notification is dropped and nothing says so); every channel's delivery can fail; and the post-delivery
// history write WAS a VOID-ed promise, so an alert that WAS delivered could leave no row in the notify history
// the pack carries. The result: for the disarm, the owner-added and the recovery-code-spent alerts -- the exact
// alerts a customer relies on to learn they are being taken over -- the pack was EMPTIEST when it mattered most.
//
// noteEmissionFailure counts the CLASS x STAGE. The stage is in the KEY, not a payload field, because
// "nobody was told because no channel matched" (wire a rule) and "...because delivery failed" (the webhook is
// dead) are opposite fixes, and a single alertEmissionFailures counter would have made them the same row.
//
// NOISE: only the routeXxxAlert wrappers below reach this counter, and they fire only on SECURITY events. An
// OPERATIONAL notification (backup-success, canary-recovered, update-available) goes through routeNotification
// and never touches it, so a customer who has deliberately wired no channel for one can never trip a fault.
//
// NO-CUSTODY: a closed counter name. Never the channel, the webhook URL, the recipient or the alert detail.
// The class is an ARGUMENT, not a lookup on emission.event. See the note over ALERT_CLASSES: the notify
// events are a routing vocabulary, and three of them are shared by unrelated alerts, so deriving the class from
// the event coalesced "an attacker added an owner" with "the destination was repointed" into one count.
// AlertClass is a closed union, so a call site cannot invent a name.
//
// IT RETURNS ITS WRITE INSTEAD OF DROPPING IT. A bare `void bumpAdminCounter(...)` here let the counter
// leave routeEmission's promise chain at the moment it
// was fired. Every call site of every routeXxxAlert wrapper therefore held a promise that resolved BEFORE the
// only durable record of the dropped alert had been written, and the repair those call sites carry -- handing
// that promise to the runtime's waitUntil -- could not cover a write that was never in it. Driven under real
// workerd with the DO dispatch a tick late, the waitUntil hold read 0 of 3, byte-identical to the bare void it
// replaced, while the same alert with the write awaited read 3 of 3. Returning the promise is what makes the
// keep-alive at the call site mean anything. bumpAdminCounters swallows its own faults, so awaiting this can
// never throw into an alert path that is contracted to be fail-open.
function noteEmissionFailure(scheduler: DurableObjectStub, cls: AlertClass, stage: AlertEmissionStage): Promise<void> {
  return settleWithin(bumpAdminCounter(scheduler, alertEmissionCounter(cls, stage) as AdminCounterName));
}

// SCHEDULER_CALL_TIMEOUT_MS bounds every scheduler call an alert path WAITS on before it can reach the fallback
// email. A scheduler that throws reaches the catch at once; one that accepts the request and never answers does
// not, so without a bound the alert would wait on it for as long as the Worker lives.
export const SCHEDULER_CALL_TIMEOUT_MS = 5_000;

// THE WORST CASE AGAINST THE waitUntil BUDGET. An alert runs inside waitUntil, which Cloudflare ends 30 s after the
// response. With every scheduler call hanging, an alert waits on at most three bounds in a row:
//   resolve path:      resolve call 5 s + failure counter 5 s                                       = 10 s
//   outer-limit path:  bound read 5 s + resolve call 5 s + resolve-stage counter 5 s = 15 s; the latch counter write starts as the bound read fails and runs alongside
// plus one email send, well inside 30 s. The fallback email is sent after the resolve bound and before every
// counter write, so it goes out at 10 s on the outer-limit path and at 5 s on the resolve path, not at the end.
// A history record call (after a delivery) adds one more bound, 5 s, to the path that reached it.
//
// boundedCall rejects when the work has not settled within SCHEDULER_CALL_TIMEOUT_MS, and aborts the signal it gave
// the work, so a fetch that is still pending is cancelled and not left holding the isolate. The caller treats the
// rejection like any other scheduler failure.
async function boundedCall<T>(run: (signal: AbortSignal) => Promise<T>): Promise<T> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const limit = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new Error("scheduler call timed out"));
    }, SCHEDULER_CALL_TIMEOUT_MS);
  });
  try {
    return await Promise.race([run(controller.signal), limit]);
  } finally {
    clearTimeout(timer);
  }
}

// settleWithin resolves when the work settles or SCHEDULER_CALL_TIMEOUT_MS passes, whichever is first. It is for
// the failure counters, which swallow their own faults and so only ever need a limit on how long they hold the alert.
async function settleWithin(work: Promise<void>): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const limit = new Promise<void>((resolve) => {
    timer = setTimeout(resolve, SCHEDULER_CALL_TIMEOUT_MS);
  });
  try {
    await Promise.race([work, limit]);
  } finally {
    clearTimeout(timer);
  }
}

async function routeEmission(env: Env, scheduler: DurableObjectStub, emission: NotifyEmission, cls: AlertClass, label: string): Promise<void> {
  let now: NotifyChannel[];
  let egressAllowlist: string[] | undefined;
  let rejected = false;
  try {
    // The call and the body read share one bound: a DO that answers the headers and never the body also hangs here.
    const parsed = await boundedCall(async (signal) => {
      const resolveResp = await scheduler.fetch(doURL("/notify/resolve"), {
        method: "POST",
        body: JSON.stringify({ emission }),
        headers: { "content-type": "application/json" },
        signal,
      });
      return (await resolveResp.json()) as { now?: NotifyChannel[]; emission?: NotifyEmission | null; egressAllowlist?: unknown };
    });
    // READ THE VERDICT, NOT JUST THE CHANNEL LIST. resolveNotify answers {now:[], digestedCount:0,
    // emission:null} when parseEmission REJECTS the emission -- BEFORE a single rule or channel is consulted --
    // so reading only `now` would file a rejection as "no-channel". Those are opposite remedies: a customer
    // with a live channel AND a matching rule would get the row that says "wire a rule", and no rule change
    // could ever help, because the alert never reached rule matching at all. The discriminator sits in the
    // response and must be read, not discarded.
    if (!Array.isArray(parsed.now)) throw new Error("resolve answered no channel list");
    now = parsed.now;
    // A send needs its list: an answer without one throws into the resolve-failure path below, so nothing is sent.
    if (now.length > 0) egressAllowlist = requireEgressAllowlist(parsed.egressAllowlist, "resolve answered no egress allowlist");
    rejected = parsed.emission === null;
  } catch (e) {
    // The alert died BEFORE any channel was chosen. It is fully fail-open (the caller's operation already
    // succeeded and must not be undone by an alerting fault), which is exactly why this needed a counter: the
    // throw was swallowed by the caller's guard and the alert simply never happened.
    //
    // The failure counter lives on the same scheduler, so when the scheduler is the thing that is down the alert
    // would leave only the log line below. The fallback emails it from the Worker to ALERT_FALLBACK_EMAIL_TO
    // (off when unset) and records the outcome in the isolate ledger. It never throws. It runs BEFORE the counter
    // write, because a scheduler that hangs instead of throwing would hold that write and the email with it.
    const fallback = await sendFallbackAlert(env, emission, e);
    log("error", `${label} resolve failed (non-critical), fallback email ${fallback}: ${(e as Error).message}`);
    await noteEmissionFailure(scheduler, cls, "resolve");
    return;
  }
  if (rejected) {
    // The DO REFUSED the emission at the input boundary (an over-long composed detail is the only shape that can
    // do it; see ALERT_EMISSION_COUNTER_NAMES, which names both producers). No rule was consulted and no rule
    // change can fix it, so this must never read as no-channel. Where the vocabulary admits the sharp name it is
    // used; where it does not -- because that class cannot compose a rejectable detail -- the fault still falls to
    // `resolve`, which is true of it ("the alert died before any channel was chosen"), rather than being dropped.
    await noteEmissionFailure(scheduler, cls, alertEmissionCounterAdmitted(cls, "rejected") ? "rejected" : "resolve");
    log("error", `${label} emission refused by the notify input boundary (non-critical)`);
    return;
  }
  if (now.length === 0) {
    await noteEmissionFailure(scheduler, cls, "no-channel");
    return;
  }
  const records: DeliveryRecord[] = await deliverEmission(env, emission, now, egressAllowlist);
  // deliverEmission never throws; a per-channel failure comes back as a record with ok:false. EVERY channel
  // failing means the alert was addressed and arrived nowhere, which is the same posture outcome as no channel
  // at all and a different cause. A PARTIAL failure is not counted here: the alert reached a human.
  if (records.length > 0 && records.every((r) => r.delivered !== true)) await noteEmissionFailure(scheduler, cls, "deliver");
  // THE RECORD STAGE MUST READ THE BODY, NOT THE STATUS. Reading `resp.ok` is not enough -- the DO's
  // route is `case "POST /notify/record": return this.json(await this.recordNotify(...))`, and json() sets NO
  // status. recordNotify NEVER THROWS on a malformed set by design: it drops the rows and answers
  // {recorded:0, skipped:N} with an HTTP 200. So `!resp.ok` could not fire on a drop, and the stage's own
  // HEADLINE STATE -- "the alert WAS delivered and the DO dropped the history row as malformed", the one this
  // counter exists for -- stayed at ZERO. The drop is reported only in the BODY, and the body was never read.
  //
  // Now: a non-2xx, a throw, AND a 200 that recorded nothing (or skipped a row) all count. `recorded === 0` with
  // records to write is the drop; `skipped > 0` is a partial drop, which is the same fact for the rows that fell.
  //
  // The call and the body read share one bound (SCHEDULER_CALL_TIMEOUT_MS): a record call that never answers counts
  // as a failed record, so a hanging scheduler cannot hold the alert open after the channels were told.
  try {
    const answer = await boundedCall(async (signal) => {
      const resp = await scheduler.fetch(doURL("/notify/record"), {
        method: "POST",
        body: JSON.stringify({ emission, records }),
        headers: { "content-type": "application/json" },
        signal,
      });
      if (!resp.ok) return { refused: resp.status } as const;
      return { body: (await readJsonOrNull(resp)) as { recorded?: unknown; skipped?: unknown } | null } as const;
    });
    if ("refused" in answer) {
      await noteEmissionFailure(scheduler, cls, "record");
      log("error", `${label} history record refused (non-critical): the DO answered ${answer.refused}`);
      return;
    }
    const recorded = typeof answer.body?.recorded === "number" ? answer.body.recorded : -1;
    const skipped = typeof answer.body?.skipped === "number" ? answer.body.skipped : 0;
    // A body the engine cannot read at all (recorded === -1) is itself a lost history write: count it rather
    // than assume the rows landed.
    if (recorded < records.length || skipped > 0) {
      await noteEmissionFailure(scheduler, cls, "record");
      log("error", `${label} history rows were dropped by the DO (non-critical): recorded ${recorded} of ${records.length}`);
    }
  } catch (e) {
    // The alert may well have been DELIVERED and the pack's notify history has no row for it, so "was our
    // critical alert delivered?" is unanswerable from the bundle in exactly the case that matters.
    await noteEmissionFailure(scheduler, cls, "record");
    log("error", `${label} history record failed (non-critical): ${(e as Error).message}`);
  }
}

// routePostureRegressions routes the detected posture regressions through the two-phase notify path
// (mirroring routeNotification in index.ts): for each regression, resolve the matching channels in the
// DO, deliver via the channel adapters (the router holds env), and post the per-channel outcomes back so
// the DO appends the redaction-safe history. It is fully fail-open: deliverEmission never throws, and any
// error is swallowed by the caller's guard. The event is posture-regression; the severity is critical for
// a critical-check regression and warning otherwise.
export async function routePostureRegressions(env: Env, scheduler: DurableObjectStub, regressions: PostureRegression[]): Promise<void> {
  const at = nowStamp();
  for (const reg of regressions) {
    const event: NotifyEvent = "posture-regression";
    const severity: Severity = reg.severity === "critical" ? "critical" : "warning";
    const emission: NotifyEmission = {
      event,
      severity,
      downpipeId: null,
      downpipeName: null,
      detail: `Posture regression: ${reg.title} now failing`,
      at,
    };
    await routeEmission(env, scheduler, emission, "posture-regression", "posture-regression");
  }
}


// routeRecoveryAlert routes a recovery-code alert (recovery-code-used on a successful break-glass sign-in,
// recovery-code-abuse on repeated/failed attempts) through the SAME two-phase notify path the posture
// regressions use: resolve the matching channels in the DO, deliver via the channel adapters (the router
// holds env), and post the per-channel outcomes back for the redaction-safe history. It is fully fail-open
// (deliverEmission never throws; the caller swallows any error), so a delivery hiccup never affects the
// recovery response. The detail is redaction-safe: it names the email on a successful USE (the actor's own
// identity, the same class as a role-change notification) and stays generic on ABUSE (no email, since a
// failed attempt's "email" is an unverified guess we must not echo as if it were a real account).
export async function routeRecoveryAlert(
  env: Env,
  scheduler: DurableObjectStub,
  event: "recovery-code-used" | "recovery-code-abuse",
  email: string | null,
): Promise<void> {
  const at = nowStamp();
  const severity: Severity = event === "recovery-code-abuse" ? "critical" : "warning";
  const detail =
    event === "recovery-code-used"
      ? `Recovery code used for admin sign-in${email ? ` by ${email}` : ""}; prompt a fresh passkey enrolment.`
      : "Repeated or rate-limited recovery-code attempts detected; a high-value admin credential may be under attack.";
  const emission: NotifyEmission = { event, severity, downpipeId: null, downpipeName: null, detail, at };
  // THE CLASS IS THE EVENT: a single class covering both events would coalesce them. A recovery code that
  // WORKED means somebody is signed in as an admin right now; rate-limited attempts mean somebody is being
  // kept OUT. They are opposite facts with different notify rules (the customer's rules key on the event, so
  // the "wire a rule" remedy differs), and one counter summing them would put both in one row. A single name
  // would also assert a fact neither event establishes on its own: a lawful owner break-glass with no
  // channel wired must not be filed as "recovery-abuse".
  await routeEmission(env, scheduler, emission, event === "recovery-code-used" ? "recovery-code-used" : "recovery-code-abuse", "recovery-code alert");
}


// RECOVERY_OUTER_ALERT_KEY is the rate-check bucket that bounds the outer-limit abuse alert to ONE per
// window across every source (the DO's fixed window is 60 seconds). Its own key namespace: it shares nothing
// with the per-IP "ip:" bucket, so sign-in traffic cannot spend it and it is not counted as a sign-in 429.
const RECOVERY_OUTER_ALERT_KEY = "recovery-outer-alert";

// routeRecoveryOuterLimitAlert raises recovery-code-abuse for a recovery-code request the OUTER per-IP sign-in
// limiter refused (over its cap, or failing closed). That request never reaches the DO, so the DO's own abuse
// signal cannot fire for it. The alert is bounded to one per window across every source. When the bound itself
// cannot be read (the scheduler DO is unreachable, or answers without a boolean verdict), the alert is bounded
// by a per-isolate in-memory latch instead, at most one per window per isolate. The alert is then attempted
// through the normal notify path: it is delivered when the scheduler can still resolve notification channels,
// and counted as an emission failure when it cannot. Never throws.
const RECOVERY_OUTAGE_ALERT_WINDOW_MS = 60_000;
let recoveryOutageAlertLastAt = Number.NEGATIVE_INFINITY;

// admitOutageAlert is the per-isolate latch: true for the first call in each window. Both unreadable-bound
// branches (a throw and an answer with no verdict) go through it, and each counts one emission failure per
// ADMITTED alert only, so a flood of refused requests does not inflate the counter.
function admitOutageAlert(): boolean {
  const t = Date.now();
  if (t - recoveryOutageAlertLastAt < RECOVERY_OUTAGE_ALERT_WINDOW_MS) return false;
  recoveryOutageAlertLastAt = t;
  return true;
}

export async function routeRecoveryOuterLimitAlert(env: Env, scheduler: DurableObjectStub): Promise<void> {
  let allowed = false;
  let boundReadable = true;
  // counterWrite: the latch admitted an alert the bound could not vouch for, so one emission failure is counted. The
  // write starts at once and is awaited AFTER the alert, so the fallback email never waits on it.
  let counterWrite: Promise<void> | null = null;
  try {
    const verdict = await boundedCall(async (signal) => {
      const resp = await scheduler.fetch(doURL("/rate-check"), {
        method: "POST",
        body: JSON.stringify({ key: RECOVERY_OUTER_ALERT_KEY, max: 1 }),
        headers: { "content-type": "application/json" },
        signal,
      });
      return (await resp.json()) as { allowed?: unknown };
    });
    if (typeof verdict.allowed === "boolean") allowed = verdict.allowed;
    else boundReadable = false;
  } catch (e) {
    log("error", `recovery-code outer-limit alert bound unreadable, using the in-memory latch (non-critical): ${(e as Error).message}`);
    boundReadable = false;
    if (admitOutageAlert()) {
      allowed = true;
      counterWrite = noteEmissionFailure(scheduler, "recovery-code-abuse", "resolve");
    }
  }
  if (!boundReadable && !allowed && admitOutageAlert()) {
    allowed = true;
    counterWrite = noteEmissionFailure(scheduler, "recovery-code-abuse", "resolve");
  }
  if (allowed) await routeRecoveryAlert(env, scheduler, "recovery-code-abuse", null);
  if (counterWrite !== null) await counterWrite;
}


// routeSignInContextAlert fires the unusual-location notify (sign-in-new-context, V6.3.5): a
// successful sign-in's coarse network context was materially NEW for that operator (the DO's opt-in,
// bounded, no-raw-IP check decided; the router only delivers). Same two-phase path + FAIL-OPEN discipline
// as the recovery-code alert, fired AFTER the sign-in response is already determined so a notify hiccup
// can never affect a sign-in. The detail is DELIBERATELY generic: per the event's redaction contract it
// carries NO IP, prefix, email, subject or location, only the "was this you?" prompt and where to act.
export async function routeSignInContextAlert(env: Env, scheduler: DurableObjectStub): Promise<void> {
  const at = nowStamp();
  const emission: NotifyEmission = {
    event: "sign-in-new-context",
    severity: "warning",
    downpipeId: null,
    downpipeName: null,
    detail: "A successful sign-in came from a network not seen recently for that operator. If this was not you, sign out other sessions under Access and security and review passkeys and IdP access.",
    at,
  };
  await routeEmission(env, scheduler, emission, "sign-in-context", "sign-in-context alert");
}

// routeAuthChangeAlert fires a real-time notification on an AUTHENTICATION-AFFECTING change - a role
// grant/revoke (offboarding), and any other "your access changed" signal a user needs to spot an unexpected
// or takeover change (ASVS V6.3.7). The change itself is already committed + AUDITED in the DO; the audit is
// the tamper-evident record, but a NOTIFICATION is what reaches a human promptly. It routes through the SAME
// two-phase notify path the recovery-code + dual-control-disarm alerts use, and is fully FAIL-OPEN (an
// alerting hiccup never affects the operation). The detail is redaction-safe: it names WHO made the change
// and WHAT class of change, never a secret, key, credential value or fingerprint. The event MUST be one the
// DO's isNotifyEventLocal admits (e.g. "role-change"); resolve returns no channels for an unknown one.
export async function routeAuthChangeAlert(env: Env, scheduler: DurableObjectStub, event: NotifyEvent, cls: AlertClass, detail: string): Promise<void> {
  try {
    const at = nowStamp();
    const emission: NotifyEmission = { event, severity: severityOf(event), downpipeId: null, downpipeName: null, detail, at };
    await routeEmission(env, scheduler, emission, cls, "auth-change alert");
  } catch (e) {
    log("error", `auth-change alert failed (non-critical): ${(e as Error).message}`);
  }
}

// doRefusedTheChange answers the question `resp.ok` CANNOT: did the durable object itself refuse this change?
// It belongs beside routeAuthChangeAlert because it is the test that decides whether that alert has anything
// to announce, and because a router spoke that guards an alert on a DO response needs it before it needs
// anything else in this file.
//
// A ROUTE THAT ROUTES ITS REFUSALS THROUGH THE BODY CANNOT READ THEM OFF THE STATUS. The four IdP
// connection-management DO methods (scheduler-do-idp.ts idpConnCreate, idpConnDelete, idpConnSetEnabled,
// idpConnSamlCertUpdate) return { ok:false, reason } on a refusal, and ownerActionJson (scheduler-do.ts:775)
// wraps that in a plain 200 -- so `resp.ok` is TRUE for a change that was refused and wrote nothing anywhere.
// Guarding the alert on the transport result therefore raised "an IdP connection add was requested (changes
// who can sign in)" for an add the DO had just rejected. That invites an operator to investigate a change that
// never happened, and worse, it makes an alert stream firing on refusals indistinguishable from one firing on
// successes, on the surface that decides who can sign in. The four sibling alert sites that read a DO body
// already state this rule in place -- router-rbac.ts:144 ("a no-op delete of an absent member returns
// { deleted:false } and is not a change worth alerting on") and router-account-session.ts:116 and :152 ("a
// revoke that found nothing ... is not a credential change and must not raise one") -- and routeAuthChangeAlert
// above opens "The change itself is already committed + AUDITED in the DO". The destination sites in
// router-destinations.ts are exempt for a real reason rather than by oversight: removeDest and setDefaultDest
// THROW on refusal ("no such destination"), which the DO's catch maps to a 400, so `resp.ok` is already false.
//
// IT IS A REFUSAL TEST AND NOT A SUCCESS TEST, and that is the whole of the difference. A dual-control-armed
// engine answers 202 { ownerActionQueued, id, actionHash, status } with NO `ok` field at all: the change has
// not run, it is waiting for a second owner, and that alert MUST survive. It is the ONLY alert such a change
// ever gets, because the approve path (router.ts) alerts only for the policy off switches in DISARM_POLICY_BY_KIND
// -- so a guard written as `body.ok === true` would silently delete the notification that a second owner
// has an IdP change waiting. "was requested" is the true word for a queued change, which is why the wording at
// those sites is left exactly as it was; only the condition moved.
//
// FAIL-OPEN: an unreadable or non-JSON body keeps the alert rather than losing it. The peek is on a CLONE, so
// the caller's own Response is returned untouched and unread.
export async function doRefusedTheChange(resp: Response): Promise<boolean> {
  try {
    return ((await resp.clone().json()) as { ok?: unknown }).ok === false;
  } catch {
    return false;
  }
}

// doDeletedNothing is the SECOND question a delete's response has to answer, and it is not the one above.
// A REFUSAL AND A NO-OP ARE DIFFERENT ANSWERS AND ONLY ONE OF THEM IS AN `ok:false`. A delete of a
// valid-shaped but ABSENT connection passes every gate and every validator, so scheduler-do-idp.ts
// idpConnDelete rightly answers `ok:true` -- and it removed nothing, it wrote no audit row (the append is
// guarded on the same `existed`), and it is therefore not a change worth announcing. doRefusedTheChange
// cannot see that state, because there is no refusal to see: the router was not ignoring a verdict, the DO
// was not reporting one. So the repair is a FIELD on the DO's response (`deleted`) and this is the test that
// reads it, which is why the two helpers sit side by side rather than being folded into one -- they answer
// "was it refused?" and "did it change anything?", and a caller that conflates them loses one of the two.
//
// IT IS A NO-OP TEST AND NOT A SUCCESS TEST, for exactly the reason stated above: only an EXPLICIT
// `deleted:false` suppresses. A 202 `{ ownerActionQueued }` under dual control carries no `deleted` field at
// all, and its propose-time alert is the ONLY alert that change will ever get, so a test written as
// `deleted === true` would silently delete the notification that a second owner has an IdP removal waiting.
// Every body that does not say "I deleted nothing" keeps its alert.
//
// The spelling is the house's, not a new one: router-rbac.ts:144 reads `{ deleted:true }` off the roles
// delete for this same question ("a no-op delete of an absent member returns { deleted:false } and is not a
// change worth alerting on"), and router-account-session.ts:116 reads the identical field off the passkey
// credential revoke. FAIL-OPEN and CLONE-based like its sibling above: an unreadable body keeps the alert,
// and the caller's own Response is returned untouched and unread.
export async function doDeletedNothing(resp: Response): Promise<boolean> {
  try {
    return ((await resp.clone().json()) as { deleted?: unknown }).deleted === false;
  } catch {
    return false;
  }
}

// routeDualControlDisarmAlert fires the real-time DISARM ALERT when the dual-control off switch is turned OFF
// (requireConfigApproval true -> false). A disarm drops the second-owner-approval guarantee over every
// high-blast-radius config + owner operation, so a human must know PROMPTLY (whether the disarm was an
// immediate owner toggle, a break-glass escape, or a second-owner-approved disarm). It routes through the SAME
// two-phase notify path the recovery-code + posture alerts use (resolve the channels in the DO, deliver via
// the channel adapters here where env lives, post the redaction-safe outcomes back for history). It is fully
// FAIL-OPEN: deliverEmission never throws and the whole thing is wrapped, so an alerting hiccup never affects
// the disarm response (the disarm itself already succeeded + was audited in the DO). The detail is
// redaction-safe: it names WHO disarmed it (the actor email, the same class as a role-change notification) and
// the path (break-glass vs an approved second-owner disarm vs a direct owner toggle); never a secret.
//
// The two sibling approval policies (restore approval, update approval for every release) raise the same
// event with a detail that names the policy. They are second-person controls too, so a rule that routes
// dual-control-disabled to a security team should see them without a new event name.
export type DisarmedPolicy = "config-approval" | "restore-approval" | "update-approval";
// DISARM_POLICY_BY_KIND maps each off-switch owner-action kind to the policy its approve disarms.
export const DISARM_POLICY_BY_KIND: ReadonlyMap<string, DisarmedPolicy> = new Map<string, DisarmedPolicy>([
  ["dual-control-disable", "config-approval"],
  ["restore-approval-disable", "restore-approval"],
  ["update-approval-disable", "update-approval"],
]);
function disarmDetail(policy: DisarmedPolicy, via: string, actorEmail: string | null): string {
  const how = `(${via})${actorEmail ? ` by ${actorEmail}` : ""}`;
  switch (policy) {
    case "restore-approval":
      return `Restore approval was turned OFF ${how}; a restore apply no longer requires a second approver until it is turned back on.`;
    case "update-approval":
      return `Update approval for every release was turned OFF ${how}; the vendor-declared risk class again decides which engine updates require a second owner's approval.`;
    default:
      return `Dual control was turned OFF ${how}; high-blast-radius config and owner operations no longer require a second owner's approval until it is turned back on.`;
  }
}
export async function routeDualControlDisarmAlert(env: Env, scheduler: DurableObjectStub, actorEmail: string | null, via: string, policy: DisarmedPolicy = "config-approval"): Promise<void> {
  try {
    const at = nowStamp();
    const detail = disarmDetail(policy, via, actorEmail);
    const emission: NotifyEmission = { event: "dual-control-disabled", severity: severityOf("dual-control-disabled"), downpipeId: null, downpipeName: null, detail, at };
    await routeEmission(env, scheduler, emission, "dual-control-disarm", "dual-control disarm alert");
  } catch (e) {
    log("error", `dual-control disarm alert skipped (non-critical): ${(e as Error).message}`);
  }
}

// routeRetentionArmedAloneAlert raises retention-armed-alone (warning) when a downpipe edit that lets the
// scheduled retention prune delete more applied with no second approver. The DO says so with
// RETENTION_ARMED_ALONE_HEADER; the DO also writes the retention-armed-alone audit row. The pass then deletes
// on its next tick with no second person's approval, so a human must hear of it. Fail-open, like the disarm
// alert: the edit has already applied. The detail names who and how many, never a config value.
export async function routeRetentionArmedAloneAlert(env: Env, scheduler: DurableObjectStub, actorEmail: string | null, downpipeId: string | null, count: number): Promise<void> {
  try {
    const who = actorEmail ? `by ${actorEmail}` : "by the break-glass admin token";
    const what = downpipeId !== null ? `downpipe ${downpipeId}` : `${count} downpipe${count === 1 ? "" : "s"}`;
    const detail = `Scheduled retention pruning was armed or widened on ${what} ${who}, with no second approver. The next retention pass deletes runs without a second person's approval.`;
    const emission: NotifyEmission = { event: "retention-armed-alone", severity: severityOf("retention-armed-alone"), downpipeId, downpipeName: null, detail, at: nowStamp() };
    await routeEmission(env, scheduler, emission, "dual-control-disarm", "retention armed-alone alert");
  } catch (e) {
    // The edit has already applied, so the alert fails open. The pack records the skipped alert.
    noteSiteFault("notify.retention-armed-alone-alert", e);
    log("error", `retention armed-alone alert skipped (non-critical): ${(e as Error).message}`);
  }
}


// RECOVERY_ENROL_SUBJECT is the fixed subject line of the notice an Owner receives when a member enrols a passkey
// from a recovery-code session. It names no person.
export const RECOVERY_ENROL_SUBJECT = "A passkey was enrolled from a recovery-code session on your Downpipes backups";

// sendRecoveryEnrolNotice emails ONE Owner that a member enrolled a passkey from a session signed in with a recovery
// code. It uses the same gates as the role-invite email (the EMAIL binding plus INVITE_EMAIL_FROM, both addresses
// custom-domain). A skipped send is a short reason; a send the binding rejects throws, and the caller records it.
export async function sendRecoveryEnrolNotice(env: Env, ownerEmail: string, enrolledEmail: string): Promise<{ sent: boolean; reason?: string }> {
  const binding = env.EMAIL;
  if (!binding || typeof binding.send !== "function") return { sent: false, reason: "invite-not-configured" };
  const fromRaw = env.INVITE_EMAIL_FROM;
  if (typeof fromRaw !== "string" || fromRaw.trim().length === 0) return { sent: false, reason: "invite-from-not-configured" };
  const fromV = isCustomDomainAddress(fromRaw);
  if (!fromV.ok) return { sent: false, reason: "invite-from-invalid" };
  const toV = isCustomDomainAddress(ownerEmail);
  if (!toV.ok) return { sent: false, reason: "invite-recipient-invalid" };
  const sentence = `${enrolledEmail} signed in with a recovery code and enrolled a new passkey. The passkey stays in place after the code is spent.`;
  const advice = "If you do not expect this, review the passkeys for that member under Access and security.";
  const html = renderEngineEmailHtml({ subject: RECOVERY_ENROL_SUBJECT, heading: "A passkey was enrolled from a recovery-code session", paragraphs: [sentence, advice] });
  await binding.send({ to: toV.address, from: fromV.address, subject: RECOVERY_ENROL_SUBJECT, text: `${sentence} ${advice}`, html });
  return { sent: true };
}

// RecoveryNotice is what the Owner email did, in closed words and counts. It is written to the audit chain, put in the
// alert text and projected into the support pack, so a skipped or failed email is as visible as a sent one. It never
// holds an address.
export type RecoveryNotice = { state: "sent" | "partial" | "skipped" | "failed"; reason?: string; owners: number; sent: number; skipped: number; failed: number };

// The closed reasons a notice can carry, mapped from the send gates' own skip reasons.
export const RECOVERY_NOTICE_REASONS = ["mail-not-configured", "mail-sender-invalid", "recipient-address-unusable", "no-other-owner", "send-rejected", "roster-unreadable"] as const;
const NOTICE_SKIP_REASON: Readonly<Record<string, string>> = {
  "invite-not-configured": "mail-not-configured",
  "invite-from-not-configured": "mail-not-configured",
  "invite-from-invalid": "mail-sender-invalid",
  "invite-recipient-invalid": "recipient-address-unusable",
};

// noticeOtherOwners emails every bound, unexpired, built-in Owner except the enrolling member and returns what
// happened. It is fail-open: the enrolment is already committed, so a roster read or a send that fails only costs the
// notice, the failure is counted as a closed auth signal, and the outcome says so.
async function noticeOtherOwners(env: Env, scheduler: DurableObjectStub, enrolledEmail: string): Promise<RecoveryNotice> {
  const out: RecoveryNotice = { state: "skipped", owners: 0, sent: 0, skipped: 0, failed: 0 };
  let skipReason: string | undefined;
  try {
    const resp = await scheduler.fetch(doURL("/roles"), { method: "GET" });
    const roster = (await resp.json()) as Array<{ subject?: unknown; email?: unknown; role?: unknown; expiresAt?: unknown; customRole?: unknown }>;
    if (!Array.isArray(roster)) throw new Error("roster is not a list");
    const now = Date.now();
    const seen = new Set<string>();
    for (const r of roster) {
      if (r.role !== "owner" || r.customRole !== undefined || typeof r.subject !== "string" || r.subject === "" || typeof r.email !== "string" || r.email === "") continue;
      if (typeof r.expiresAt === "string" && !(Date.parse(r.expiresAt) > now)) continue;
      const to = canonicalEmail(r.email);
      if (to === null || to === canonicalEmail(enrolledEmail) || seen.has(to)) continue;
      seen.add(to);
      out.owners++;
      try {
        const res = await sendRecoveryEnrolNotice(env, to, enrolledEmail);
        if (res.sent) out.sent++;
        else {
          out.skipped++;
          skipReason ??= NOTICE_SKIP_REASON[res.reason ?? ""] ?? "mail-not-configured";
        }
      } catch (e) {
        out.failed++;
        log("error", `recovery-enrolment owner notice send failed (non-critical): ${(e as Error).message}`);
        await recordAuthSignalEdge(scheduler, "recovery-enrol-notice-failed");
      }
    }
  } catch (e) {
    log("error", `recovery-enrolment owner notice skipped (non-critical): ${(e as Error).message}`);
    await recordAuthSignalEdge(scheduler, "recovery-enrol-notice-failed");
    return { state: "failed", reason: "roster-unreadable", owners: 0, sent: 0, skipped: 0, failed: 0 };
  }
  if (out.owners === 0) return { ...out, state: "skipped", reason: "no-other-owner" };
  if (out.sent === out.owners) return { ...out, state: "sent" };
  if (out.sent > 0) return { ...out, state: "partial" };
  if (out.failed > 0) return { ...out, state: "failed", reason: "send-rejected" };
  return { ...out, state: "skipped", ...(skipReason !== undefined ? { reason: skipReason } : {}) };
}

// noticeSentence is the plain sentence the alert adds about the Owner email.
function noticeSentence(n: RecoveryNotice): string {
  if (n.state === "sent") return "The other Owners were emailed.";
  if (n.state === "partial") return `Emailed ${n.sent} of ${n.owners} other Owners; the rest could not be emailed.`;
  switch (n.reason) {
    case "mail-not-configured": return "Other Owners were not emailed: invite email is not configured.";
    case "mail-sender-invalid": return "Other Owners were not emailed: the invite email sender address is not valid.";
    case "recipient-address-unusable": return "Other Owners were not emailed: their addresses cannot receive engine email.";
    case "no-other-owner": return "There is no other Owner to email.";
    case "roster-unreadable": return "Other Owners were not emailed: the Owner list could not be read.";
    default: return "Other Owners were not emailed: the email send failed.";
  }
}

// routeCredentialEnrolAlert raises the credential-change alert for a passkey a member added to their own account. A
// self-add from a recovery-code session says so in the alert, because the single-use code is spent and the passkey it
// enrolled is not. It also emails the other Owners, writes the result to the audit chain as a follow-up row, and states
// the result in the alert, so a notice that was skipped or failed is never silent. The DO's own reading of the session
// decides `recovered`.
export async function routeCredentialEnrolAlert(env: Env, scheduler: DurableObjectStub, email: string, recovered: boolean, sourceIp: string | null = null, roleHint: unknown = undefined): Promise<void> {
  if (!recovered) {
    await routeAuthChangeAlert(env, scheduler, "auth-credential-change", "credential-change", `A new passkey credential was enrolled for ${email}.`);
    return;
  }
  const notice = await noticeOtherOwners(env, scheduler, email);
  try {
    const role: Role = isRole(roleHint) ? roleHint : "viewer";
    const caller: Caller = { method: "passkey", email, subject: passkeySubject(email), role, groups: [], sourceIp };
    await recordAudit(scheduler, caller, sourceIp, "passkey-recovery-enrol-notice", noticeAuditOutcome(notice), { kind: "role", email, role, notice });
  } catch (e) {
    log("error", `recovery-enrolment notice audit row skipped (non-critical): ${(e as Error).message}`);
    await recordAuthSignalEdge(scheduler, "recovery-enrol-notice-failed");
  }
  await routeAuthChangeAlert(env, scheduler, "auth-credential-change", "credential-change", `A new passkey was enrolled for ${email} from a session signed in with a recovery code. If ${email} did not do this, remove the passkey under Access and security. ${noticeSentence(notice)}`);
}

// noticeAuditOutcome is the audit outcome of a notice row. A sent notice, and an estate with no other Owner to email,
// are success: nothing went wrong. Every other state is failed, so a reader looks for the cause.
export function noticeAuditOutcome(n: RecoveryNotice): "success" | "failed" {
  return n.state === "sent" || (n.state === "skipped" && n.reason === "no-other-owner") ? "success" : "failed";
}
