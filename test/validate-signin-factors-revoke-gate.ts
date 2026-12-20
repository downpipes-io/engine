// POST /admin/signin-factors/revoke must obey Require Approver.
//
// With Require Approver on, destroying a member's passkeys, recovery codes and pending invites (and ending their
// sessions) is an irreversible, access-affecting write. It must wait for a second approver like a role removal
// does, and must not take effect until one approves. This validator drives the real SchedulerDO (on MockStorage)
// through the real handleAdmin router, with real passkeys, step-up and CSRF, and asserts the SAFE outcome, so it is
// red while the revoke runs on the proposer alone and green once it is queued.
//
//   Part 1  control: Require Approver off, the revoke applies inline (unchanged).
//   Part 2  Require Approver on, non-Owner target: queued (202), nothing removed, the proposer cannot approve it,
//           a second approver can, and it applies once (a replay is refused).
//   Part 3  Require Approver on, Owner target: still refused at once, nothing queued, nothing removed.
//   Part 4  a rejected request leaves the factors in place and cannot be approved afterwards.
//   Part 5  a request whose base moved (a config change was approved meanwhile) is superseded, not applied.
//   Part 6  the target of the revoke may approve their own revocation, and the revoke of one's own factors is
//           refused even through the queue.
//   Part 7  Require Approver on: deleting ANOTHER member's passkey is queued (202), removes nothing, cannot be
//           self-approved, and applies once a second approver approves.
//   Part 8  Require Approver on: a member deleting their OWN passkey is not queued.
//   Part 9  Require Approver off: another member's passkey delete applies at once, unchanged.
//   Part 10 the bare token: cannot propose or approve while the gate is on, can switch it off, and then deletes.
//   Part 11 /sessions/terminate-user stays immediate with the gate on.
//   Part 12 the credential-change alert on an approved revoke or delete fires when something was removed and does
//           not fire when the apply found nothing to remove.
//   Part 13 /sessions/terminate-user with the gate on writes an audit row and raises the credential-change alert.
//   Part 14 a pending sign-in factor revoke is superseded when the member's factors change.
//   Part 15 another Owner's passkey delete needs an Owner approver.
//   Part 16 with a single Owner that delete is refused and names the break-glass route.
//   Part 17 /sessions/terminate-all with the gate on is audited and raises the credential-change alert.
//   Part 18 an enrolment or an invite supersedes a pending sign-in factor revoke.
//   Part 19 with one Owner left at approval, the refusal names the break-glass route.

import { APPROVAL_MIN_DWELL_MS } from "../src/admin/approvals.ts";
import { CHANGE_PREFIX } from "../src/admin/change-control.ts";
import { ADMIN_COUNTERS_KEY } from "../src/admin/diag-records.ts";
import { handleAdmin } from "../src/admin/router.ts";
import { CSRF_COOKIE_NAME } from "../src/admin/session.ts";
import type { Env } from "../src/env.d.ts";
import { PASSKEY_CRED_PREFIX } from "../src/sched/scheduler-do-keys.ts";
import { verdictReached } from "./lib/verdict-guard.ts";
import { ageRecord } from "./testutil.ts";
import {
  ADMIN_TOKEN,
  type Authenticator,
  buildAttestation,
  challengeFor,
  challengeIdFor,
  enrolBootstrapOwner,
  extractSessionCookie,
  grantRoleViaToken,
  loginBegin,
  loginFinish,
  type MockStorage,
  makeAuthenticator,
  makeScheduler,
  ORIGIN,
  registerBegin,
  registerFinish,
  signAssertion,
} from "./validate-passkey-harness.ts";

const OWNER_A = "alice@acme.example";
const OWNER_B = "bob@acme.example";
const TARGET = "carol@acme.example";
const CSRF_VALUE = "csrf-b361-value";

// No live network: any fetch is a test fault.
globalThis.fetch = (async (input: RequestInfo | URL): Promise<Response> => {
  const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
  throw new Error(`unexpected network fetch in test: ${url}`);
}) as typeof fetch;

let failures = 0;
function check(label: string, cond: boolean): void {
  console.log(cond ? `  ok   ${label}` : `  FAIL ${label}`);
  if (!cond) failures++;
}

type Reply = { status: number; body: Record<string, unknown> };

async function admin(env: Env, method: string, path: string, cookie: string, body?: unknown, stepUp?: string): Promise<Reply> {
  const headers: Record<string, string> = {
    "content-type": "application/json",
    cookie: `${cookie}; ${CSRF_COOKIE_NAME}=${CSRF_VALUE}`,
    "x-downpipes-csrf": CSRF_VALUE,
    origin: ORIGIN,
    "CF-Connecting-IP": "198.51.100.23",
  };
  if (stepUp !== undefined) headers["x-downpipes-stepup"] = stepUp;
  const init: RequestInit = body === undefined ? { method, headers } : { method, headers, body: JSON.stringify(body) };
  const resp = await handleAdmin(new Request(`https://engine.example/admin${path}`, init), env);
  const text = await resp.text();
  let parsed: Record<string, unknown> = {};
  try {
    const v = JSON.parse(text) as unknown;
    if (v !== null && typeof v === "object") parsed = v as Record<string, unknown>;
  } catch {
    parsed = { text };
  }
  return { status: resp.status, body: parsed };
}

async function signIn(env: Env, key: Authenticator, email: string): Promise<string> {
  const begin = await loginBegin(env, email);
  const assertion = await signAssertion(key, challengeFor(begin));
  key.signCount++;
  const finish = await loginFinish(env, challengeIdFor(begin), assertion);
  const cookie = extractSessionCookie(finish.setCookie);
  if (finish.status !== 200 || cookie === null) throw new Error(`sign-in failed for ${email}: ${finish.status}`);
  return cookie;
}

async function freshStepUp(env: Env, key: Authenticator, cookie: string): Promise<string> {
  const begin = await admin(env, "POST", "/stepup/begin", cookie, {});
  const pk = begin.body.publicKey as { challenge?: string } | undefined;
  if (begin.status !== 200 || typeof pk?.challenge !== "string") throw new Error(`step-up begin failed: ${begin.status}`);
  const assertion = await signAssertion(key, pk.challenge);
  key.signCount++;
  const finish = await admin(env, "POST", "/stepup/finish", cookie, { challengeId: begin.body.challengeId, credential: assertion });
  if (finish.status !== 200 || typeof finish.body.stepUpToken !== "string") throw new Error(`step-up finish failed: ${finish.status}`);
  return finish.body.stepUpToken;
}

async function enrolByInvite(env: Env, key: Authenticator, email: string, inviteToken: string): Promise<number> {
  const begin = await registerBegin(env, email, { inviteToken, origin: ORIGIN });
  if (begin.status !== 200) return begin.status;
  const att = await buildAttestation(key, challengeFor(begin));
  return (await registerFinish(env, email, att, { inviteToken, origin: ORIGIN })).status;
}

type Estate = {
  env: Env;
  storage: MockStorage;
  keyA: Authenticator;
  keyB: Authenticator;
  keyC: Authenticator;
  cookieA: string;
  cookieB: string;
  cookieC: string;
};

// estate stands up two Owners and one operator (the revoke target), each on their own passkey. Require Approver
// is armed by Owner A when `gateOn` is set; arming is immediate, and the two-Owner floor is met.
async function estate(gateOn: boolean): Promise<Estate> {
  const { env, storage } = makeScheduler();
  const keyA = await makeAuthenticator("ES256");
  const keyB = await makeAuthenticator("ES256");
  const keyC = await makeAuthenticator("ES256");
  if ((await enrolBootstrapOwner(env, keyA, OWNER_A)).status !== 200) throw new Error("bootstrap of Owner A failed");
  const inviteB = await grantRoleViaToken(env, OWNER_B, "owner");
  if ((await enrolByInvite(env, keyB, OWNER_B, inviteB)) !== 200) throw new Error("enrolment of Owner B failed");
  const inviteC = await grantRoleViaToken(env, TARGET, "operator");
  if ((await enrolByInvite(env, keyC, TARGET, inviteC)) !== 200) throw new Error("enrolment of the target failed");
  const cookieA = await signIn(env, keyA, OWNER_A);
  const cookieB = await signIn(env, keyB, OWNER_B);
  const cookieC = await signIn(env, keyC, TARGET);
  if (gateOn) {
    const arm = await admin(env, "POST", "/config/approval-policy", cookieA, { requireConfigApproval: true }, await freshStepUp(env, keyA, cookieA));
    if (arm.status !== 200) throw new Error(`arming Require Approver failed: ${arm.status}`);
  }
  return { env, storage, keyA, keyB, keyC, cookieA, cookieB, cookieC };
}

function credentialCount(e: Estate): number {
  return e.storage.rawKeys(PASSKEY_CRED_PREFIX).length;
}

function pendingChanges(e: Estate): Array<Record<string, unknown>> {
  return e.storage.rawKeys(CHANGE_PREFIX).map((k) => e.storage.rawGet<Record<string, unknown>>(k) ?? {});
}

async function revoke(e: Estate, cookie: string, key: Authenticator, email: string): Promise<Reply> {
  return admin(e.env, "POST", "/signin-factors/revoke", cookie, { email }, await freshStepUp(e.env, key, cookie));
}

async function targetStillSignedIn(e: Estate): Promise<boolean> {
  return (await admin(e.env, "GET", "/whoami", e.cookieC)).status === 200;
}

async function approve(e: Estate, id: string, cookie: string, key: Authenticator): Promise<Reply> {
  return admin(e.env, "POST", `/config/changes/${id}/approve`, cookie, {}, await freshStepUp(e.env, key, cookie));
}

// ---------------------------------------------------------------------------------------------------------
console.log("\nPart 1: Require Approver off, the revoke applies inline (unchanged)");
{
  const e = await estate(false);
  const before = credentialCount(e);
  check("the target holds a credential and a live session before", before === 3 && (await targetStillSignedIn(e)));
  const r = await revoke(e, e.cookieA, e.keyA, TARGET);
  check(`the revoke answers 200 with the result body [got ${r.status}]`, r.status === 200 && r.body.sessionsTerminated === true && r.body.queued === undefined);
  check("the target's credential is gone", credentialCount(e) === before - 1);
  check("the target's session is dead", !(await targetStillSignedIn(e)));
  check("no pending change was created", pendingChanges(e).length === 0);
}

// ---------------------------------------------------------------------------------------------------------
console.log("\nPart 2: Require Approver on, non-Owner target");
{
  const e = await estate(true);
  const before = credentialCount(e);
  const r = await revoke(e, e.cookieA, e.keyA, TARGET);
  const id = typeof r.body.id === "string" ? r.body.id : null;
  check(`the revoke is queued for a second approver (202, queued) [got ${r.status}]`, r.status === 202 && r.body.queued === true && id !== null && r.body.status === "pending");
  check("no credential was removed while it waits", credentialCount(e) === before);
  check("the target's session is still live while it waits", await targetStillSignedIn(e));
  const pend = pendingChanges(e);
  check("one pending change of kind signin-factors-revoke was recorded", pend.length === 1 && pend[0]?.kind === "signin-factors-revoke");
  const diff = (pend[0]?.diff ?? []) as Array<{ text?: string }>;
  check("the approver is shown what approving does, naming the member", diff.length === 1 && String(diff[0]?.text).includes(TARGET) && String(diff[0]?.text).includes("sign-in factor"));
  if (id !== null) {
    ageRecord(e.storage, `${CHANGE_PREFIX}${id}`, "proposedAt", APPROVAL_MIN_DWELL_MS + 1000);
    const self = await approve(e, id, e.cookieA, e.keyA);
    check(`the proposer cannot approve their own request [got ${self.status}]`, self.status === 400 && self.body.error === "cannot approve your own change");
    check("still nothing removed after the refused self-approval", credentialCount(e) === before && (await targetStillSignedIn(e)));
    const ok = await approve(e, id, e.cookieB, e.keyB);
    check(`a second Owner approves and it applies [got ${ok.status}]`, ok.status === 200 && ok.body.status === "applied" && ok.body.approvedBy === OWNER_B);
    check("the target's credential is now gone", credentialCount(e) === before - 1);
    check("the target's session is now dead", !(await targetStillSignedIn(e)));
    const again = await approve(e, id, e.cookieB, e.keyB);
    check(`approving the same request again is refused (single use) [got ${again.status}]`, again.status === 400);
  }
}

// ---------------------------------------------------------------------------------------------------------
console.log("\nPart 3: Require Approver on, Owner target and self target");
{
  const e = await estate(true);
  const before = credentialCount(e);
  const r = await revoke(e, e.cookieA, e.keyA, OWNER_B);
  check(`revoking another Owner's factors is refused at once (400) [got ${r.status}]`, r.status === 400 && /more than one Owner|Owner/.test(String(r.body.error)));
  check("nothing was queued for the Owner target", pendingChanges(e).length === 0);
  check("the Owner still holds their credential and can act", credentialCount(e) === before && (await admin(e.env, "GET", "/whoami", e.cookieB)).status === 200);
  const self = await revoke(e, e.cookieA, e.keyA, OWNER_A);
  check(`revoking your own factors is refused (400) [got ${self.status}]`, self.status === 400 && pendingChanges(e).length === 0);
}

// ---------------------------------------------------------------------------------------------------------
console.log("\nPart 4: a rejected request leaves the factors in place");
{
  const e = await estate(true);
  const before = credentialCount(e);
  const r = await revoke(e, e.cookieA, e.keyA, TARGET);
  const id = typeof r.body.id === "string" ? r.body.id : null;
  check(`queued (202) [got ${r.status}]`, r.status === 202 && id !== null);
  if (id !== null) {
    const rej = await admin(e.env, "POST", `/config/changes/${id}/reject`, e.cookieB, {});
    check(`a second Owner rejects it [got ${rej.status}]`, rej.status === 200);
    check("the factors and the session are untouched", credentialCount(e) === before && (await targetStillSignedIn(e)));
    ageRecord(e.storage, `${CHANGE_PREFIX}${id}`, "proposedAt", APPROVAL_MIN_DWELL_MS + 1000);
    const late = await approve(e, id, e.cookieB, e.keyB);
    check(`a rejected request cannot be approved afterwards [got ${late.status}]`, late.status === 400);
    check("still untouched after the late approval attempt", credentialCount(e) === before && (await targetStillSignedIn(e)));
  }
}

// ---------------------------------------------------------------------------------------------------------
console.log("\nPart 5: a request whose base moved is superseded and removes nothing");
{
  const e = await estate(true);
  const before = credentialCount(e);
  const r = await revoke(e, e.cookieA, e.keyA, TARGET);
  const revokeId = typeof r.body.id === "string" ? r.body.id : null;
  // Move the config head: queue and approve an unrelated role change.
  const other = await admin(e.env, "POST", "/roles", e.cookieA, { email: "dave@acme.example", role: "viewer" }, await freshStepUp(e.env, e.keyA, e.cookieA));
  const otherId = typeof other.body.id === "string" ? other.body.id : null;
  if (otherId !== null) {
    ageRecord(e.storage, `${CHANGE_PREFIX}${otherId}`, "proposedAt", APPROVAL_MIN_DWELL_MS + 1000);
    await approve(e, otherId, e.cookieB, e.keyB);
  }
  check("the unrelated change applied, so the config head moved", otherId !== null && pendingChanges(e).some((p) => p.id === otherId && p.status === "applied"));
  if (revokeId !== null) {
    ageRecord(e.storage, `${CHANGE_PREFIX}${revokeId}`, "proposedAt", APPROVAL_MIN_DWELL_MS + 1000);
    const late = await approve(e, revokeId, e.cookieB, e.keyB);
    check(`approving the stale revoke is refused as superseded [got ${late.status}]`, late.status === 400 && /superseded/.test(String(late.body.error)));
    check("the factors and the session are untouched", credentialCount(e) === before && (await targetStillSignedIn(e)));
  }
}

// ---------------------------------------------------------------------------------------------------------
console.log("\nPart 6: the target may approve their own revocation (Owner removal works the same way)");
{
  // Grant the target roles.write so they are an eligible approver, then have an Owner propose their revoke.
  const e = await estate(true);
  const promote = await admin(e.env, "POST", "/roles", e.cookieA, { email: TARGET, role: "access-admin" }, await freshStepUp(e.env, e.keyA, e.cookieA));
  const promoteId = typeof promote.body.id === "string" ? promote.body.id : null;
  if (promoteId !== null) {
    ageRecord(e.storage, `${CHANGE_PREFIX}${promoteId}`, "proposedAt", APPROVAL_MIN_DWELL_MS + 1000);
    await approve(e, promoteId, e.cookieB, e.keyB);
  }
  const before = credentialCount(e);
  const r = await revoke(e, e.cookieA, e.keyA, TARGET);
  const id = typeof r.body.id === "string" ? r.body.id : null;
  check(`queued (202) [got ${r.status}]`, r.status === 202 && id !== null);
  if (id !== null) {
    ageRecord(e.storage, `${CHANGE_PREFIX}${id}`, "proposedAt", APPROVAL_MIN_DWELL_MS + 1000);
    const own = await approve(e, id, e.cookieC, e.keyC);
    check(`the member whose factors go can approve it (200) [got ${own.status}]`, own.status === 200 && own.body.status === "applied");
    check("their credential is gone", credentialCount(e) === before - 1);
  }
}

// ---------------------------------------------------------------------------------------------------------
// Passkey delete helpers.
function credIdOf(e: Estate, email: string): string | null {
  for (const k of e.storage.rawKeys(PASSKEY_CRED_PREFIX)) {
    if (e.storage.rawGet<{ email?: string }>(k)?.email === email) return k.slice(PASSKEY_CRED_PREFIX.length);
  }
  return null;
}

async function deletePasskey(e: Estate, cookie: string, key: Authenticator, credentialId: string): Promise<Reply> {
  return admin(e.env, "POST", "/passkey/credentials/delete", cookie, { credentialId }, await freshStepUp(e.env, key, cookie));
}

async function asToken(env: Env, method: string, path: string, body?: unknown): Promise<Reply> {
  const headers: Record<string, string> = { "content-type": "application/json", authorization: `Bearer ${ADMIN_TOKEN}`, origin: ORIGIN, "CF-Connecting-IP": "198.51.100.24" };
  const init: RequestInit = body === undefined ? { method, headers } : { method, headers, body: JSON.stringify(body) };
  const resp = await handleAdmin(new Request(`https://engine.example/admin${path}`, init), env);
  const text = await resp.text();
  let parsed: Record<string, unknown> = {};
  try {
    const v = JSON.parse(text) as unknown;
    if (v !== null && typeof v === "object") parsed = v as Record<string, unknown>;
  } catch {
    parsed = { text };
  }
  return { status: resp.status, body: parsed };
}

// The credential-change alert resolves no channel in this bed, so each one that is raised bumps this counter.
const ALERT_COUNTER = "alert-emit-credential-change-no-channel";
async function alertCount(e: Estate): Promise<number> {
  await new Promise((r) => setTimeout(r, 60)); // the alert is sent in the background
  return e.storage.rawGet<Record<string, { count?: number }>>(ADMIN_COUNTERS_KEY)?.[ALERT_COUNTER]?.count ?? 0;
}

// ---------------------------------------------------------------------------------------------------------
console.log("\nPart 7: Require Approver on, another member's passkey delete is queued");
{
  const e = await estate(true);
  const before = credentialCount(e);
  const credId = credIdOf(e, TARGET);
  check("the target's credential id was found", credId !== null);
  if (credId !== null) {
    const r = await deletePasskey(e, e.cookieA, e.keyA, credId);
    const id = typeof r.body.id === "string" ? r.body.id : null;
    check(`the delete is queued for a second approver (202, queued) [got ${r.status}]`, r.status === 202 && r.body.queued === true && id !== null && r.body.status === "pending");
    check("no credential was removed while it waits", credentialCount(e) === before);
    check("the target's session is still live while it waits", await targetStillSignedIn(e));
    const pend = pendingChanges(e);
    check("one pending change of kind passkey-credential-delete was recorded", pend.length === 1 && pend[0]?.kind === "passkey-credential-delete");
    const diff = (pend[0]?.diff ?? []) as Array<{ text?: string }>;
    check("the approver is shown whose passkey goes", diff.length === 1 && String(diff[0]?.text).includes(TARGET) && String(diff[0]?.text).includes("passkey"));
    if (id !== null) {
      ageRecord(e.storage, `${CHANGE_PREFIX}${id}`, "proposedAt", APPROVAL_MIN_DWELL_MS + 1000);
      const self = await approve(e, id, e.cookieA, e.keyA);
      check(`the proposer cannot approve their own delete [got ${self.status}]`, self.status === 400 && self.body.error === "cannot approve your own change");
      check("still nothing removed after the refused self-approval", credentialCount(e) === before && (await targetStillSignedIn(e)));
      const ok = await approve(e, id, e.cookieB, e.keyB);
      check(`a second Owner approves and it applies [got ${ok.status}]`, ok.status === 200 && ok.body.status === "applied" && ok.body.approvedBy === OWNER_B);
      check("the target's credential is now gone", credentialCount(e) === before - 1 && credIdOf(e, TARGET) === null);
      check("the target's session is now dead", !(await targetStillSignedIn(e)));
      const again = await approve(e, id, e.cookieB, e.keyB);
      check(`approving the same delete again is refused (single use) [got ${again.status}]`, again.status === 400);
    }
  }
}

// ---------------------------------------------------------------------------------------------------------
console.log("\nPart 8: Require Approver on, a member deleting their OWN passkey is not queued");
{
  const e = await estate(true);
  const before = credentialCount(e);
  const credId = credIdOf(e, TARGET);
  if (credId !== null) {
    const r = await deletePasskey(e, e.cookieC, e.keyC, credId);
    check(`the own delete answers 200 with deleted:true [got ${r.status}]`, r.status === 200 && r.body.deleted === true && r.body.queued === undefined);
    check("the credential is gone at once", credentialCount(e) === before - 1);
    check("nothing was queued", pendingChanges(e).length === 0);
    const ghost = await deletePasskey(e, e.cookieA, e.keyA, "AAAAAAAAAAAAAAAAAAAAAA");
    check(`a delete of a credential that does not exist stays an idempotent no-op [got ${ghost.status}]`, ghost.status === 200 && ghost.body.deleted === false && pendingChanges(e).length === 0);
  } else check("the target's credential id was found", false);
}

// ---------------------------------------------------------------------------------------------------------
console.log("\nPart 9: Require Approver off, another member's passkey delete applies at once");
{
  const e = await estate(false);
  const before = credentialCount(e);
  const credId = credIdOf(e, TARGET);
  if (credId !== null) {
    const r = await deletePasskey(e, e.cookieA, e.keyA, credId);
    check(`the delete answers 200 with deleted:true [got ${r.status}]`, r.status === 200 && r.body.deleted === true && r.body.queued === undefined);
    check("the credential is gone and nothing was queued", credentialCount(e) === before - 1 && pendingChanges(e).length === 0);
    check("the target's session is dead", !(await targetStillSignedIn(e)));
  } else check("the target's credential id was found", false);
}

// ---------------------------------------------------------------------------------------------------------
console.log("\nPart 10: the bare token with Require Approver on");
{
  const e = await estate(true);
  const before = credentialCount(e);
  const credId = credIdOf(e, TARGET);
  if (credId !== null) {
    const r = await asToken(e.env, "POST", "/passkey/credentials/delete", { credentialId: credId });
    check(`the bare token cannot propose another member's passkey delete (400) [got ${r.status}]`, r.status === 400 && /attributable/.test(String(r.body.error)));
    check("nothing was queued and nothing removed", pendingChanges(e).length === 0 && credentialCount(e) === before);
    const rv = await asToken(e.env, "POST", "/signin-factors/revoke", { email: TARGET });
    check(`the bare token cannot propose a sign-in factor revoke (400) [got ${rv.status}]`, rv.status === 400 && pendingChanges(e).length === 0 && credentialCount(e) === before);
    const q = await deletePasskey(e, e.cookieA, e.keyA, credId);
    const id = typeof q.body.id === "string" ? q.body.id : null;
    if (id !== null) {
      ageRecord(e.storage, `${CHANGE_PREFIX}${id}`, "proposedAt", APPROVAL_MIN_DWELL_MS + 1000);
      const ap = await asToken(e.env, "POST", `/config/changes/${id}/approve`, {});
      check(`the bare token cannot approve a queued delete (refused) [got ${ap.status}]`, ap.status >= 400 && credentialCount(e) === before);
    } else check("the queued delete was created", false);
    const off = await asToken(e.env, "POST", "/config/approval-policy", { requireConfigApproval: false });
    check(`the bare token can switch Require Approver off [got ${off.status}]`, off.status === 200);
    const direct = await asToken(e.env, "POST", "/passkey/credentials/delete", { credentialId: credId });
    check(`with the gate off the bare token deletes at once [got ${direct.status}]`, direct.status === 200 && direct.body.deleted === true && credentialCount(e) === before - 1);
  } else check("the target's credential id was found", false);
}

// ---------------------------------------------------------------------------------------------------------
console.log("\nPart 11: /sessions/terminate-user stays immediate with Require Approver on");
{
  const e = await estate(true);
  check("the target holds a live session first", await targetStillSignedIn(e));
  const r = await admin(e.env, "POST", "/sessions/terminate-user", e.cookieA, { email: TARGET }, await freshStepUp(e.env, e.keyA, e.cookieA));
  check(`terminate-user answers 200, not 202 [got ${r.status}]`, r.status === 200 && r.body.queued === undefined);
  check("the target's session is dead at once", !(await targetStillSignedIn(e)));
  check("nothing was queued and no credential was removed", pendingChanges(e).length === 0 && credentialCount(e) === 3);
}

// ---------------------------------------------------------------------------------------------------------
console.log("\nPart 12: the credential-change alert follows what the approval removed");
{
  // A real sign-in factor revoke raises it.
  const e = await estate(true);
  const r = await revoke(e, e.cookieA, e.keyA, TARGET);
  const id = typeof r.body.id === "string" ? r.body.id : null;
  if (id !== null) {
    ageRecord(e.storage, `${CHANGE_PREFIX}${id}`, "proposedAt", APPROVAL_MIN_DWELL_MS + 1000);
    const base = await alertCount(e);
    const ok = await approve(e, id, e.cookieB, e.keyB);
    check(`the revoke applied [got ${ok.status}]`, ok.status === 200 && ok.body.status === "applied");
    check("an approved revoke that removed factors raises the alert", (await alertCount(e)) === base + 1);
  } else check("the revoke was queued", false);
  // A revoke of a member who holds no factors removes nothing and raises none.
  const e2 = await estate(true);
  const r2 = await revoke(e2, e2.cookieA, e2.keyA, "ghost@acme.example");
  const id2 = typeof r2.body.id === "string" ? r2.body.id : null;
  check(`a revoke of a member with no factors is queued [got ${r2.status}]`, r2.status === 202 && id2 !== null);
  if (id2 !== null) {
    ageRecord(e2.storage, `${CHANGE_PREFIX}${id2}`, "proposedAt", APPROVAL_MIN_DWELL_MS + 1000);
    const base = await alertCount(e2);
    const ok = await approve(e2, id2, e2.cookieB, e2.keyB);
    check(`the empty revoke applied [got ${ok.status}]`, ok.status === 200 && ok.body.status === "applied");
    check("an approved revoke that removed nothing raises no alert", (await alertCount(e2)) === base);
  }
  // A real passkey delete raises it; one whose credential is already gone does not.
  const e3 = await estate(true);
  const c3 = credIdOf(e3, TARGET);
  const q3 = c3 === null ? null : await deletePasskey(e3, e3.cookieA, e3.keyA, c3);
  const id3 = typeof q3?.body.id === "string" ? q3.body.id : null;
  if (id3 !== null) {
    ageRecord(e3.storage, `${CHANGE_PREFIX}${id3}`, "proposedAt", APPROVAL_MIN_DWELL_MS + 1000);
    const base = await alertCount(e3);
    const ok = await approve(e3, id3, e3.cookieB, e3.keyB);
    check(`the passkey delete applied [got ${ok.status}]`, ok.status === 200 && ok.body.status === "applied");
    check("an approved passkey delete that removed a credential raises the alert", (await alertCount(e3)) === base + 1);
  } else check("the passkey delete was queued", false);
  const e4 = await estate(true);
  const c4 = credIdOf(e4, TARGET);
  const q4 = c4 === null ? null : await deletePasskey(e4, e4.cookieA, e4.keyA, c4);
  const id4 = typeof q4?.body.id === "string" ? q4.body.id : null;
  if (id4 !== null && c4 !== null) {
    const own = await deletePasskey(e4, e4.cookieC, e4.keyC, c4);
    check(`the member deletes their own passkey while the request waits [got ${own.status}]`, own.status === 200 && own.body.deleted === true);
    ageRecord(e4.storage, `${CHANGE_PREFIX}${id4}`, "proposedAt", APPROVAL_MIN_DWELL_MS + 1000);
    const base = await alertCount(e4);
    const ok = await approve(e4, id4, e4.cookieB, e4.keyB);
    check(`the delete of an absent credential applied as a no-op [got ${ok.status}]`, ok.status === 200 && ok.body.status === "applied");
    check("an approved passkey delete that removed nothing raises no alert", (await alertCount(e4)) === base);
  } else check("the passkey delete was queued", false);
}

// ---------------------------------------------------------------------------------------------------------
console.log("\nPart 13: /sessions/terminate-user is the emergency path: with Require Approver on it is audited and raises the credential-change alert");
{
  const e = await estate(true);
  const base = await alertCount(e);
  const r = await admin(e.env, "POST", "/sessions/terminate-user", e.cookieA, { email: TARGET }, await freshStepUp(e.env, e.keyA, e.cookieA));
  check(`terminate-user answers 200 [got ${r.status}]`, r.status === 200 && r.body.ok === true);
  check("it raises the credential-change alert once", (await alertCount(e)) === base + 1);
  const audit = await admin(e.env, "GET", "/audit?limit=1000", e.cookieA);
  const events = (audit.body.events ?? []) as Array<{ action?: string; target?: { email?: string } }>;
  check("it writes a session-terminate audit row naming the member", events.some((ev) => ev.action === "session-terminate" && ev.target?.email === TARGET));
  // With the gate off the call is the ordinary one and raises nothing.
  const off = await estate(false);
  const offBase = await alertCount(off);
  const ro = await admin(off.env, "POST", "/sessions/terminate-user", off.cookieA, { email: TARGET }, await freshStepUp(off.env, off.keyA, off.cookieA));
  check(`with the gate off terminate-user answers 200 [got ${ro.status}]`, ro.status === 200);
  check("with the gate off it raises no alert", (await alertCount(off)) === offBase);
}

// ---------------------------------------------------------------------------------------------------------
console.log("\nPart 14: a pending sign-in factor revoke is superseded when the member's factors change");
{
  const e = await estate(true);
  const credId = credIdOf(e, TARGET);
  const r = await revoke(e, e.cookieA, e.keyA, TARGET);
  const id = typeof r.body.id === "string" ? r.body.id : null;
  check(`queued (202) [got ${r.status}]`, r.status === 202 && id !== null && credId !== null);
  if (id !== null && credId !== null) {
    const own = await deletePasskey(e, e.cookieC, e.keyC, credId);
    check(`the member removes their own passkey while the request waits [got ${own.status}]`, own.status === 200 && own.body.deleted === true);
    ageRecord(e.storage, `${CHANGE_PREFIX}${id}`, "proposedAt", APPROVAL_MIN_DWELL_MS + 1000);
    const late = await approve(e, id, e.cookieB, e.keyB);
    check(`approving after the factors changed is refused as superseded [got ${late.status}]`, late.status === 400 && /superseded/.test(String(late.body.error)));
    check("the record is marked superseded", pendingChanges(e).some((p) => p.id === id && p.status === "superseded"));
  }
}

// ---------------------------------------------------------------------------------------------------------
// Part 15 and 16 helpers. TARGET becomes an access-admin (it holds roles.write but is not an Owner).
async function promoteTargetToAccessAdmin(e: Estate): Promise<void> {
  const promote = await admin(e.env, "POST", "/roles", e.cookieA, { email: TARGET, role: "access-admin" }, await freshStepUp(e.env, e.keyA, e.cookieA));
  const promoteId = typeof promote.body.id === "string" ? promote.body.id : null;
  if (promoteId === null) throw new Error(`promoting the target failed: ${promote.status}`);
  ageRecord(e.storage, `${CHANGE_PREFIX}${promoteId}`, "proposedAt", APPROVAL_MIN_DWELL_MS + 1000);
  await approve(e, promoteId, e.cookieB, e.keyB);
}

console.log("\nPart 15: another Owner's passkey delete needs an Owner approver");
{
  const e = await estate(true);
  await promoteTargetToAccessAdmin(e);
  const ownerCred = credIdOf(e, OWNER_B);
  check("Owner B's credential id was found", ownerCred !== null);
  if (ownerCred !== null) {
    const before = credentialCount(e);
    const q = await deletePasskey(e, e.cookieA, e.keyA, ownerCred);
    const id = typeof q.body.id === "string" ? q.body.id : null;
    check(`Owner A queues the delete of Owner B's passkey (202) [got ${q.status}]`, q.status === 202 && id !== null);
    if (id !== null) {
      ageRecord(e.storage, `${CHANGE_PREFIX}${id}`, "proposedAt", APPROVAL_MIN_DWELL_MS + 1000);
      const bad = await approve(e, id, e.cookieC, e.keyC);
      check(`an access-admin who is not an Owner cannot approve it (400, Owner named) [got ${bad.status}]`, bad.status === 400 && /Owner/.test(String(bad.body.error)));
      check("Owner B's passkey is still there after the refused approval", credentialCount(e) === before && credIdOf(e, OWNER_B) === ownerCred);
      // When the refused approval was wrongly accepted, Owner B's session is already dead, so the Owner approval cannot run.
      const ok = bad.status === 200 ? { status: 0, body: {} as Record<string, unknown> } : await approve(e, id, e.cookieB, e.keyB);
      check(`an Owner approves and it applies [got ${ok.status}]`, ok.status === 200 && ok.body.status === "applied");
      check("Owner B's passkey is now gone", credIdOf(e, OWNER_B) === null);
    }
  }
}

console.log("\nPart 16: with a single Owner the delete of that Owner's passkey is refused and names the break-glass route");
{
  const e = await estate(true);
  await promoteTargetToAccessAdmin(e);
  // Owner A's grant lapses, so Owner B is the only Owner left while Require Approver stays on.
  for (const k of e.storage.rawKeys("role:")) {
    const v = e.storage.rawGet<{ email?: string }>(k);
    if (v?.email === OWNER_A) e.storage.rawPut(k, { ...v, expiresAt: new Date(Date.now() - 60_000).toISOString() });
  }
  const ownerCred = credIdOf(e, OWNER_B);
  if (ownerCred !== null) {
    const r = await deletePasskey(e, e.cookieC, e.keyC, ownerCred);
    check(`the request is refused (400) and names the break-glass route [got ${r.status} ${String(r.body.error)}]`, r.status === 400 && /break-glass/i.test(String(r.body.error)));
    check("nothing was queued and the passkey is still there", pendingChanges(e).filter((p) => p.status === "pending").length === 0 && credIdOf(e, OWNER_B) === ownerCred);
  } else check("Owner B's credential id was found", false);
}

console.log("\nPart 17: /sessions/terminate-all under Require Approver is audited and raises the credential-change alert");
{
  const e = await estate(true);
  const base = await alertCount(e);
  const r = await admin(e.env, "POST", "/sessions/terminate-all", e.cookieA, undefined, await freshStepUp(e.env, e.keyA, e.cookieA));
  check(`terminate-all answers 200 [got ${r.status}]`, r.status === 200 && r.body.ok === true);
  check("it raises the credential-change alert once", (await alertCount(e)) === base + 1);
  const audit = await asToken(e.env, "GET", "/audit?limit=1000");
  const events = (audit.body.events ?? []) as Array<{ action?: string; target?: { kind?: string } }>;
  check("it writes a session-terminate audit row", events.some((ev) => ev.action === "session-terminate" && ev.target?.kind === "access-policy"));
  const off = await estate(false);
  const offBase = await alertCount(off);
  const ro = await admin(off.env, "POST", "/sessions/terminate-all", off.cookieA, undefined, await freshStepUp(off.env, off.keyA, off.cookieA));
  check(`with the gate off terminate-all answers 200 [got ${ro.status}]`, ro.status === 200);
  check("with the gate off it raises no alert", (await alertCount(off)) === offBase);
}

console.log("\nPart 18: an enrolment or an invite for the member supersedes a pending sign-in factor revoke");
{
  const e = await estate(true);
  const credId = credIdOf(e, TARGET);
  const r = await revoke(e, e.cookieA, e.keyA, TARGET);
  const id = typeof r.body.id === "string" ? r.body.id : null;
  const existing = credId === null ? undefined : e.storage.rawGet<Record<string, unknown>>(`${PASSKEY_CRED_PREFIX}${credId}`);
  check(`queued (202) [got ${r.status}]`, r.status === 202 && id !== null && existing !== undefined);
  if (id !== null && existing !== undefined) {
    e.storage.rawPut(`${PASSKEY_CRED_PREFIX}AAAAAAAAAAAAAAAAAAAAAB`, { ...existing, credentialId: "AAAAAAAAAAAAAAAAAAAAAB" });
    ageRecord(e.storage, `${CHANGE_PREFIX}${id}`, "proposedAt", APPROVAL_MIN_DWELL_MS + 1000);
    const late = await approve(e, id, e.cookieB, e.keyB);
    check(`a passkey enrolled after the request supersedes it [got ${late.status}]`, late.status === 400 && /superseded/.test(String(late.body.error)));
    check("both passkeys are still there", credIdOf(e, TARGET) !== null && credentialCount(e) === 4);
  }
  const e2 = await estate(true);
  const r2 = await revoke(e2, e2.cookieA, e2.keyA, TARGET);
  const id2 = typeof r2.body.id === "string" ? r2.body.id : null;
  check(`queued (202) [got ${r2.status}]`, r2.status === 202 && id2 !== null);
  if (id2 !== null) {
    e2.storage.rawPut("passkeyInvite:tok-b361-r3", { email: TARGET, expiresAt: Date.now() + 3600_000 });
    ageRecord(e2.storage, `${CHANGE_PREFIX}${id2}`, "proposedAt", APPROVAL_MIN_DWELL_MS + 1000);
    const late2 = await approve(e2, id2, e2.cookieB, e2.keyB);
    check(`an invite issued after the request supersedes it [got ${late2.status}]`, late2.status === 400 && /superseded/.test(String(late2.body.error)));
    check("the passkey and the session are untouched", credentialCount(e2) === 3 && (await targetStillSignedIn(e2)));
  }
}

console.log("\nPart 19: an Owner's grant lapses after the request, so one Owner is left at approval; the refusal names the break-glass route");
{
  const e = await estate(true);
  await promoteTargetToAccessAdmin(e);
  const ownerCred = credIdOf(e, OWNER_B);
  const q = ownerCred === null ? null : await deletePasskey(e, e.cookieA, e.keyA, ownerCred);
  const id = typeof q?.body.id === "string" ? q.body.id : null;
  check(`Owner A queues the delete of Owner B's passkey (202) [got ${q?.status}]`, q?.status === 202 && id !== null);
  if (id !== null) {
    for (const k of e.storage.rawKeys("role:")) {
      const v = e.storage.rawGet<{ email?: string }>(k);
      if (v?.email === OWNER_A) e.storage.rawPut(k, { ...v, expiresAt: new Date(Date.now() - 60_000).toISOString() });
    }
    ageRecord(e.storage, `${CHANGE_PREFIX}${id}`, "proposedAt", APPROVAL_MIN_DWELL_MS + 1000);
    const r = await approve(e, id, e.cookieC, e.keyC);
    check(`the access-admin's approval is refused (400) and names the break-glass route [got ${r.status} ${String(r.body.error)}]`, r.status === 400 && /break-glass/i.test(String(r.body.error)));
    check("Owner B's passkey is still there", credIdOf(e, OWNER_B) === ownerCred);
  }
}

verdictReached(failures);
console.log(failures === 0 ? "\nvalidate-signin-factors-revoke-gate: PASS" : `\nvalidate-signin-factors-revoke-gate: FAIL (${failures})`);
if (failures > 0) process.exitCode = 1;
