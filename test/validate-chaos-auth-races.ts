// validate-chaos-auth-races.ts -- AUTH/RBAC CHAOS: concurrency races on the dual-control approve path,
// driven through the REAL router + change-control handlers with forged callers (the legitimate harness
// pattern). These are the races the lifecycle/audit tests do not cover: two distinct approvers approving the
// SAME pending change AT ONCE, and a maker racing a checker on their own change. The invariant: a pending
// change applies AT MOST ONCE, the maker != checker rule holds even under a race, and no double-apply.
import { buildContext, OPERATOR, OPERATOR2, OWNER } from "./validate-config-change-control-harness.ts";
import { verdictReached } from "./lib/verdict-guard.ts";

let pass = 0, fail = 0;
const ok = (d: string, c: boolean) => { console.log(`  ${c ? "ok  " : "FAIL"} ${d}`); c ? pass++ : fail++; };

const { ctx } = await buildContext();
const { call, dp, listDownpipes, setGate, ageChange, readLog } = ctx;
await setGate(OWNER, true); // arm dual-control so a mutation queues a pending change instead of applying

console.log("AUTH RACE 1: two distinct approvers approve the SAME pending change concurrently");
{
  const q = await call(OPERATOR, "POST", "/admin/downpipes", dp("dp_race1", "race1"));
  const id = ((await q.json()) as { id: string }).id;
  ageChange(id);
  const [a, b] = await Promise.all([
    call(OPERATOR2, "POST", `/admin/config/changes/${id}/approve`),
    call(OWNER, "POST", `/admin/config/changes/${id}/approve`),
  ]);
  const codes = [a.status, b.status];
  // The load-bearing invariant is APPLY-AT-MOST-ONCE, not which approver "wins": the engine may answer both
  // concurrent approvers 200 (idempotent) as long as the change applies exactly once. A double-apply (two
  // downpipes) or a 5xx/corruption would be the real bug.
  ok(`no 5xx under the concurrent double-approve (codes ${codes.join(",")})`, !codes.some((s) => s >= 500));
  ok("the change applied EXACTLY ONCE (one dp_race1 downpipe, never two -- idempotent, no double-apply)", (await listDownpipes()).filter((d) => d.config.id === "dp_race1").length === 1);
}

// The maker's self-approve is refused in EVERY order, but the refusal body depends on the order: canApproveChange
// checks the change's status before the approver's identity, so a maker call that reads the record after the
// checker applied it is answered "already applied", and one that reads it while still pending is answered
// "cannot approve your own change". The racing case cannot pick the order, so it asserts what holds in every
// order; two FIXED orders (awaits, not timing) assert each body, so neither branch is ever skipped.
// An applied change leaves the pending inbox, so the approver is read from the audit log: every successful
// config-change-approve event for the id, with the approver the engine recorded.
const approversOf = async (id: string): Promise<string[]> => {
  const { events } = await readLog();
  return events
    .filter((e) => e.action === "config-change-approve" && e.outcome === "success" && (e.target as { id?: string }).id === id)
    .map((e) => String((e.target as { approverEmail?: string }).approverEmail));
};
const propose = async (dpId: string, name: string): Promise<string> => {
  const q = await call(OPERATOR, "POST", "/admin/downpipes", dp(dpId, name));
  const id = ((await q.json()) as { id: string }).id;
  ageChange(id);
  return id;
};

console.log("AUTH RACE 2: the MAKER races a distinct checker to approve the maker's own change");
{
  const id = await propose("dp_race2", "race2");
  const [maker, checker] = await Promise.all([
    call(OPERATOR, "POST", `/admin/config/changes/${id}/approve`),   // maker == checker -> MUST be refused
    call(OPERATOR2, "POST", `/admin/config/changes/${id}/approve`),  // distinct checker -> may apply
  ]);
  // RACE 1 names a 5xx as "the real bug" and checks for it; this race never read either status code, so a
  // crash on the maker's self-approve satisfied ">= 400" and banked as a policy refusal. Both codes are read.
  ok(`no 5xx under the maker/checker race (codes ${maker.status},${checker.status})`, maker.status < 500 && checker.status < 500);
  // Order-independent: whichever call read first, the maker is never answered 200 and never becomes the approver.
  ok(`the maker never gets 200 in either order (code ${maker.status})`, maker.status >= 400 && maker.status < 500);
  const approvers = await approversOf(id);
  ok(`the change's only approver is the checker, never its proposer (${approvers.join(",")})`, approvers.length === 1 && approvers[0] === OPERATOR2);
  ok("the distinct checker applied it exactly once", (await listDownpipes()).filter((d) => d.config.id === "dp_race2").length === 1);
}

console.log("AUTH RACE 2a: FIXED order, the maker reads BEFORE the checker applies (the maker != checker rule itself refuses)");
{
  const id = await propose("dp_race2a", "race2a");
  const maker = await call(OPERATOR, "POST", `/admin/config/changes/${id}/approve`);  // awaited: the record is still pending
  const makerBody = await maker.text();
  ok(`the maker's self-approve is refused 400 (code ${maker.status})`, maker.status === 400);
  ok("the refusal is the maker != checker rule (cannot approve your own change)", /cannot approve your own change/.test(makerBody));
  const checker = await call(OPERATOR2, "POST", `/admin/config/changes/${id}/approve`);  // only now does the checker apply
  ok(`the distinct checker then applies it (code ${checker.status})`, checker.status === 200);
  const approvers = await approversOf(id);
  ok(`the change's only approver is the checker, never its proposer (${approvers.join(",")})`, approvers.length === 1 && approvers[0] === OPERATOR2);
  ok("applied exactly once", (await listDownpipes()).filter((d) => d.config.id === "dp_race2a").length === 1);
}

console.log("AUTH RACE 2b: FIXED order, the checker applies FIRST, then the maker's self-approve is refused as already applied");
{
  const id = await propose("dp_race2b", "race2b");
  const checker = await call(OPERATOR2, "POST", `/admin/config/changes/${id}/approve`);  // awaited: applied before the maker reads
  ok(`the distinct checker applies it (code ${checker.status})`, checker.status === 200);
  const maker = await call(OPERATOR, "POST", `/admin/config/changes/${id}/approve`);
  const makerBody = await maker.text();
  ok(`the maker gets a 4xx refusal, never 200 (code ${maker.status})`, maker.status >= 400 && maker.status < 500);
  ok("the refusal says the change is already applied", /already applied/.test(makerBody));
  const approvers = await approversOf(id);
  ok(`the change's only approver is the checker, never its proposer (${approvers.join(",")})`, approvers.length === 1 && approvers[0] === OPERATOR2);
  ok("applied exactly once", (await listDownpipes()).filter((d) => d.config.id === "dp_race2b").length === 1);
}

console.log("AUTH RACE 3: double-apply attempt -- approve, then a concurrent re-approve of the SAME id");
{
  const q = await call(OPERATOR, "POST", "/admin/downpipes", dp("dp_race3", "race3"));
  const id = ((await q.json()) as { id: string }).id;
  ageChange(id);
  await call(OPERATOR2, "POST", `/admin/config/changes/${id}/approve`); // applies
  const [r1, r2] = await Promise.all([
    call(OPERATOR2, "POST", `/admin/config/changes/${id}/approve`),
    call(OWNER, "POST", `/admin/config/changes/${id}/approve`),
  ]);
  ok("re-approving an already-applied change is refused both times (no double-apply)", r1.status >= 400 && r2.status >= 400);
  ok(`no 5xx under the re-approve race (codes ${r1.status},${r2.status})`, r1.status < 500 && r2.status < 500);
  ok("still exactly one dp_race3 (terminal, not re-applied)", (await listDownpipes()).filter((d) => d.config.id === "dp_race3").length === 1);
}

console.log(`\n${fail === 0 ? "AUTH RACE CHAOS PASS" : "AUTH RACE CHAOS: " + fail + " FAIL"}: ${pass} pass / ${fail} fail`);
verdictReached(fail);
if (fail > 0) process.exit(1);
