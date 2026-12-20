// Prove that on a new install the recovery-code HMAC key and the config-history HMAC key are each their own
// random key, separate from the session signing key, and that each copies the session key bytes only in the
// one stored state where data already signed under those bytes must keep verifying. Run:
//   node test/validate-signing-key-separation.ts
//
// A copied key ties secrets to one value: a leak of the session key would also leak the means to forge
// recovery-code hashes and config-history digests. So the copy rule is narrow, and both sides are tested.
// A stored valid record must never be rewritten.

import { SchedulerDO } from "../src/sched/scheduler-do.ts";
import { b64urlEncode } from "../src/crypto/bytes.ts";
import { buildConfigVersion, CONFIG_GENESIS_PREV_HASH, configHistoryKey } from "../src/admin/config-history.ts";
import { generateRecoveryCodes, verifyCode } from "../src/admin/recovery.ts";
import { MockStorage } from "./mock-storage.ts";
import { verdictReached } from "./lib/verdict-guard.ts";

let failures = 0;
function ok(label: string, cond: boolean): void {
  console.log(cond ? `  ok   ${label}` : `  FAIL ${label}`);
  if (!cond) failures++;
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

function makeDO(): { storage: MockStorage; dobj: SchedulerDO } {
  const storage = new MockStorage();
  const dobj = new SchedulerDO({ storage } as unknown as DurableObjectState);
  return { storage, dobj };
}

async function testFreshKeysAreSeparate(): Promise<void> {
  const { storage, dobj } = makeDO();
  const session = await dobj.sessionSigningKey();
  ok("the session key exists and is 32 bytes or more", session.length >= 32);
  const recovery = await dobj.recoverySigningKey();
  const history = await dobj.configHistorySigningKey();
  ok("the recovery key is at least 32 bytes", recovery.length >= 32);
  ok("the history key is at least 32 bytes", history.length >= 32);
  ok("the recovery key differs from the session key", !sameBytes(recovery, session));
  ok("the history key differs from the session key", !sameBytes(history, session));
  ok("the recovery key differs from the history key", !sameBytes(recovery, history));
  const recRec = (await storage.get<Record<string, unknown>>("recoverySigningKey")) ?? {};
  ok("the stored recovery record is not flagged as adopted from the session key", recRec.adoptedFromSessionKey === undefined && recRec.sessionKeyCreatedAt === undefined);
  const health = await (dobj as unknown as { recoverySigningKeyHealth(): Promise<Record<string, unknown>> }).recoverySigningKeyHealth();
  ok("the recovery key health does not report a copy", health.adoptedFromSessionKey !== true);
}

// seedBankedRecord stores a recovery record for email, minted under rawKey. withProof false removes the
// keyProof witness, which is the shape of a record minted under the session key bytes.
async function seedBankedRecord(storage: MockStorage, email: string, rawKey: Uint8Array, withProof: boolean): Promise<string[]> {
  const { codes, record } = await generateRecoveryCodes(rawKey, email, "2026-06-20T00:00:00.000Z");
  if (!withProof) delete record.keyProof;
  await storage.put(`recovery:${email}`, record);
  return codes;
}

async function testRecoveryCopyRuleIsNarrow(): Promise<void> {
  // COPY SIDE: no recovery key record, a recovery record with no keyProof, and a valid session key record.
  // The key stored is the session key bytes, flagged with the copied key's birth date, and a banked code
  // verifies under it.
  {
    const { storage, dobj } = makeDO();
    const session = crypto.getRandomValues(new Uint8Array(32));
    await storage.put("passkeySessionKey", { key: b64urlEncode(session), createdAt: "2026-06-01T00:00:00.000Z" });
    const codes = await seedBankedRecord(storage, "owner@acme.example", session, false);
    const key = await dobj.recoverySigningKey();
    ok("copy rule: an unproven record with a valid session key stores the session key bytes", sameBytes(key, session));
    const rec = (await storage.get<Record<string, unknown>>("recoverySigningKey")) ?? {};
    ok("copy rule: the copy is flagged and dated by the session key", rec.adoptedFromSessionKey === true && rec.sessionKeyCreatedAt === "2026-06-01T00:00:00.000Z");
    const banked = (await storage.get<Parameters<typeof verifyCode>[1]>("recovery:owner@acme.example"))!;
    ok("copy rule: a banked code verifies under the stored key", (await verifyCode(key, banked, codes[0])).matched === true);
    await storage.delete("passkeySessionKey");
    ok("copy rule: the copy is unchanged after the session key is deleted", sameBytes(await dobj.recoverySigningKey(), session));
  }
  // RANDOM SIDE (a): every recovery record carries keyProof. It was minted under a stored recovery key, so
  // the session key is not copied.
  {
    const { storage, dobj } = makeDO();
    const session = crypto.getRandomValues(new Uint8Array(32));
    await storage.put("passkeySessionKey", { key: b64urlEncode(session), createdAt: "2026-06-01T00:00:00.000Z" });
    await seedBankedRecord(storage, "owner@acme.example", session, true);
    const key = await dobj.recoverySigningKey();
    ok("copy rule: a record with keyProof does not cause a copy", !sameBytes(key, session));
    ok("copy rule: that key is not flagged as a copy", (await storage.get<Record<string, unknown>>("recoverySigningKey"))?.adoptedFromSessionKey === undefined);
  }
  // RANDOM SIDE (b): an unproven record but no session key record. There is nothing to copy.
  {
    const { storage, dobj } = makeDO();
    const gone = crypto.getRandomValues(new Uint8Array(32));
    await seedBankedRecord(storage, "owner@acme.example", gone, false);
    const key = await dobj.recoverySigningKey();
    ok("copy rule: with no session key record the key is random", !sameBytes(key, gone) && key.length >= 32);
    ok("copy rule: with no session key record the key is not flagged", (await storage.get<Record<string, unknown>>("recoverySigningKey"))?.adoptedFromSessionKey === undefined);
  }
  // RANDOM SIDE (c): an unproven record and a session key record that is too short to be valid.
  {
    const { storage, dobj } = makeDO();
    const short = crypto.getRandomValues(new Uint8Array(16));
    await storage.put("passkeySessionKey", { key: b64urlEncode(short), createdAt: "2026-06-01T00:00:00.000Z" });
    await seedBankedRecord(storage, "owner@acme.example", crypto.getRandomValues(new Uint8Array(32)), false);
    const key = await dobj.recoverySigningKey();
    ok("copy rule: an invalid session key is not copied", key.length >= 32 && !sameBytes(key.slice(0, 16), short));
  }
  // RANDOM SIDE (d): a valid session key and no recovery record at all (a fresh install).
  {
    const { storage, dobj } = makeDO();
    const session = crypto.getRandomValues(new Uint8Array(32));
    await storage.put("passkeySessionKey", { key: b64urlEncode(session), createdAt: "2026-06-01T00:00:00.000Z" });
    ok("copy rule: with no recovery record the key is random", !sameBytes(await dobj.recoverySigningKey(), session));
  }
  // The accessor reads the session key record from storage, never through sessionSigningKey(), which would
  // generate a key no stored hash was computed under. With no session key record, no session key is created.
  {
    const { storage, dobj } = makeDO();
    await seedBankedRecord(storage, "owner@acme.example", crypto.getRandomValues(new Uint8Array(32)), false);
    await dobj.recoverySigningKey();
    ok("copy rule: the accessor does not create a session key", (await storage.get("passkeySessionKey")) === undefined);
  }
}

async function testStoredRecordsNeverRewritten(): Promise<void> {
  const { storage, dobj } = makeDO();
  await dobj.sessionSigningKey();
  const recStored = { key: b64urlEncode(crypto.getRandomValues(new Uint8Array(32))), createdAt: "2026-01-01T00:00:00.000Z" };
  const histStored = { key: b64urlEncode(crypto.getRandomValues(new Uint8Array(32))), createdAt: "2026-01-02T00:00:00.000Z" };
  await storage.put("recoverySigningKey", recStored);
  await storage.put("configHistorySigningKey", histStored);
  const r1 = await dobj.recoverySigningKey();
  const h1 = await dobj.configHistorySigningKey();
  ok("a stored valid recovery key is returned byte for byte", b64urlEncode(r1) === recStored.key);
  ok("a stored valid history key is returned byte for byte", b64urlEncode(h1) === histStored.key);
  ok("a stored valid recovery record is not rewritten", JSON.stringify(await storage.get("recoverySigningKey")) === JSON.stringify(recStored));
  ok("a stored valid history record is not rewritten", JSON.stringify(await storage.get("configHistorySigningKey")) === JSON.stringify(histStored));
}

async function testLegacyAdoptedRecordStillReads(): Promise<void> {
  // A recovery key record that holds a copy of the session key bytes is kept. It must keep working: the
  // stored bytes are returned unchanged and the continuity fields stay readable.
  const { storage, dobj } = makeDO();
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  const legacy = { key: b64urlEncode(bytes), createdAt: "2026-08-04T00:00:00.000Z", adoptedFromSessionKey: true, sessionKeyCreatedAt: "2026-06-01T00:00:00.000Z" };
  await storage.put("recoverySigningKey", legacy);
  const got = await dobj.recoverySigningKey();
  ok("a legacy adopted recovery record still yields its stored bytes", sameBytes(got, bytes));
  ok("a legacy adopted recovery record is left as stored", JSON.stringify(await storage.get("recoverySigningKey")) === JSON.stringify(legacy));
}

async function testLegacySessionKeyedChainKeepsVerifying(): Promise<void> {
  // A chain written before any history key was stored was signed under the session key bytes. With no history
  // key record, the first read must copy those bytes so the chain keeps verifying, with and without a head anchor.
  for (const withAnchor of [true, false]) {
    const { storage, dobj } = makeDO();
    const session = await dobj.sessionSigningKey();
    const snapshot = await dobj.gatherConfigSnapshot();
    const v1 = await buildConfigVersion(snapshot, 1, "2026-05-01T00:00:00.000Z", null, "first", CONFIG_GENESIS_PREV_HASH, session);
    await storage.put(configHistoryKey(1), v1);
    if (withAnchor) await storage.put("config-history-head", { headId: 1, headContentHash: v1.contentHash });
    ok("the legacy seed has no history key record", (await storage.get("configHistorySigningKey")) === undefined);
    const list = await dobj.configHistoryList();
    ok(`a session-keyed chain with no history key record verifies intact (anchor ${withAnchor})`, list.verify.intact === true);
    const key = await dobj.configHistorySigningKey();
    ok(`the stored history key is the session key bytes for that chain (anchor ${withAnchor})`, sameBytes(key, session));
    const again = await dobj.configHistoryList();
    ok(`the chain still verifies on a second read (anchor ${withAnchor})`, again.verify.intact === true);
  }
}

async function testFreshInstallGetsRandomKey(): Promise<void> {
  // No chain and no anchor: the history key is random even though a session key exists. Run twice to show
  // the keys are independent draws.
  const a = makeDO();
  const sa = await a.dobj.sessionSigningKey();
  const ha = await a.dobj.configHistorySigningKey();
  ok("a fresh install history key differs from the session key", !sameBytes(ha, sa));
  const b = makeDO();
  await b.dobj.sessionSigningKey();
  const hb = await b.dobj.configHistorySigningKey();
  ok("two fresh installs draw different history keys", !sameBytes(ha, hb));
  // A chain with no session key to copy also draws a random key.
  const c = makeDO();
  const sc = crypto.getRandomValues(new Uint8Array(32));
  const v1 = await buildConfigVersion(await c.dobj.gatherConfigSnapshot(), 1, "2026-05-01T00:00:00.000Z", null, "first", CONFIG_GENESIS_PREV_HASH, sc);
  await c.storage.put(configHistoryKey(1), v1);
  const hc = await c.dobj.configHistorySigningKey();
  ok("a chain with no session key record draws a key that is not the signing bytes", !sameBytes(hc, sc));
}

async function testKeysSurviveSessionKeyDeletion(): Promise<void> {
  const { storage, dobj } = makeDO();
  await dobj.sessionSigningKey();
  const r = await dobj.recoverySigningKey();
  const h = await dobj.configHistorySigningKey();
  await storage.delete("passkeySessionKey");
  ok("the recovery key is unchanged after the session key is deleted", sameBytes(await dobj.recoverySigningKey(), r));
  ok("the history key is unchanged after the session key is deleted", sameBytes(await dobj.configHistorySigningKey(), h));
}

async function main(): Promise<void> {
  console.log("validate-signing-key-separation: recovery and history keys, and the narrow copy rule");
  await testFreshKeysAreSeparate();
  await testStoredRecordsNeverRewritten();
  await testLegacyAdoptedRecordStillReads();
  await testRecoveryCopyRuleIsNarrow();
  await testLegacySessionKeyedChainKeepsVerifying();
  await testFreshInstallGetsRandomKey();
  await testKeysSurviveSessionKeyDeletion();
  console.log(failures === 0 ? "\nSIGNING-KEY SEPARATION PASS" : `\n${failures} FAILURE(S)`);
  verdictReached(failures);
  if (failures > 0) process.exit(1);
}

void main();
