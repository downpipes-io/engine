// RecoveryMixin implements the recovery-codes subsystem: the admin sign-in break-glass of
// generate/regenerate/verify single-use recovery codes with a per-IP and a per-email-and-source rate limiter. It
// layers onto a base whose `this` is SchedulerDOSurface, so recovery mints a session via
// `this.sessionSigningKey` and consults the role table through `this`. Storage keys live under the
// `recovery:` and `recovery-rate:` prefixes; verification is constant-time and each code is single-use.

import type { AuditDraft } from "../admin/audit.ts";
import { type AuthMethod, passkeySubject, type Role } from "../admin/identity.ts";
import { CHALLENGE_TTL_MS, INVITE_TTL_MS, type PasskeyAssertionCeremony, type PasskeyChallenge, type PasskeyCred, type PasskeyInvite, randomInviteToken } from "../admin/passkey.ts";
import { fakeRecoveryRecord, generateRecoveryCodes, isRecoveryRecordShaped, isRecoverySigningKeyUsable, normaliseCode, RECOVERY_SIGNING_KEY_MIN_BYTES, type RecoveryBreakGlassReason, type RecoveryRecord, recoveryKeyProof, remainingCount, verifyCode } from "../admin/recovery.ts";
import { RECOVERY_CODES_LOW_THRESHOLD } from "../admin/recovery-constants.ts";
import { ipSourceGroup } from "../admin/sign-in-context.ts";
import { rosterRefusesEnrolment } from "../admin/signin-factors.ts";
import { b64urlDecode, b64urlEncode } from "../crypto/bytes.ts";
import { log } from "../log.ts";
import { auditFoldNow, auditFoldsFor, recoveryFoldSource, saveAuditFolds } from "./audit-fold.ts";
import { recordAdminRefusal, recordAuthzRefusal, recordCeremonyFault } from "./sched-fault-ledger.ts";
import { PASSKEY_CHALLENGE_PREFIX, PASSKEY_CRED_PREFIX, PASSKEY_INVITE_PREFIX, PASSKEY_LOGIN_CHALLENGE_CAP, PASSKEY_SESSION_KEY_KEY, PASSKEY_WITNESS_SINCE_KEY, type RateWindow, RECOVERY_EMAIL_MAX_LENGTH, RECOVERY_PREFIX, RECOVERY_RATE_MAX_PER_EMAIL, RECOVERY_RATE_MAX_PER_IP, RECOVERY_RATE_PREFIX, RECOVERY_RATE_WINDOW_MS, RECOVERY_SIGNING_KEY_KEY, RECOVERY_STAGED_PREFIX, type SchedulerDOCtor } from "./scheduler-do-base.ts";
import { nowMillisISO } from "./scheduler-helpers.ts";

export function RecoveryMixin<TBase extends SchedulerDOCtor>(Base: TBase) {
  return class extends Base {
    // ---- Recovery codes (the ongoing admin-sign-in break-glass) ---------------------------
    // recovery.ts is the pure crypto core (generate/hash/verify/count); this DO owns the per-email record,
    // the hard rate limit, the session mint and the audit/alert side. The plaintext codes are returned to the
    // caller ONLY at generation and never stored, logged or returned again.

    // recoveryKey is the per-email storage key for a recovery record. The email MUST already be canonical
    // (the callers normalise it through normaliseEmail before building the key), so the key and the role-table
    // key are the one string.
    recoveryKey(canonicalEmail: string): string {
      return `${RECOVERY_PREFIX}${canonicalEmail}`;
    }

    // recoverySigningKey loads the HMAC key the recovery codes are hashed and verified under, materialising it
    // on first use. It is a separate key from the session-signing key: terminateAllSessions DELETES the
    // session key to invalidate every outstanding token, so if recovery hashes were computed under that same
    // key, a global sign-out would silently kill every banked recovery code in the account. The two secrets
    // have opposite lifetimes, so they live in two independent records.
    //
    // On a new install the key is a fresh CSPRNG key, separate from the session key, so one leaked secret
    // cannot forge both session tokens and recovery-code hashes. A present, valid record is returned as
    // stored, byte for byte, and is never rewritten, so every hash minted under it keeps verifying.
    //
    // ONE STATE KEEPS A COPY. A recovery record with no keyProof was minted before any recovery key record
    // was stored, under the session key bytes. When there is no valid recovery key record, such a recovery
    // record exists, and a valid session key record exists, the key stored is a copy of those session key
    // bytes, so every banked code keeps verifying with no re-hash. The copy is flagged adoptedFromSessionKey
    // and carries sessionKeyCreatedAt, the copied key's own birth date, so recoveryRecordKeyLive can still
    // date it after terminate-all deletes the session key. Every other state (a fresh install, recovery
    // records that all carry keyProof, or no valid session key to copy) draws a CSPRNG key.
    //
    // The session key is read from storage and never through sessionSigningKey(): that accessor GENERATES
    // and persists a fresh key when the record is absent or corrupt, and no stored hash was computed under
    // it. terminateAllSessions calls this BEFORE it deletes the session key, so an interruption between the
    // two can only mean the sign-out did not happen, never that a banked code was lost.
    //
    // A record whose key is short or not base64url is treated as absent and replaced, because nothing can be
    // hashed under such a value and a locked-out Owner must reach a clean refusal and never an exception.
    // The draw and the put both run inside the gate, so two concurrent first callers store one key.
    // The accessor takes no argument and returns bytes only; the key never leaves the Durable Object.
    async recoverySigningKey(): Promise<Uint8Array> {
      const fromRecord = (rec: { key?: unknown } | undefined): Uint8Array | null => {
        if (rec !== undefined && typeof rec.key === "string" && rec.key.length > 0) {
          try {
            const bytes = b64urlDecode(rec.key);
            if (bytes.length >= RECOVERY_SIGNING_KEY_MIN_BYTES) return bytes;
          } catch {
            // fall through: an undecodable stored value is treated as absent
          }
        }
        return null;
      };
      // Fast path: the key is already materialised. A present, valid record is NEVER rewritten (rewriting it
      // would silently invalidate every hash computed under the old bytes), so the common case is one cheap
      // read with no gate.
      const existing = fromRecord(await this.state.storage.get<{ key: string; createdAt: string }>(RECOVERY_SIGNING_KEY_KEY));
      if (existing !== null) return existing;
      // Not materialised yet: copy-or-generate atomically, so two concurrent callers on a cold record cannot
      // each write a different key and leave hashes minted under the loser. Re-read inside the gate.
      return this.blockConcurrencyWhile(async () => {
        const reread = fromRecord(await this.state.storage.get<{ key: string; createdAt: string }>(RECOVERY_SIGNING_KEY_KEY));
        if (reread !== null) return reread;
        const sessionRec = await this.state.storage.get<{ key: string; createdAt?: string }>(PASSKEY_SESSION_KEY_KEY);
        const sessionBytes = fromRecord(sessionRec);
        let unprovenRecord = false;
        if (sessionBytes !== null) {
          for (const raw of (await this.state.storage.list<unknown>({ prefix: RECOVERY_PREFIX })).values()) {
            if (isRecoveryRecordShaped(raw) && !(typeof raw.keyProof === "string" && raw.keyProof.length > 0)) unprovenRecord = true;
          }
        }
        if (sessionBytes !== null && unprovenRecord) {
          await this.state.storage.put(RECOVERY_SIGNING_KEY_KEY, {
            key: b64urlEncode(sessionBytes),
            createdAt: nowMillisISO(),
            adoptedFromSessionKey: true,
            ...(typeof sessionRec?.createdAt === "string" && sessionRec.createdAt.length > 0 ? { sessionKeyCreatedAt: sessionRec.createdAt } : {}),
          });
          await this.recordAuthSignal("recovery-signing-key-adopted");
          return sessionBytes;
        }
        // An account that signed everyone out before it had a recovery key cannot revive codes minted earlier.
        const fresh = crypto.getRandomValues(new Uint8Array(RECOVERY_SIGNING_KEY_MIN_BYTES));
        await this.state.storage.put(RECOVERY_SIGNING_KEY_KEY, { key: b64urlEncode(fresh), createdAt: nowMillisISO() });
        await this.recordAuthSignal("recovery-signing-key-generated");
        return fresh;
      });
    }

    // recoverySigningKeyHealth reports the PRESENCE, AGE and adequacy of the recovery HMAC key WITHOUT the key
    // itself, the recovery-side twin of sessionSigningKeyHealth. The session key's health does not answer "can
    // a banked recovery code still verify?", since the two keys are independent, so this is the diagnostic
    // surface for the recovery key specifically. `materialised` false is not a fault: it means no recovery
    // operation has run on this DO yet, so the key is still to be copied or generated on first use.
    // Redaction-safe: booleans and an int age, never the key bytes.
    async recoverySigningKeyHealth(): Promise<{ materialised: boolean; ageMs?: number; adequateLength?: boolean; adoptedFromSessionKey?: boolean }> {
      const rec = await this.state.storage.get<{ key?: string; createdAt?: string; adoptedFromSessionKey?: boolean }>(RECOVERY_SIGNING_KEY_KEY);
      const materialised = rec !== undefined && typeof rec.key === "string" && rec.key.length > 0;
      if (!materialised) return { materialised: false };
      let adequateLength = false;
      try {
        adequateLength = b64urlDecode((rec!.key as string).trim()).length >= RECOVERY_SIGNING_KEY_MIN_BYTES;
      } catch {
        adequateLength = false; // an unparseable stored key cannot hash a code
      }
      const adopted = rec?.adoptedFromSessionKey === true;
      const createdMs = typeof rec?.createdAt === "string" ? Date.parse(rec.createdAt) : NaN;
      if (!Number.isFinite(createdMs)) return { materialised: true, adequateLength, adoptedFromSessionKey: adopted };
      return { materialised: true, ageMs: Math.max(0, Date.now() - createdMs), adequateLength, adoptedFromSessionKey: adopted };
    }

    async getRecoveryRecord(canonicalEmail: string): Promise<RecoveryRecord | null> {
      return (await this.state.storage.get<RecoveryRecord>(this.recoveryKey(canonicalEmail))) ?? null;
    }

    // dummyRecoveryRecord builds a throwaway full-size recovery record (standard code count, fresh random
    // salts + hash-shaped random bytes) used ONLY so recoveryRecover does the SAME verify work for an unknown
    // email as for a known one (anti-enumeration: equal timing whether or not the email has a real record).
    // It delegates to fakeRecoveryRecord (recovery.ts), which draws its salts/hashes with NO HMAC sign and NO
    // key import, so an unknown email costs the same HMAC work as a known one rather than an extra pass on top
    // of it (which would be a timing oracle on enrolment). Needing no key, it takes none. It is never
    // persisted and can never match a real presented code (its "hashes" are uniform random, not real HMAC
    // output), and the caller forces the match off when the real record was null. The email field is a fixed
    // placeholder; it is never read for the dummy.
    async dummyRecoveryRecord(): Promise<RecoveryRecord> {
      return fakeRecoveryRecord();
    }

    // generateRecoveryFor mints a fresh set for a canonical email, REPLACES any prior record (so all prior
    // codes are invalidated at once), persists only the salted hashes, and returns the PLAINTEXT codes ONCE.
    // The signing key is the in-DO RECOVERY key (never leaves the DO). It audits the generation as a
    // redaction-safe access-policy event (who + when, never a code). It is the single internal mint path
    // shared by the enrolment hook and the regenerate route, so the two cannot diverge. sourceIp is the coarse
    // provenance for the audit event, threaded from the request the router forwarded (null when unavailable,
    // e.g. the first-enrolment hook); it is non-authoritative and never a secret.
    //
    // onStored is the INVALIDATION BOUNDARY, published to the caller. The put below REPLACES the email's
    // record, so the prior codes verify before it and are dead after it. Everything that follows the put can
    // throw (the audit append), and when it does the caller 500s and the fresh plaintext is never returned --
    // the operator then holds NEITHER set. Only this function knows which side of the put the throw happened
    // on, so it says so rather than making the caller guess.
    async generateRecoveryFor(canonicalEmail: string, actorMethod: AuthMethod, sourceIp: string | null = null, onStored?: () => void): Promise<string[]> {
      // The RECOVERY key, not the session key: minting under the session key would make a global sign-out
      // destroy every banked recovery code, and a set minted here survives it.
      const key = await this.recoverySigningKey();
      // A recovery signing key too short to import breaks EVERY recovery operation (generateRecoveryCodes
      // throws below and the caller 500s), so the last way back into a locked-out account would fail with
      // nothing recorded. Record the signal, then let the throw happen. Counts only; the key is never read,
      // logged or returned.
      if (!isRecoverySigningKeyUsable(key)) await this.recordAuthSignal("recovery-signing-key-invalid");
      const { codes, record } = await generateRecoveryCodes(key, canonicalEmail, nowMillisISO());
      await this.state.storage.put(this.recoveryKey(canonicalEmail), record);
      // The old set is now dead. Past this line a failure costs the operator BOTH sets.
      onStored?.();
      // NO LATCH IS WRITTEN HERE. A write-once boolean recording "an Owner has recovery codes", evaluated only
      // at mint time, would survive the codes being spent, the Owner being demoted, the record being deleted
      // and the key being rotated -- telling operators it was safe to destroy the only credential that still
      // worked. recoveryBreakGlassVerdict re-derives all of it from live state on every read instead,
      // including the passkey-bound-Owner test, so there is nothing for a latch to remember and no way for one
      // to go stale.
      await this.appendAudit({
        actorEmail: canonicalEmail,
        actorMethod,
        sourceIp,
        action: "recovery-codes-generated",
        outcome: "success",
        // Field-less access-policy target (redaction-safe): the trail records that a recovery set was
        // generated, for whom and when; NEVER a code or a hash.
        target: { kind: "access-policy" },
      });
      return codes;
    }

    // stagedRecoveryKey is the per-email storage key for a MINTED-BUT-NOT-YET-LIVE recovery set (see
    // RECOVERY_STAGED_PREFIX). Same canonical-email discipline as recoveryKey.
    stagedRecoveryKey(canonicalEmail: string): string {
      return `${RECOVERY_STAGED_PREFIX}${canonicalEmail}`;
    }

    // generateRecoveryStaged mints a fresh set for canonicalEmail WITHOUT touching the live record: the live
    // set (if any) keeps verifying unchanged. It exists for the one case generateRecoveryFor's immediate mint
    // is wrong for -- an enrolment that runs
    // while a LIVE record already exists (self-add, including the forced re-enrolment a recovery-code
    // sign-in requires), where the operator has not yet had a chance to see or save the fresh plaintext and
    // an immediate mint would kill their only working set out from under them. The plaintext returned here
    // is exactly what confirmRecoveryStaged will make live; nothing is invalidated until that call. Audits
    // recovery-codes-staged (not recovery-codes-generated: the old set has not died). A second staged mint
    // for the same email before the first is confirmed simply overwrites the earlier staged set -- there is
    // only ever one pending offer, matching the one panel the console shows.
    async generateRecoveryStaged(canonicalEmail: string, actorMethod: AuthMethod, sourceIp: string | null = null): Promise<string[]> {
      const key = await this.recoverySigningKey();
      if (!isRecoverySigningKeyUsable(key)) await this.recordAuthSignal("recovery-signing-key-invalid");
      const { codes, record } = await generateRecoveryCodes(key, canonicalEmail, nowMillisISO());
      await this.state.storage.put(this.stagedRecoveryKey(canonicalEmail), record);
      await this.appendAudit({
        actorEmail: canonicalEmail,
        actorMethod,
        sourceIp,
        action: "recovery-codes-staged",
        outcome: "success",
        target: { kind: "access-policy" },
      });
      return codes;
    }

    // confirmRecoveryStaged promotes a staged set to LIVE: the actual invalidation of whatever set was live
    // before it, run only once the operator has told the console (by ticking "I have saved my recovery
    // codes" on the save-confirm panel) that the fresh plaintext they were just shown is safely saved. This
    // is the real recovery-codes-generated boundary for a re-enrolment; generateRecoveryStaged only offered
    // it. Idempotent and side-effect-free when nothing is staged: no staged mint ever ran for this email
    // (a bootstrap/invite enrolment, which has no prior set to protect and mints straight to live), it was
    // already confirmed, or a later staged mint has already superseded it. Never a fault: a confirm the
    // engine cannot honour must not read as "your enrolment failed" when the credential and the live
    // recovery set are both already fine.
    async confirmRecoveryStaged(canonicalEmail: string, actorMethod: AuthMethod, sourceIp: string | null = null): Promise<{ ok: true; promoted: boolean }> {
      const staged = await this.state.storage.get<RecoveryRecord>(this.stagedRecoveryKey(canonicalEmail));
      if (staged === undefined) return { ok: true, promoted: false };
      await this.state.storage.delete(this.stagedRecoveryKey(canonicalEmail));
      // The old set is now dead (whatever was live before this line). Mirrors generateRecoveryFor's own
      // ordering: the put is the invalidation boundary, and the audit follows it.
      await this.state.storage.put(this.recoveryKey(canonicalEmail), staged);
      await this.appendAudit({
        actorEmail: canonicalEmail,
        actorMethod,
        sourceIp,
        action: "recovery-codes-generated",
        outcome: "success",
        target: { kind: "access-policy" },
      });
      return { ok: true, promoted: true };
    }

    // recoveryRegenerate serves the self-service "regenerate my codes" route. The router has already proven
    // the caller's identity and scoped {email} to the caller's OWN verified email, so this method trusts the
    // email as the target (it still normalises it). It mints a fresh set, invalidating all prior codes, and
    // returns the plaintext ONCE. A non-usable email is refused (ok:false), never a 500.
    async recoveryRegenerate(body: { email?: unknown; ip?: unknown; method?: unknown }): Promise<{ ok: true; codes: string[] } | { ok: false; reason?: "off-roster" }> {
      const email = this.normaliseEmail(body.email);
      // An email that does not normalise refuses here with a bare ok:false, which the console shows as a
      // generic failure -- the operator is nagged to regenerate forever. Counted; the response is unchanged.
      if (!email) {
        await recordCeremonyFault(this.state.storage, "recovery-regenerate-refused");
        return { ok: false };
      }
      // The coarse source IP for the audit event, forwarded by the router from the edge CF-Connecting-IP
      // (the recovery-recover body-forward pattern). Null when absent; non-authoritative provenance, never a secret.
      const ip = typeof body.ip === "string" && body.ip.length > 0 ? body.ip : null;
      // The router forwards the verified caller method so the regenerate audit attributes the event to the
      // method the caller actually used (an OIDC/SAML/Access caller is no longer mis-recorded as passkey). It
      // falls back to "passkey" (the common console path) only when the method is absent or unrecognised.
      const allowed: readonly AuthMethod[] = ["access", "passkey", "oidc", "saml", "token"];
      const method = (typeof body.method === "string" && (allowed as readonly string[]).includes(body.method) ? body.method : "passkey") as AuthMethod;
      // ROSTER-BOUND REGENERATION, the THIRD conversion of a spent one-time secret into standing access and
      // the shortest of the three. The self-add and invite arms of resolveRegistrationAuthorisation close the
      // passkey; this closes the OTHER standing credential a recovery sign-in can mint, which is a fresh set
      // of the same never-expiring codes.
      //
      // WHY THE ROUTE'S OWN GATE IS NOT ENOUGH. handleRegenerate asks for an authenticated caller carrying a
      // verified email, a same-origin request and a step-up, and the session a spent code mints satisfies
      // every one of them: it is method "passkey" with the consumed email's subject, so it is
      // indistinguishable from an authenticator's session at exactly the point that matters, and that route's
      // own note records that a recovery sign-in is recent enough to clear the step-up. So a removed person
      // refused a passkey by the self-add arm banked an unbounded supply of codes on the very next request.
      //
      // SCOPED TO THE PASSKEY METHOD, for the identical reason the self-add arm is, and the scope is
      // load-bearing rather than caution. resolveRole is max(role row, group-mapped role, viewer), so a
      // legitimate member can hold authority from an IdP GROUP CLAIM with no role row at all, and the roster
      // set cannot see them; such a member arrives here as "access", "oidc" or "saml" carrying the claims that
      // grant them the role, and refusing them would break a working estate. A passkey session carries no
      // group claims and was therefore never resolved by one, so for it the roster set is the whole answer.
      //
      // FAIL OPEN, inherited whole from classifyRosterMembership: a roster read that throws and a roster that
      // reads empty are both "unreadable" and both admit, exactly as they do on the enrolment arms. Only a
      // populated roster that does not carry this address refuses.
      //
      // IT DESTROYS NOTHING, and the split is the same one the whole design rests on. The caller's EXISTING
      // set is untouched and their sign-in is unaffected: a removed person can still spend the codes they hold
      // and reach somebody, which is what a break-glass is for. What is closed is the minting of a fresh
      // supply, so a wrong answer here costs an off-roster person one regenerate, never their way back in.
      if (method === "passkey" && rosterRefusesEnrolment(await this.rosterMembership(email))) {
        await recordCeremonyFault(this.state.storage, "recovery-regenerate-off-roster");
        await this.recordAuthSignalThrottled("roster-enrolment-refused");
        return { ok: false, reason: "off-roster" };
      }
      // A regenerate that errors partway through can leave the operator in one of two different states.
      // Everything from here on either happens BEFORE the new record is stored (the old codes survive, and the
      // operator should keep using them) or AFTER it (the old codes are gone and the new plaintext never left
      // the engine, because the caller got a 500 instead of the codes). Those are opposite remedies: "use the
      // set you already have" against "you have no set at all; recover through another Owner, the break-glass
      // token or a passkey".
      //
      // The throw is RE-THROWN unchanged, so the DO's outer catch answers the usual 500 and the router's own
      // recovery-regenerate-failed signal fires. Counts only, no code, hash, salt, email or message.
      let stored = false;
      let codes: string[];
      try {
        codes = await this.generateRecoveryFor(email, method, ip, () => {
          stored = true;
        });
        // Regenerating recovery codes rotates a sign-in factor (often done after a suspected compromise), so
        // it terminates sessions issued before the rotation: bump the email's session epoch. A FIRST enrolment
        // (the generateRecoveryFor enrolment hook path) does not bump -- only this explicit regenerate does, so
        // initial setup never signs the operator out. It is INSIDE the guarded region: it runs after the store,
        // so a throw here costs the operator the old set with no new one to show for it.
        await this.bumpSessionEpoch(email);
      } catch (e) {
        try {
          await this.recordAuthSignal(stored ? "recovery-regenerate-old-codes-lost" : "recovery-regenerate-mint-failed");
        } catch {
          // The recorder is best-effort and must never REPLACE the fault it is recording: a storage layer sick
          // enough to fail the regenerate can fail its own signal write, and the caller must still see the
          // original 500 rather than a fault raised by the evidence.
        }
        throw e;
      }
      return { ok: true, codes };
    }

    // recoveryRecover is the actual recovery: verify a presented code for an email, mark it consumed, and mint
    // a NORMAL signed session for that email's resolved role. It is the highest-value route in the engine, so:
    //  - HARD rate-limited per IP AND per email and source, FAIL CLOSED (a limiter hiccup denies, never admits), so an
    //    oracle/brute-force gains nothing by knocking the limiter over. Both buckets must pass.
    //  - GENERIC on failure: a wrong code, an unknown email, an exhausted set, and a rate-limit denial all
    //    return the SAME { ok:false } shape (the router maps it to one generic 401), so there is no oracle on
    //    which part failed and no "email not found" distinction.
    //  - SINGLE USE: a successful verify marks exactly the matched code consumed, so the same code fails next
    //    time.
    //  - AUDITED on success AND failure, and it returns alert SIGNALS (used / abuse) the router routes through
    //    the notify channels so misuse is loud.
    // It returns, on success, the canonical email + a freshly-signed session token (the router sets the
    // __Host- cookie) + the resolved role + a flag telling the console to prompt a fresh-passkey enrolment.
    async recoveryRecover(
      body: { email?: unknown; code?: unknown; ip?: unknown; priorToken?: unknown; userAgent?: unknown },
    ): Promise<
      | { ok: true; email: string; token: string; role: Role; remaining: number; enrolPasskey: boolean }
      | { ok: false; alert: "recovery-code-used" | "recovery-code-abuse" | null }
    > {
      // One address is one bucket (normaliseEmail trims and lower-cases); an over-long one takes `_invalid` below.
      const normalised = this.normaliseEmail(body.email);
      const email = normalised !== null && normalised.length <= RECOVERY_EMAIL_MAX_LENGTH ? normalised : null;
      const ip = typeof body.ip === "string" && body.ip.length > 0 ? body.ip : null;
      // RATE LIMIT FIRST (fail closed), BEFORE any record read or compare, so a flood never even reaches the
      // crypto. Both the per-email-and-source and the per-IP bucket are checked; either over-cap (or a limiter
      // error) denies. We count the throttled attempt into the folded audit row and signal abuse so repeated failures
      // are loud. A malformed email still consumes a per-IP token (so spraying random emails from one host is
      // still throttled).
      const group = ip ? ipSourceGroup(ip) : "none";
      const emailKey = email ? `email:${email}:${group}` : `email:_invalid:${group}`;
      const ipKey = `ip:${group}`;
      const rateOk = await this.recoveryRateAllow(emailKey, ipKey);
      if (!rateOk) {
        // NO ACTOR ON A THROTTLED ATTEMPT. This attempt is refused before a single byte has been compared
        // against anything: the limiter denies ahead of the record read, so `email` here is nothing but a
        // string an UNAUTHENTICATED caller put in a request body. See the note over the failure branch below
        // for the whole argument; it applies to this branch a fortiori. A throttled attempt writes no row of
        // its own: it adds to the source's folded `denied` row (appendRecoveryFailureAudit).
        await this.appendRecoveryFailureAudit(ip, "denied");
        // Repeated/over-cap attempts are the abuse signal (the router fires recovery-code-abuse).
        // Record the bounded auth-signal so that a recovery sign-in being refused is diagnosable (the hard
        // per-IP / per-email-and-source fail-closed limiter denying, or a limiter outage failing closed) -
        // recovery-ratelimited. Best-effort; never blocks the deny.
        await this.recordAuthSignal("recovery-ratelimited");
        return { ok: false, alert: "recovery-code-abuse" };
      }
      // A structurally-absent email or code fails generically (still rate-limited above). We do NOT distinguish
      // "no such email" from "wrong code": both walk to the same generic failure + a failure audit.
      const codeNorm = normaliseCode(body.code);
      // TWO KEYS, DELIBERATELY. `key` verifies the presented CODE and must survive a global sign-out; the
      // session token minted on success below is signed under the SESSION key, which must not. Reading both
      // here (unconditionally, before the record read) keeps the anti-enumeration timing uniform: a known and
      // an unknown email do the identical storage work.
      const key = await this.recoverySigningKey();
      const record = email ? await this.getRecoveryRecord(email) : null;
      // ANTI-ENUMERATION (timing): an UNKNOWN email (no record) must run the SAME verify work as a known one,
      // or the response time would reveal whether an email has recovery codes. So when there is no record we
      // verify against a SYNTHETIC dummy record of the standard size (it can never match - its salts and
      // "hashes" are plain random bytes, no HMAC computed at construction time, and the match is forced off
      // because the real record is null below), so the absent-email and wrong-code paths do the SAME
      // ~RECOVERY_CODE_COUNT HMAC ops inside verifyCode below, not double it. verifyCode itself walks the
      // WHOLE unconsumed set in constant time, so a wrong code and a near-miss within a real record also do
      // not diverge. codeNorm length is validated inside verifyCode.
      const recordForVerify = record ?? (await this.dummyRecoveryRecord());
      // The same signing-key observation as the mint path. verifyCode throws under an unusable key, so
      // "every recovery code fails" would be a bare 500 with no recorded cause.
      if (!isRecoverySigningKeyUsable(key)) await this.recordAuthSignal("recovery-signing-key-invalid");
      const result = await verifyCode(key, recordForVerify, codeNorm);
      // A REAL record (never the synthetic anti-enumeration dummy, whose slots are random bytes) whose
      // persisted salt/hash will not decode. Those slots can never match, so the operator is rejected forever
      // with the same generic 401 a mistyped code gets. Recorded as a count-only closed signal; the response
      // below is untouched, so the no-oracle property is preserved.
      if (record !== null && result.corruptSlots > 0) await this.recordAuthSignal("recovery-record-corrupt");
      if (!result.matched || record === null || email === null) {
        // A REJECTED code (as opposed to a THROTTLED attempt) is recorded into the existing closed auth-signal
        // vocabulary (recovery-code-invalid), not a parallel one. The generic client response and the
        // no-oracle property are unchanged.
        await this.recordAuthSignal("recovery-code-invalid");
        // FAILURE: audit it (a failed recovery attempt is a security event a reviewer cares about), and signal
        // abuse so repeated failures page someone (the router decides whether to fire based on the signal).
        //
        // THE ROW NAMES NO ACTOR. No identity is verified on a failure, so the actor fields are null, matching
        // how scheduler-do-routing-identity.ts writes a failed passkey login. POST /admin/auth/recovery is
        // UNAUTHENTICATED, so `email` on this branch is a string the caller typed and nothing has verified
        // that they are that person, or that the address belongs to this account at all. Recording it as the
        // actor would let an unauthenticated caller from the public internet choose the name the
        // tamper-evident chain records as the ACTOR of a break-glass attempt, with the console rendering that
        // name beside an action whose own label reads "Recovery code used".
        //
        // This mirrors routeRecoveryAlert, which carries the email on a successful use and stays generic on a
        // failure: a failed attempt's email is an unverified guess that must not be echoed as if it were a
        // real account.
        //
        // NOTHING DIAGNOSABLE IS LOST. The row keeps the source IP and the recovery method; `recovery-code-invalid`
        // (and `recovery-ratelimited` above) already count the class into the bounded auth-signal vocabulary the
        // pack reads; and the SUCCESS row below is untouched, because there the code match is what verifies the
        // identity. The generic 401, the no-oracle property and the uniform timing are all unchanged: this
        // writes a different value into a record the caller can never read.
        await this.appendRecoveryFailureAudit(ip, "failed");
        return { ok: false, alert: "recovery-code-abuse" };
      }
      // SUCCESS: mark exactly the matched code consumed (single use) and persist the record before minting the
      // session, so a crash after the mint can never leave the code reusable.
      record.codes[result.index]!.consumed = true;
      await this.state.storage.put(this.recoveryKey(email), record);
      // Resolve the role the SAME way every other path does: by the STABLE subject the recovered session will
      // authorise on. A recovered session is a passkey-class session, so its subject is passkeySubject(email);
      // resolveBoundEntry returns the bound entry (or binds a pending/legacy email grant on this first auth,
      // exactly as the next authenticated request would), with lazy expiry applied. A recovered user with no
      // grant of any kind resolves to viewer (never an elevation).
      const mine = await this.resolveBoundEntry(passkeySubject(email), email);
      const role = this.effectiveRole(mine, Date.now());
      // Mint a NORMAL session token under the SESSION signing key (the same in-DO key + signSession the passkey
      // login uses, deliberately NOT the recovery key that verified the code above), so a recovered
      // session authorises as a passkey session downstream and carries its own TTL. It is a passkey-class
      // session (method "passkey", subject passkeySubject(email)) marked recovered, so step-up asks it for a fresh
      // passkey assertion (stepUpCheck). It carries the email's CURRENT session epoch (a valid, non-revoked session).
      // A recovery sign-in from a browser that already holds a session ends that session first.
      await this.revokePresentedSession(body.priorToken, Date.now());
      const token = await this.mintSessionRecorded(await this.sessionSigningKey(), { method: "passkey", email, subject: passkeySubject(email), recovered: true, epoch: await this.getSessionEpoch(email) }, Date.now(), { sourceIp: typeof body.ip === "string" ? body.ip : null, userAgent: typeof body.userAgent === "string" ? body.userAgent : null });
      const remaining = remainingCount(record);
      // AUDIT the successful recovery and signal recovery-code-used so a successful break-glass sign-in is
      // loud (the router fires the alert).
      await this.appendAudit({
        actorEmail: email,
        actorMethod: "recovery",
        sourceIp: ip,
        action: "recovery-code-used",
        outcome: "success",
        target: { kind: "access-policy" },
      });
      // ROSTER-BOUND ENROLMENT PROMPT. The flag is the console's instruction to walk the user straight into
      // enrolling a fresh passkey, which is how a single-use code becomes a standing credential. It is now
      // the roster's answer rather than a constant.
      //
      // IT IS A HINT, AND THE AUTHORITY IS ELSEWHERE, DELIBERATELY. The enrolment itself is refused by the
      // self-add arm of resolveRegistrationAuthorisation, which re-reads the roster at the moment of the
      // registration. Deciding it only here would have bound the answer to a read taken at CONSUMPTION time,
      // and the two are separate requests: a role deleted in between would leave a stale "yes" the console
      // would act on. Deciding it only there would leave the console offering a button the route refuses,
      // which is a worse ticket than not offering it. Both, and the enforcing one is the later read.
      //
      // The whole recovery SIGN-IN is deliberately NOT gated on this. An off-roster consumption still mints
      // its session, because that session resolves through the same resolveBoundEntry every other path uses
      // and lands on viewer, conferring nothing the roster does not already grant, while refusing it outright
      // would invent a lockout: the person whose role row was deleted in error is exactly who a break-glass
      // is for, and they would have no way to reach anybody. What is closed is the conversion of a spent
      // secret into a permanent one.
      const enrolPasskey = !rosterRefusesEnrolment(await this.rosterMembership(email));
      return { ok: true, email, token, role, remaining, enrolPasskey };
    }

    // appendRecoveryFailureAudit writes a failed or throttled recovery attempt through the fold (audit-fold.ts):
    // one row per source (an IPv6 /64) and outcome per minute, carrying the attempts it stands for, and at most
    // RECOVERY_FOLD_ROWS_PER_WINDOW such rows a minute from all sources, inside the sign-in hourly ceiling it shares
    // with the authn fold, plus overflow rows with no source: one per outcome a minute, or an hour once the ceiling is reached.
    // The route is UNAUTHENTICATED, so a row per attempt would let any caller push the retained chain out.
    async appendRecoveryFailureAudit(ip: string | null, outcome: "failed" | "denied"): Promise<void> {
      const draft: AuditDraft = { actorEmail: null, actorMethod: "recovery", sourceIp: ip, action: "recovery-code-used", outcome, target: { kind: "authn-attempt", ceremony: "recovery", attempts: 1 } };
      const folds = await auditFoldsFor(this.state);
      const fold = folds.recovery;
      const { writes } = fold.take(`${outcome}|${recoveryFoldSource(ip)}`, draft, auditFoldNow());
      await saveAuditFolds(this.state.storage, folds);
      for (const w of writes) await this.appendAudit(fold.finish(w));
    }

    // recoveryRemaining reports the UNCONSUMED count for ONE email (the router passes the caller's OWN verified
    // email, so a caller can never read another user's count). An absent/garbled email or no record yields 0.
    async recoveryRemaining(rawEmail: string | null): Promise<{ remaining: number; low: boolean }> {
      const email = this.normaliseEmail(rawEmail);
      if (!email) return { remaining: 0, low: true };
      const record = await this.getRecoveryRecord(email);
      const remaining = remainingCount(record);
      // low binds to RECOVERY_CODES_LOW_THRESHOLD; a record that exists but is exhausted, or no record at all,
      // both read low so the console prompts a regenerate.
      return { remaining, low: remaining <= RECOVERY_CODES_LOW_THRESHOLD };
    }

    // recoveryRateAllow checks the two hard recovery buckets (per email and source group, per IP) and returns whether the
    // attempt is admitted. It FAILS CLOSED: if rateCheck throws (the limiter's own store is unavailable), the
    // attempt is DENIED, the opposite of the fail-open per-caller limiter (rateLimited), because a guessing attack must never
    // benefit from an unavailable limiter on this high-value route. Both buckets must pass. Every request with no
    // source IP (a local request) shares the one `ip:none` bucket, so IP-less requests stay bounded like any source,
    // and its email key carries the source group "none".
    async recoveryRateAllow(emailKey: string, ipKey: string | null): Promise<boolean> {
      try {
        // A NEW email row is written only after its source group passes the per-IP bucket, so one source adds at most
        // RECOVERY_RATE_MAX_PER_IP email rows per window. A fresh bucket always admits: no verdict changes.
        const ipDenied = async (k: string): Promise<boolean> => {
          if ((await this.recoveryRateCheck(k, RECOVERY_RATE_MAX_PER_IP)).allowed) return false;
          await recordCeremonyFault(this.state.storage, "recovery-denied-ip-bucket");
          return true;
        };
        const ipFirst = ipKey !== null && !(await this.recoveryRateRowLive(emailKey));
        if (ipFirst && ipKey !== null && (await ipDenied(ipKey))) return false;
        const emailVerdict = await this.recoveryRateCheck(emailKey, RECOVERY_RATE_MAX_PER_EMAIL);
        // The three ways this route denies -- the per-EMAIL-and-source bucket (this account is being sprayed from one source), the
        // per-IP bucket (a whole office behind one NAT locking itself out) and the limiter's own store failing
        // CLOSED (nothing is wrong with the codes at all) -- are recorded under distinct fault names here so
        // they are diagnosable from the pack. The caller's verdict, the audit row and the generic client
        // response are all the same regardless (no oracle is created): the bucket class is recorded pack-side
        // only, and never the email, IP, prefix or code.
        if (!emailVerdict.allowed) {
          await recordCeremonyFault(this.state.storage, "recovery-denied-email-bucket");
          return false;
        }
        if (ipKey !== null && !ipFirst && (await ipDenied(ipKey))) return false;
        return true;
      } catch (e) {
        log("error", `recovery rate-check unavailable, failing closed (attempt denied): ${(e as Error).message}`);
        await recordCeremonyFault(this.state.storage, "recovery-limiter-unavailable");
        return false;
      }
    }

    // recoveryRateRowLive reports whether a bucket has an unexpired window; it throws on a storage fault.
    async recoveryRateRowLive(key: string): Promise<boolean> {
      const cur = await this.state.storage.get<RateWindow>(`${RECOVERY_RATE_PREFIX}${key}`);
      return cur !== undefined && Date.now() - cur.windowStart < RECOVERY_RATE_WINDOW_MS;
    }

    // recoveryRateCheck is a fixed-window counter in a SEPARATE `recovery-rate:` namespace (so it never
    // collides with the per-caller or per-IP sign-in buckets), with the recovery window + the supplied cap. It
    // is the same cheap read-modify-write as rateCheck; kept distinct so the recovery caps and window cannot
    // drift into the general limiter. It THROWS on a storage fault (so recoveryRateAllow can fail closed),
    // unlike rateCheck which never throws.
    async recoveryRateCheck(key: string, max: number): Promise<{ allowed: boolean }> {
      const now = Date.now();
      const storageKey = `${RECOVERY_RATE_PREFIX}${key}`;
      const cur = (await this.state.storage.get<RateWindow>(storageKey)) ?? null;
      if (cur === null || now - cur.windowStart >= RECOVERY_RATE_WINDOW_MS) {
        await this.state.storage.put(storageKey, { windowStart: now, count: 1 } satisfies RateWindow);
        return { allowed: true };
      }
      if (cur.count + 1 > max) return { allowed: false };
      cur.count += 1;
      await this.state.storage.put(storageKey, cur);
      return { allowed: true };
    }

    // recoveryBreakGlassVerdict answers the ONLY question the lockout pre-flight and the break-glass-token
    // dispose gate actually need: is there, RIGHT NOW, a banked recovery code that would sign someone back in
    // AS AN OWNER. It re-derives the answer from live state on every call rather than relying on a write-once
    // latch set at mint time, which would stay true after every code was consumed, after that Owner was
    // demoted, after the record was deleted, and after the key the codes were hashed under was gone. That kind
    // of latch feeds buildDisposeBootstrapToken, which tells the operator "it is now safe to dispose of it"
    // about the ADMIN_TOKEN, and gates setBreakGlassTokenRetired, so a factor that does not work must never be
    // able to authorise destroying the only credential that did.
    //
    // Every condition is re-derived from live state on every call, and NO CODE IS CONSUMED:
    //  1. OWNER NOW. Only a PASSKEY-BOUND Owner row counts, re-resolved from the role table through
    //     effectiveRole (so a lapsed temporary elevation is not an Owner). This mirrors recoveryRecover, which
    //     resolves the recovered session's authority via resolveBoundEntry(passkeySubject(email)): an
    //     Access-bound Owner's codes recover to viewer, which is not a way back in.
    //  2. RECORD PRESENT AND PARSEABLE for that Owner's email (isRecoveryRecordShaped).
    //  3. AT LEAST ONE UNCONSUMED CODE (remainingCount > 0).
    //  4. KEY CONTINUITY: the record was minted under the key the engine would verify it with. Preferred
    //     evidence is the record's own keyProof witness, recomputed under the current key. Records minted
    //     before that field existed fall back to the key timeline (recoveryKeyMintedUnderLiveKey below).
    //
    // The reason is a CLOSED enum of coarse, redaction-safe verdict names (never an email, a count, a code, a
    // hash or a key). It exists so a "not ready" verdict is actionable: a pre-flight that cries wolf with no
    // remedy is its own harm, and "you have no unconsumed codes" and "your codes predate a key rotation" have
    // opposite remedies (regenerate, versus regenerate AND understand that a sign-out destroyed them).
    async recoveryBreakGlassVerdict(): Promise<{ ready: boolean; reason: RecoveryBreakGlassReason }> {
      const now = Date.now();
      const entries = await this.listRoleEntries();
      const ownerEmails: string[] = [];
      for (const e of entries) {
        const email = typeof e.email === "string" ? e.email.trim().toLowerCase() : "";
        if (email.length === 0) continue;
        if (e.subject !== passkeySubject(email)) continue;
        if (this.effectiveRole(e, now) !== "owner") continue;
        if (!ownerEmails.includes(email)) ownerEmails.push(email);
      }
      if (ownerEmails.length === 0) return { ready: false, reason: "no-passkey-bound-owner" };
      // Read both key records ONCE for the whole scan; neither value is returned, logged or compared against
      // anything a caller supplied.
      const keyRec = await this.state.storage.get<{ key?: string; createdAt?: string; adoptedFromSessionKey?: boolean; sessionKeyCreatedAt?: string }>(RECOVERY_SIGNING_KEY_KEY);
      const sessionRec = await this.state.storage.get<{ key?: string; createdAt?: string }>(PASSKEY_SESSION_KEY_KEY);
      // The most informative failure across the Owners is reported, so an account with one Owner holding an
      // exhausted set and another holding none says "no unconsumed codes" rather than "no record". Order is
      // least-informative first; a later Owner can only raise it.
      const RANK: RecoveryBreakGlassReason[] = ["no-recovery-record", "unparseable-recovery-record", "no-unconsumed-codes", "recovery-codes-orphaned-from-key"];
      let worst: RecoveryBreakGlassReason = "no-recovery-record";
      for (const email of ownerEmails) {
        const raw = await this.state.storage.get<unknown>(this.recoveryKey(email));
        if (raw === undefined || raw === null) continue; // stays at no-recovery-record
        if (!isRecoveryRecordShaped(raw)) {
          if (RANK.indexOf("unparseable-recovery-record") > RANK.indexOf(worst)) worst = "unparseable-recovery-record";
          continue;
        }
        if (remainingCount(raw) <= 0) {
          if (RANK.indexOf("no-unconsumed-codes") > RANK.indexOf(worst)) worst = "no-unconsumed-codes";
          continue;
        }
        if (!(await this.recoveryRecordKeyLive(raw, keyRec, sessionRec))) {
          if (RANK.indexOf("recovery-codes-orphaned-from-key") > RANK.indexOf(worst)) worst = "recovery-codes-orphaned-from-key";
          continue;
        }
        return { ready: true, reason: "ok" };
      }
      return { ready: false, reason: worst };
    }

    // recoveryRecordKeyLive is condition 4: would a code from this record still verify under the key the
    // engine would verify it with? Two independent routes, tried in order of strength.
    //
    // PROOF (records minted with a keyProof witness): recompute the witness under the key recoverySigningKey
    // would hand verifyCode and compare. Equal witnesses mean identical key bytes, so a banked code verifies;
    // different witnesses mean it cannot. This is a demonstration, not an inference, and it is what the
    // account-level latch should always have been.
    //
    // TIMELINE (records that predate the witness): a record was minted under whatever key was live at its
    // generatedAt, so it survives exactly when that key is still the one in force.
    //  - A recovery key GENERATED fresh (not adopted) is in force from its createdAt: the record survives iff
    //    it was generated at or after that. An older record was minted under something that is gone, which is
    //    the shape of an account that ran terminate-all under the pre-split code: its session key was deleted
    //    and a fresh recovery key materialised over the top, so the codes read present, unconsumed and
    //    countable while being permanently dead.
    //  - A recovery key ADOPTED from the session key carries the adopted bytes' OWN birth date
    //    (sessionKeyCreatedAt): the record survives iff it was generated at or after that. This is the
    //    migration path and it must NOT read as orphaned, because adoption copies the exact bytes forward and
    //    every stored hash keeps verifying.
    //  - An adoption written before that stamp existed is dated only by the session key record itself: the
    //    record survives iff that record is STILL present, STILL byte-identical to the adopted key (so it was
    //    never rotated since) and no younger than the recovery record.
    //  - No recovery key materialised at all, for a record with no keyProof, means recoverySigningKey will copy
    //    the session key on first use if that key is valid: the record survives iff it is valid and no younger
    //    than the record. With no valid session key a fresh key is drawn, under which nothing verifies.
    // Anything not covered reads NOT live. An unprovable way back in is not a way back in, and the cost of the
    // two mistakes is not symmetric: a false "ready" told an operator to destroy their last credential.
    async recoveryRecordKeyLive(
      record: RecoveryRecord,
      keyRec: { key?: string; createdAt?: string; adoptedFromSessionKey?: boolean; sessionKeyCreatedAt?: string } | undefined,
      sessionRec: { key?: string; createdAt?: string } | undefined,
    ): Promise<boolean> {
      const generatedMs = Date.parse(record.generatedAt);
      if (!Number.isFinite(generatedMs)) return false; // an undateable record cannot be placed on the timeline
      if (typeof record.keyProof === "string" && record.keyProof.length > 0) {
        try {
          const live = await this.recoverySigningKey();
          if (!isRecoverySigningKeyUsable(live)) return false;
          return (await recoveryKeyProof(live)) === record.keyProof;
        } catch {
          return false; // a key too short to import cannot verify anything
        }
      }
      const notOlderThan = (stamp: unknown): boolean => {
        if (typeof stamp !== "string" || stamp.length === 0) return false;
        const ms = Date.parse(stamp);
        return Number.isFinite(ms) && generatedMs >= ms;
      };
      const keyMaterialised = keyRec !== undefined && typeof keyRec.key === "string" && keyRec.key.length > 0;
      // No key record and this record has no keyProof: the copy rule in recoverySigningKey applies when the
      // session key decodes to a usable key, so the record is live iff that key is no younger than it.
      const sessionValid = typeof sessionRec?.key === "string" && /^[A-Za-z0-9_-]+$/.test(sessionRec.key) && Math.floor((sessionRec.key.length * 6) / 8) >= RECOVERY_SIGNING_KEY_MIN_BYTES;
      if (!keyMaterialised) return sessionValid && notOlderThan(sessionRec?.createdAt);
      if (keyRec?.adoptedFromSessionKey !== true) return notOlderThan(keyRec?.createdAt);
      if (typeof keyRec.sessionKeyCreatedAt === "string") return notOlderThan(keyRec.sessionKeyCreatedAt);
      const stillTheSameSessionKey = typeof sessionRec?.key === "string" && sessionRec.key === keyRec.key;
      return stillTheSameSessionKey && notOlderThan(sessionRec?.createdAt);
    }

    // getPasskeyCred / putPasskeyCred read and write one credential record by its base64url id.
    async getPasskeyCred(credIdB64: string): Promise<PasskeyCred | undefined> {
      return this.state.storage.get<PasskeyCred>(`${PASSKEY_CRED_PREFIX}${credIdB64}`);
    }
    async putPasskeyCred(cred: PasskeyCred): Promise<void> {
      await this.state.storage.put(`${PASSKEY_CRED_PREFIX}${cred.credentialId}`, cred);
    }

    // recordPasskeyAssertion stamps the usability witness. Call it, and only call it, on the success side of a
    // verifyAssertion: at that point a signature over server-chosen challenge bytes has verified under this
    // credential's stored public key, so the private half provably existed a moment ago. The stamp is a record
    // of that proof. Every other field on a PasskeyCred is inert to the destruction of the authenticator, so a
    // dead credential can otherwise keep answering as enrolled indefinitely.
    //
    // THE WRITE IS UNCONDITIONAL, and that is the whole point. Writing only when `result.newSignCount !==
    // record.signCount` would miss it: platform passkeys routinely never advance the counter (see the
    // clone-detection carve-out in admin/passkey.ts, which exists because zero-to-zero is the common healthy
    // case), so a witness gated on the counter changing would be blind to precisely the authenticators
    // signCount is already blind to -- a second inference wearing a proof's clothes. So this absorbs the
    // signCount persistence too: one put, both facts, on every verified assertion.
    async recordPasskeyAssertion(cred: PasskeyCred, newSignCount: number, via: PasskeyAssertionCeremony): Promise<void> {
      await this.ensurePasskeyWitnessSince();
      await this.putPasskeyCred({ ...cred, signCount: newSignCount, lastAssertedAt: nowMillisISO(), lastAssertedVia: via });
    }

    // ensurePasskeyWitnessSince records, ONCE per DO, the first moment this account ran witness-carrying
    // passkey code. Without it the absence of `lastAssertedAt` is two different facts wearing one spelling:
    // "this credential has never been demonstrated" and "this credential is older than the witness, so
    // nothing is known either way". That ambiguity is what would make a future gate cry wolf on every
    // pre-existing credential in the fleet, so the disambiguator is written now, alongside the stamp, rather
    // than being reconstructed later from deploy dates the DO cannot see.
    //
    // It is set by whichever witness-carrying path runs first (a registration or a verified assertion), so it
    // is always at or before the createdAt of any credential enrolled after this code landed. A credential
    // with `createdAt > witnessSince` and no `lastAssertedAt` has genuinely never been asserted; an older one
    // is simply unknown. An account that neither registers nor asserts never sets it, and that is correct:
    // nothing is known there, and the record says so rather than guessing.
    async ensurePasskeyWitnessSince(): Promise<void> {
      const existing = await this.state.storage.get<string>(PASSKEY_WITNESS_SINCE_KEY);
      if (typeof existing === "string" && existing.length > 0) return;
      await this.state.storage.put(PASSKEY_WITNESS_SINCE_KEY, nowMillisISO());
    }

    async getPasskeyWitnessSince(): Promise<string | null> {
      const v = await this.state.storage.get<string>(PASSKEY_WITNESS_SINCE_KEY);
      return typeof v === "string" && v.length > 0 ? v : null;
    }

    // listPasskeyCredsForEmail returns every credential registered to an email. It loads ALL credential
    // records for the DO and filters in memory, so each call is O(total credentials), not O(creds for
    // this email). This rests on a bounded precondition: a single-tenant DO holds a team of well under a
    // hundred members each enrolling a handful of keys, so the full list stays small. An account with
    // many hundreds of members would make these scans costly; if that scale arrives, re-key the records
    // by an email-hash prefix (`${PASSKEY_CRED_PREFIX}${emailHash}:${credId}`) so this becomes a
    // per-email prefix scan. It feeds excludeCredentials at registration (so a key cannot be enrolled
    // twice) and allowCredentials at login (so the browser offers the right keys).
    async listPasskeyCredsForEmail(email: string): Promise<PasskeyCred[]> {
      const map = await this.state.storage.list<PasskeyCred>({ prefix: PASSKEY_CRED_PREFIX });
      const out: PasskeyCred[] = [];
      for (const c of map.values()) if (c.email === email) out.push(c);
      return out;
    }

    // listPasskeyCredentials returns a member's enrolled credentials in a REDACTED view (id +
    // advisory metadata; never a secret - the COSE public key is omitted as unnecessary). A caller
    // may list their OWN credentials; listing ANOTHER member's requires roles.write (the
    // people-management capability), re-resolved from the DO's own tables. The credentialId is a
    // base64url public identifier, redaction-safe.
    async listPasskeyCredentials(
      emailParam: string | null,
      caller: { method: AuthMethod; email: string | null; subject: string | null; groups: string[]; sourceIp?: string | null } | null,
    ): Promise<{ credentials: { credentialId: string; createdAt: string; aaguid: string; transports: string[]; alg: number; lastAssertedAt: string | null; lastAssertedVia: PasskeyAssertionCeremony | null }[]; witnessSince: string | null }> {
      const callerEmail = caller ? this.normaliseEmail(caller.email) : null;
      const target = this.normaliseEmail(emailParam ?? undefined) ?? callerEmail;
      // THE FALSE EMPTY. A caller that names no `?email=` and carries no email of its own has identified no
      // target. Answering that with an empty list would be BYTE-IDENTICAL to "this account holds none", so the
      // one read an operator would use to establish that an account carries no leftover credentials would
      // return the reassuring answer in exactly the case where nothing had been looked at. A bearer token is
      // exactly that caller: GET /whoami answers `email:null` for one, so an ADMIN_TOKEN sweep with no target
      // resolved would read a clean bill of health regardless of what credentials the estate actually holds.
      //
      // Refusing instead is the load-bearing choice: a 200 carrying an "I could not resolve a target" flag
      // would still read as an empty array to any client that does not check the flag, which recreates the
      // same ambiguity; a client cannot mistake a 400 for a clean account. The plain Error is the DO's
      // established validation-refusal mechanism (scheduler-do.ts fetch() maps it to 400 with this message).
      // No console path regresses: the console only calls this without an email from a cookie session, which
      // always has one.
      if (!target) throw new Error("passkey credential listing needs an email: this caller has none of its own, so name one with ?email=, or read the whole account with GET /admin/passkey/credentials/all");
      if (target !== callerEmail) await this.requireCapabilityResolved(caller, "roles.write");
      const creds = await this.listPasskeyCredsForEmail(target);
      // lastAssertedAt/lastAssertedVia ride along in the redacted view, and witnessSince rides with them
      // because neither is readable alone: a null stamp on a credential older than witnessSince says nothing,
      // and a null stamp on a newer one says the key has never been demonstrated. Both are timestamps and an
      // enum, so the view stays redaction-safe. This is the operator-facing surface of the witness, and today
      // it is its ONLY consumer: no verdict reads it.
      return {
        credentials: creds.map((c) => ({
          credentialId: c.credentialId,
          createdAt: c.createdAt,
          aaguid: c.aaguid,
          transports: c.transports,
          alg: c.alg,
          lastAssertedAt: typeof c.lastAssertedAt === "string" ? c.lastAssertedAt : null,
          lastAssertedVia: c.lastAssertedVia === "login" || c.lastAssertedVia === "stepup" ? c.lastAssertedVia : null,
        })),
        witnessSince: await this.getPasskeyWitnessSince(),
      };
    }

    // listAllPasskeyCredentialsForAccount answers the question no read in this engine could answer:
    // WHICH CREDENTIALS EXIST AT ALL. Every other surface is keyed by email (listPasskeyCredentials falls back
    // to the CALLER's own email when none is given), so establishing that an account is clean required already
    // knowing which emails to ask about, which is precisely what you do not know when the residue you are
    // looking for is a credential whose member is gone.
    //
    // WHY THIS REPORTS RATHER THAN REVOKING ON deleteRole. deleteRole does not touch `passkeyCred:` records, so
    // a removed member's credentials outlive their role. The tempting approach is to have deleteRole revoke
    // them. That would be WRONG, and not as a matter of taste: groupRoleFor (scheduler-do-rbac.ts) confers a
    // role from IdP GROUP CLAIMS with no `role:` row involved at all, so an email with no entry in the role
    // table can still be a fully legitimate operator. Destroying their credential when their row is deleted
    // would lock out a real user whose authority never depended on that row. The inverse of "harmless because
    // authorisation fails elsewhere" applies: it would be HARMFUL because authorisation SUCCEEDS elsewhere.
    //
    // So this reports rather than deletes, and it reports the fact honestly. `hasRoleEntry` is exactly what it
    // says: whether the credential's email has a row in the role table or an unexpired pending invite. It is
    // deliberately NOT called `orphaned`, because a group-mapped operator reads false here and is not an
    // orphan. A human or a teardown script decides what to do; nothing is destroyed on an inference.
    //
    // Authority: roles.write, the people-management capability that reading ANOTHER member's credentials
    // already requires. An account-wide read is strictly broader than a per-email one, so it cannot be
    // cheaper. Redaction-safe throughout: ids, timestamps, advisory metadata and the witness, never a key.
    async listAllPasskeyCredentialsForAccount(
      caller: { method: AuthMethod; email: string | null; subject: string | null; groups: string[]; sourceIp?: string | null } | null,
    ): Promise<{ credentials: { credentialId: string; email: string; createdAt: string; aaguid: string; transports: string[]; alg: number; lastAssertedAt: string | null; lastAssertedVia: PasskeyAssertionCeremony | null; hasRoleEntry: boolean }[]; witnessSince: string | null }> {
      await this.requireCapabilityResolved(caller, "roles.write");
      const now = Date.now();
      const [entries, pending] = await Promise.all([this.listRoleEntries(), this.listPendingEntries()]);
      const known = new Set<string>();
      for (const e of entries) if (e.email) known.add(e.email.trim().toLowerCase());
      for (const p of pending) {
        if (!p.email) continue;
        // An EXPIRED pending invite is not a way in, so it does not make a credential look accounted for. Gate
        // on the expiry itself, not on the resolved role: effectiveRole never returns null, so testing for
        // that would never skip an expired invite, and testing `!== "viewer"` would incorrectly drop
        // legitimate unexpired viewers out of the accounted-for set. listSignInFactors gates the same way for
        // the same reason.
        if (this.isExpired(p, now)) continue;
        known.add(p.email.trim().toLowerCase());
      }
      const map = await this.state.storage.list<PasskeyCred>({ prefix: PASSKEY_CRED_PREFIX });
      const credentials = [...map.values()].map((c) => ({
        credentialId: c.credentialId,
        email: c.email,
        createdAt: c.createdAt,
        aaguid: c.aaguid,
        transports: c.transports,
        alg: c.alg,
        lastAssertedAt: typeof c.lastAssertedAt === "string" ? c.lastAssertedAt : null,
        lastAssertedVia: c.lastAssertedVia === "login" || c.lastAssertedVia === "stepup" ? c.lastAssertedVia : null,
        hasRoleEntry: known.has((c.email ?? "").trim().toLowerCase()),
      }));
      credentials.sort((a, b) => (a.email === b.email ? a.createdAt.localeCompare(b.createdAt) : a.email.localeCompare(b.email)));
      return { credentials, witnessSince: await this.getPasskeyWitnessSince() };
    }

    // revokePasskeyCredential deletes one WebAuthn credential (the theft/loss revocation).
    // Authority: a caller may revoke their OWN credential (the credential's email is the caller's);
    // revoking ANOTHER member's requires roles.write, and revoking a credential belonging to an Owner
    // requires the caller to BE an Owner (requireNotOwnerEscalation, so an access-admin cannot lock an
    // Owner out of the passkey path). AVAILABILITY GUARD: the last credential of the SOLE Owner is
    // refused (an Owner must keep at least one in-app factor, or recover via Access/recovery codes -
    // never zero passkeys while the sole Owner). Revoking an absent credential is an idempotent no-op.
    // Audited on success; bumps the member's session epoch so sessions predating the revocation stop
    // verifying.
    async revokePasskeyCredential(
      req: { credentialId?: string },
      caller: { method: AuthMethod; email: string | null; subject: string | null; groups: string[]; sourceIp?: string | null } | null,
    ): Promise<{ deleted: boolean }> {
      const credId = typeof req.credentialId === "string" ? req.credentialId : "";
      if (!credId) throw new Error("credentialId required");
      const cred = await this.getPasskeyCred(credId);
      if (cred === undefined) return { deleted: false }; // idempotent
      const callerEmail = caller ? this.normaliseEmail(caller.email) : null;
      const selfRevoke = callerEmail !== null && cred.email === callerEmail;
      const now = Date.now();
      const entries = await this.listRoleEntries();
      const pending = await this.listPendingEntries();
      const targetEntry = entries.find((e) => e.email === cred.email) ?? pending.find((p) => p.email === cred.email);
      const targetIsOwner = this.effectiveRole(targetEntry, now) === "owner";
      if (!selfRevoke) {
        const resolved = await this.requireCapabilityResolved(caller, "roles.write");
        this.requireNotOwnerEscalation(resolved.role, false, targetIsOwner);
      }
      if (targetIsOwner && this.countOwners(entries, pending, now) === 1) {
        const remaining = (await this.listPasskeyCredsForEmail(cred.email)).length;
        if (remaining <= 1) {
          // THE LOCK-OUT GUARD, RECORDED. This throws a plain Error and answers 400, bypassing the AuthError
          // funnel, so this records the refusal explicitly -- without it, a lost-device revoke refused by this
          // guard and one refused by a malformed credential id would be indistinguishable on the engine side,
          // leaving the operator locked out of their own console with no evidence of why the revoke would not
          // take.
          await recordAuthzRefusal(this.state.storage, "last-passkey-guard");
          // The LOCKOUT-PREVENTION check is a policy guardrail, so it counts on the route x reason ledger too
          // ({rbac-guardrail, guardrail}: last owner, reserved capability, a lockout-prevention check). The
          // rate is the diagnosis: an operator hammering Revoke on a key they no longer hold, refused every
          // time, is a lockout in progress.
          await recordAdminRefusal(this.state.storage, "rbac-guardrail", "guardrail");
          throw new Error("cannot revoke the last passkey of the sole Owner; enrol another key or appoint a second Owner first");
        }
      }
      const deleted = await this.state.storage.delete(`${PASSKEY_CRED_PREFIX}${credId}`);
      if (deleted) {
        // Revoking an authentication factor terminates sessions that predate it: the bumped epoch is folded
        // into the session MAC, so an older cookie fails verify on its next request.
        await this.bumpSessionEpoch(cred.email);
        await this.appendAudit({
          actorSubject: caller ? caller.subject : null,
          actorEmail: caller?.email ? caller.email : null,
          actorMethod: caller ? caller.method : "access",
          sourceIp: caller?.sourceIp ?? null,
          action: "passkey-credential-revoke",
          outcome: "success",
          target: { kind: "access-policy" },
        });
      }
      return { deleted };
    }

    // putPasskeyChallenge stores a single-use challenge under its scope with a short TTL. consumeChallenge
    // loads it, deletes it (single-use, even under a concurrent replay since the DO is single-threaded),
    // and returns the stored value ONLY when it is present and unexpired; an absent or expired challenge
    // returns null (the caller maps that to the coarse "challenge" rejection). The delete happens BEFORE
    // the value is returned to the verifier, so a challenge can authorise at most one finish.
    async putPasskeyChallenge(scope: string, challengeB64: string, now: number): Promise<void> {
      const rec: PasskeyChallenge = { challenge: challengeB64, scope, createdAt: now, expiresAt: now + CHALLENGE_TTL_MS };
      await this.state.storage.put(`${PASSKEY_CHALLENGE_PREFIX}${scope}`, rec);
    }
    async consumeChallenge(scope: string, now: number): Promise<string | null> {
      const key = `${PASSKEY_CHALLENGE_PREFIX}${scope}`;
      const rec = await this.state.storage.get<PasskeyChallenge>(key);
      if (rec === undefined) return null;
      // Single-use: delete first so a concurrent or replayed finish cannot reuse it.
      await this.state.storage.delete(key);
      if (typeof rec.expiresAt !== "number" || rec.expiresAt <= now) return null; // expired
      if (typeof rec.challenge !== "string" || rec.challenge.length === 0) return null;
      return rec.challenge;
    }

    // sweepAndBoundLoginChallenges keeps the stored login-challenge set bounded so an unauthenticated
    // login/begin flood cannot grow DO storage without limit (each login challenge is consumed only by a
    // matching finish an attacker never sends). It runs at the start of every login/begin: it lists the
    // `login:` challenges, deletes any that have EXPIRED, and if the survivors still exceed
    // PASSKEY_LOGIN_CHALLENGE_CAP it evicts the OLDEST ones (by createdAt) down to the cap. It touches only
    // the login-challenge family (registration challenges are one-per-email and the per-IP limiter bounds the
    // begin rate). It is best-effort housekeeping, not a security control on its own; it never throws so a
    // sweep hiccup cannot fail a begin.
    async sweepAndBoundLoginChallenges(now: number): Promise<void> {
      const loginPrefix = `${PASSKEY_CHALLENGE_PREFIX}login:`;
      const map = await this.state.storage.list<PasskeyChallenge>({ prefix: loginPrefix });
      const live: Array<{ key: string; createdAt: number }> = [];
      for (const [key, rec] of map) {
        const expired = !rec || typeof rec.expiresAt !== "number" || rec.expiresAt <= now;
        if (expired) {
          await this.state.storage.delete(key);
          continue;
        }
        live.push({ key, createdAt: typeof rec.createdAt === "number" ? rec.createdAt : 0 });
      }
      if (live.length <= PASSKEY_LOGIN_CHALLENGE_CAP) return;
      // Still over the cap after expiry: evict the oldest survivors. Sort oldest-first and delete the
      // overflow so the newest (most likely to still be completed) are kept.
      live.sort((a, b) => a.createdAt - b.createdAt);
      const overflow = live.length - PASSKEY_LOGIN_CHALLENGE_CAP;
      for (let i = 0; i < overflow; i++) await this.state.storage.delete(live[i]!.key);
      // LIVE (unexpired) login challenges evicted by the cap fail with the same generic "challenge" reason an
      // expiry gives, so a begin flood that pushes real users' challenges out is otherwise indistinguishable
      // from ordinary sign-in failures. Record it so the two are diagnosable apart. Best-effort and never
      // throwing (this sweep must never fail a begin).
      await recordCeremonyFault(this.state.storage, "passkey-challenge-evicted");
    }

    // mintRegistrationInvite stores a single-use, email-BOUND, TTL'd registration invite and returns its
    // token. It is called from setRole at the COMMIT point when an Owner/access-admin grants a role to an
    // email that has NO passkey credential yet (so the granted person can enrol their first key), and the
    // token is embedded by the router in the role-invite email's registration link. The bound email is the
    // canonical email the grant just persisted (never a client claim). Returns null when the email already
    // has a credential (no invite is needed, the person can self-add) so setRole only mints when enrolment is
    // actually pending.
    async mintRegistrationInvite(email: string, now: number): Promise<string | null> {
      const existing = await this.listPasskeyCredsForEmail(email);
      if (existing.length > 0) return null; // already enrolled: no invite needed (self-add covers a 2nd key)
      const token = randomInviteToken();
      const rec: PasskeyInvite = { email, createdAt: now, expiresAt: now + INVITE_TTL_MS };
      await this.state.storage.put(`${PASSKEY_INVITE_PREFIX}${token}`, rec);
      return token;
    }
  };
}
