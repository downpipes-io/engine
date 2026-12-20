// Deploy-time key provisioning (the front-loaded deploy, owner feedback:
// "design this to be front loaded with everything it needs").
//
// Run by scripts/deploy.sh on a FRESH deployment (when SIGNER_PRIVATE is not yet
// set): it generates the full default key set ON THE DEPLOYER'S OWN MACHINE —
// the signer, the break-glass recipient, AND, unless --break-glass-only is
// passed, the operational read-back pair (it is what lets the engine PROVE
// backups restore on its own: scheduled restore tests and drills, and scheduled
// retention pruning; without it an in-console restore or prune still works when
// the operator supplies identity.key in the browser). Which of the two postures deploy.sh asks for is the
// operator's choice at install, defaulting to break-glass-only. Byte
// formats are identical to the console's in-browser ceremony
// (console/src/keygen.ts), and the custody story strengthens: the break-glass
// private key is born on the operator's machine during their own deploy and
// never transits a browser tab, the vendor, or the engine. The script writes:
//
//   <out>/identity.key          the break-glass PRIVATE key (KEEP OFFLINE)
//   <out>/recovery-sheet.txt    the printable sheet (fingerprints, custody notes)
//   <out>/recipient.pub         the break-glass PUBLIC key (safe to keep anywhere)
//   <out>/signer.pub            the signer PUBLIC key (safe to keep anywhere)
//   <out>/.staging/             the values deploy.sh pipes into
//                               `wrangler secret put`, deleted by deploy.sh
//                               immediately after the puts land
//
// With --operational-only it generates JUST the operational pair into .staging
// (the upgrade path for an engine deployed break-glass-only): new runs wrap to
// it from the next tick; runs sealed before it existed stay break-glass-only.
//
// With --break-glass-only it generates the SAME set MINUS the operational pair: no
// operational-*.b64 in .staging, no operational fingerprint on the sheet, and a
// POSTURE section that states restore proof is off. A key that is generated and
// then declined still existed on this machine for the length of the run, and the
// sheet the operator files away would name a posture the engine does not hold. So
// a terminal deploy can land in strict break-glass-only custody rather than only
// in the two-recipient posture. Until this flag existed the script made the
// choice for the operator: it printed the resulting posture on the sheet, but it
// never offered the other one, and the console's first-run ceremony did (its
// carousel offers both with no default selection). deploy.sh installs the
// OPERATIONAL_RETIRED marker on this path so the NEXT deploy does not silently
// reverse the choice, which is the same marker the Keys screen's switch leaves.
//
// With --config-wrap-key-only it generates JUST the config wrap key into .staging
// (the top-up path for an engine deployed before the ceremony minted one).
//
// The engine never sees identity.key. There is no upload path for it anywhere.

import { existsSync, mkdirSync, writeFileSync, chmodSync } from "node:fs";
import { join } from "node:path";
import { webcrypto } from "node:crypto";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { x25519, ed25519 } from "@noble/curves/ed25519.js";
import { b64urlEncode, concat } from "../src/crypto/bytes.ts";
import { sha384 } from "../src/crypto/primitives.ts";

function randomBytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  webcrypto.getRandomValues(out);
  return out;
}

async function sha384Hex(data: Uint8Array): Promise<string> {
  const digest = await sha384(data);
  return [...digest].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// makeRecipient generates one hybrid recipient: x25519 scalar(32) || ML-KEM-1024
// seed(64) private; x25519 pub(32) || ML-KEM ek(1568) public. Identical bytes to
// the console ceremony's makeRecipient, so the Go offline tool and the engine
// read it as-is.
async function makeRecipient(): Promise<{ identity: Uint8Array; recipientPublic: Uint8Array; fingerprint: string }> {
  const xk = x25519.keygen();
  const mlkemSeed = randomBytes(64);
  const ek = ml_kem1024.keygen(mlkemSeed).publicKey;
  const identity = concat(xk.secretKey, mlkemSeed);
  const recipientPublic = concat(xk.publicKey, ek);
  return { identity, recipientPublic, fingerprint: "dpr1:" + (await sha384Hex(recipientPublic)) };
}

async function main(): Promise<void> {
  const args = process.argv.slice(2).filter((a) => a !== "");
  const operationalOnly = args.includes("--operational-only");
  // breakGlassOnly is the FRESH-install strict posture (deploy.sh's own default when nothing was chosen).
  // It is the exact opposite of operationalOnly, so passing both is a contradiction rather than a
  // precedence question, and it is refused instead of silently resolved: the two answers differ by whether
  // the engine can ever read the archives it writes. configWrapKeyOnly is a third, unrelated mode (the
  // top-up path below), and all three are mutually exclusive for the same reason.
  const breakGlassOnly = args.includes("--break-glass-only");
  const configWrapKeyOnly = args.includes("--config-wrap-key-only");
  // --posture-reason=<text>: HOW the posture was chosen, printed on the sheet. deploy.sh reaches
  // break-glass-only three ways (the flag, the prompt, or the default with no terminal) and passes
  // --break-glass-only to this script on all three, so the flag alone cannot say which. Without a
  // reason the sheet names the one thing this process knows: the flag it was given.
  const reasonArg = args.find((a) => a.startsWith("--posture-reason="));
  const postureReason = reasonArg !== undefined && reasonArg.length > "--posture-reason=".length
    ? reasonArg.slice("--posture-reason=".length)
    : "--break-glass-only was passed to the key generator";
  const outDir = args.find((a) => !a.startsWith("--"));
  if (!outDir) {
    console.error("usage: node scripts/generate-keys.ts <output-directory> [--operational-only | --break-glass-only [--posture-reason=<text>] | --config-wrap-key-only]");
    process.exit(2);
  }
  // The three mode flags are mutually exclusive and the refusal is loud, because each one names a
  // DIFFERENT key set: silently letting one win would install a posture the operator did not ask for,
  // which is the whole defect this flag exists to close.
  if ([operationalOnly, breakGlassOnly, configWrapKeyOnly].filter(Boolean).length > 1) {
    console.error("refusing: --operational-only, --break-glass-only and --config-wrap-key-only each generate a different key set; pass at most one");
    process.exit(2);
  }

  if (configWrapKeyOnly) {
    // The top-up path: an engine deployed before the ceremony minted a wrap key. Installing the key on an
    // engine that already holds plaintext destination credentials is safe and does not migrate them: the
    // stored-shape check (src/admin/config-secret.ts isWrappedSecret) reads either form, so an existing
    // credential keeps working until its destination is next saved, and the dest-cred-encryption posture
    // check keeps failing until none remain, so the tail stays visible rather than reading as closed.
    const staging = join(outDir, ".staging");
    mkdirSync(staging, { recursive: true });
    writeFileSync(join(staging, "config-wrap-key.b64"), b64urlEncode(randomBytes(32)), { mode: 0o600 });
    console.log("config wrap key generated (destination and integration credentials are encrypted at rest)");
    console.log("  note: credentials stored BEFORE this key existed stay on the platform-encryption floor until each is re-saved.");
    return;
  }

  if (operationalOnly) {
    // The upgrade path: an engine deployed break-glass-only gains automated
    // restore proof. Only the staging values are written (nothing here is
    // user-held: both halves go to the engine).
    const op = await makeRecipient();
    const staging = join(outDir, ".staging");
    mkdirSync(staging, { recursive: true });
    writeFileSync(join(staging, "operational-public.b64"), b64urlEncode(op.recipientPublic), { mode: 0o600 });
    writeFileSync(join(staging, "operational-private.b64"), b64urlEncode(op.identity), { mode: 0o600 });
    console.log("operational pair generated (automated restore proof)");
    console.log(`  operational  ${op.fingerprint}`);
    console.log("  note: runs sealed BEFORE this key existed stay break-glass-only; new runs wrap to it.");
    return;
  }

  const bg = await makeRecipient();
  const identity = bg.identity;
  const recipientPublic = bg.recipientPublic;
  const recipientFingerprint = bg.fingerprint;

  // The operational read-back pair (generated unless --break-glass-only is passed; npm run deploy passes it by
  // default): the engine holds both halves so it can verify its own archives continuously. --break-glass-only is the opt-out
  // ON THIS PATH: no operational key is generated at all, so the engine never holds
  // a key that can read its own archives, and the automated restore proof (scheduled
  // restore tests and drills, scheduled retention pruning) is off until the Keys screen
  // installs one. An in-console restore or prune still works, because the operator
  // supplies identity.key in the browser (src/admin/restore.ts, the browser-supplied
  // per-run master; src/admin/router-retention-prune.ts). It is the mirror of --operational-only above, and it
  // is what stops the terminal deploy from being the only path with no choice. The
  // engine can gain one later with no re-key, so declining here costs nothing that
  // cannot be added back.
  const op = breakGlassOnly ? null : await makeRecipient();

  // The CONFIG recipient: generated unconditionally, in BOTH postures, because it is not a posture choice.
  // It opens this engine's own sealed configuration export and nothing else, so an engine that removes the
  // operational key can still auto-heal its configuration after a Durable Object wipe. Offering it as a
  // choice would only invite someone to turn off their own configuration recovery for no confidentiality
  // gain, since it cannot read an archive.
  const cfg = await makeRecipient();

  // The CONFIG WRAP KEY: 32 bytes of AES-256 key material, generated unconditionally in BOTH postures for
  // the same reason the config recipient is. It envelope-encrypts every configuration secret the scheduler
  // Durable Object holds (src/admin/config-secret.ts: the archive destination credential, the SIEM push auth
  // header, the SIEM push S3-drop sink key, the JSM token, the ServiceNow password, the OTLP push bearer, the
  // IdP client secret and the account-wide Cloudflare discovery token), so a read of Durable Object storage
  // alone discloses none of them. Without it an engine deployed from the terminal would sit on the
  // platform-encryption floor. Generating it on every ceremony is safe because losing this key costs a
  // re-entered credential and never an archive byte (config-secret.ts's own recovery text is "re-enter the
  // destination credential to re-wrap it"). deploy.sh sets it as a Worker secret on the engine (wrangler
  // secret put CONFIG_WRAP_KEY), as it does SIGNER_PRIVATE, and it is never written into the kit.
  const configWrapKey = randomBytes(32);

  // The signer: ed25519 seed(32) || ML-DSA-87 seed(32) private (the engine derives
  // the expanded key); ed25519 pub(32) || ML-DSA public(2592) public.
  const edSeed = randomBytes(32);
  const edPub = ed25519.getPublicKey(edSeed);
  const mldsaSeed = randomBytes(32);
  const mldsa = ml_dsa87.keygen(mldsaSeed);
  const signerPrivate = concat(edSeed, mldsaSeed);
  const signerPublic = concat(edPub, mldsa.publicKey);
  const signerFingerprint = "edmldsa1:" + (await sha384Hex(signerPublic));

  const generatedAt = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");

  // The sheet states the posture this ceremony actually produced, in both directions. Before
  // --break-glass-only existed the sheet was honest about the outcome (it printed "Automated restore proof:
  // ON") but there was only ever one outcome to print. Each block names the posture, what it costs, and the
  // one screen that reverses it without a re-key.
  const posture = op !== null
    ? `POSTURE
  Automated restore proof: ON (the operational key). The engine can read its own
  archives to verify them; it can never read the break-glass key. For strict
  break-glass-only custody, re-run the ceremony on the Keys screen with the
  opt-out and remove the OPERATIONAL_* secrets.`
    : `POSTURE
  Automated restore proof: OFF (break-glass-only).
  How it was chosen: ${postureReason}.
  No operational key exists, so this engine holds nothing that can read its own
  archives. Scheduled restore tests and drills, and scheduled retention pruning,
  are off, and every read needs identity.key. An in-console restore or retention
  prune still works when you supply identity.key in the browser: it stays in the
  browser, and the engine receives only the key for each run it opens. Prove a
  restore yourself from the console's Restore screen with identity.key in the
  meantime. To turn the proof
  on later, use the Keys screen (Posture tab) or re-run the deploy with
  --enable-operational; either installs a fresh operational key with no re-key, and
  runs sealed before that moment stay break-glass-only.`;

  // The list names every key the script stages for the engine. The configuration recovery pair is staged in
  // both postures (config-recipient-*.b64 below) and was missing here, so the sheet was incomplete.
  const wentToEngine = op !== null
    ? `  Went to your engine:      the signer private (signs every run),
                            the break-glass PUBLIC key (wraps, never unwraps),
                            the operational pair (lets the engine PROVE backups
                            restore on its own: scheduled tests and drills, and
                            in-console restores with no identity.key),
                            the configuration recovery key pair (opens only this
                            engine's own sealed configuration export, so it can
                            rebuild its setup after a storage wipe; it cannot
                            read an archive),
                            the configuration wrap key (encrypts the credentials
                            your console stores: destinations, integrations, the
                            read-only Cloudflare discovery token)`
    : `  Went to your engine:      the signer private (signs every run),
                            the break-glass PUBLIC key (wraps, never unwraps),
                            the configuration recovery key pair (opens only this
                            engine's own sealed configuration export, so it can
                            rebuild its setup after a storage wipe; it cannot
                            read an archive),
                            the configuration wrap key (encrypts the credentials
                            your console stores: destinations, integrations, the
                            read-only Cloudflare discovery token).
                            NO operational key: this engine cannot read its own
                            archives`;

  const fingerprints = op !== null
    ? `  break-glass   ${recipientFingerprint}
  signer        ${signerFingerprint}
  operational   ${op.fingerprint}`
    : `  break-glass   ${recipientFingerprint}
  signer        ${signerFingerprint}
  operational   none (break-glass-only)`;

  const sheet = `DOWNPIPES RECOVERY SHEET
Generated ${generatedAt} by the deploy script, on this machine.

THE ONE RULE
  identity.key (in this folder) is the break-glass private key: the sole
  recovery path for every backup this engine ever writes. Move this folder
  to offline storage (an encrypted USB drive, a password manager, a safe)
  and remove it from this machine. There is no server-side copy.
  The configuration wrap key this ceremony also generated is NOT in this folder:
  it was set as a Worker secret on your engine, as the signer private key was.
  Losing it costs a re-entered destination or integration credential; it can never
  cost you an archive, because it never touches archive data.

WHERE EACH KEY WENT
  Stayed on this machine:   identity.key, this sheet
${wentToEngine}
  Went to the vendor:       nothing

${posture}

PUBLIC FINGERPRINTS (safe to record anywhere)
${fingerprints}

ANTI-ROLLBACK
  Write the latest RUNLOG index here after each run you trust, and pass it to
  restore as --min-runlog-index. Leaving it blank leaves rollback protection off:
  a rollback to an older, validly signed run will not be detected.
  min-runlog-index: ____________

CUSTODY (record your choice)
  [ ] Corporate password manager
  [ ] Encrypted USB drive plus a printed companion
  [ ] M-of-N custodian split (run the Keys screen ceremony to set one up)
  Holder(s): ______________________________  Date: ____________

VERIFY A RESTORE WORKS BEFORE YOU NEED IT
  The console's Restore screen proves restorability without writing anything;
  the offline downpipe CLI reads archives with identity.key and signer.pub.

ENVIRONMENT RECOVERY (rebuild the setup, not just the data)
  To recover your downpipes, destinations and settings after losing your account:
  deploy a fresh engine, sign in as Owner, then in the console open Settings >
  Backup configuration > "Recover an estate from a signed export". Paste the signed
  export from _RECOVERY/CONTROL-PLANE/ in your bucket, its .sig, and signer.pub
  (this folder). The engine verifies against your signer key and imports the
  definition only; it grants NO operator access, so re-grant roles and reconnect
  identity providers by hand. Downpipes from a different account arrive disabled
  until you re-point each source.
`;

  // Never overwrite a key kit that is already here. identity.key is the only copy of the break-glass private
  // key; replacing it strands every archive sealed to the old one. There is no force flag: move the old
  // folder somewhere safe first if you really mean to start again.
  const kitFiles = ["identity.key", "recovery-sheet.txt", "recipient.pub", "signer.pub"];
  const existing = kitFiles.filter((f) => existsSync(join(outDir, f)));
  if (existing.length > 0) {
    console.error(`refusing: ${outDir} already holds ${existing.join(", ")}. Nothing was written.`);
    console.error("These files may be the only copy of this engine's break-glass key. Move that folder somewhere safe,");
    console.error("or pick a different output folder, then run this again.");
    process.exit(2);
  }

  mkdirSync(outDir, { recursive: true });
  const staging = join(outDir, ".staging");
  mkdirSync(staging, { recursive: true });

  writeFileSync(join(outDir, "identity.key"), `downpipe-identity-v1 ${b64urlEncode(identity)}\n`, { mode: 0o600 });
  writeFileSync(join(outDir, "recovery-sheet.txt"), sheet);
  writeFileSync(join(outDir, "recipient.pub"), `downpipe-recipient-v1 ${b64urlEncode(recipientPublic)}\n`);
  writeFileSync(join(outDir, "signer.pub"), `downpipe-signer-public-v1 ${b64urlEncode(signerPublic)}\n`);
  // The values deploy.sh pipes straight into `wrangler secret put`, then deletes.
  writeFileSync(join(staging, "signer-private.b64"), b64urlEncode(signerPrivate), { mode: 0o600 });
  writeFileSync(join(staging, "break-glass-public.b64"), b64urlEncode(recipientPublic), { mode: 0o600 });
  // In break-glass-only these two files are NOT written, and deploy.sh has no operational value to PUT:
  // the absent file is the posture, so a `secret put OPERATIONAL_PRIVATE` that somehow ran on this path
  // would fail on the missing redirection rather than install a key the operator declined.
  if (op !== null) {
    writeFileSync(join(staging, "operational-public.b64"), b64urlEncode(op.recipientPublic), { mode: 0o600 });
    writeFileSync(join(staging, "operational-private.b64"), b64urlEncode(op.identity), { mode: 0o600 });
  }
  writeFileSync(join(staging, "config-recipient-public.b64"), b64urlEncode(cfg.recipientPublic), { mode: 0o600 });
  writeFileSync(join(staging, "config-recipient-private.b64"), b64urlEncode(cfg.identity), { mode: 0o600 });
  writeFileSync(join(staging, "config-wrap-key.b64"), b64urlEncode(configWrapKey), { mode: 0o600 });
  chmodSync(outDir, 0o700);

  console.log(`keys generated in ${outDir}`);
  console.log(`  break-glass  ${recipientFingerprint}`);
  console.log(`  signer       ${signerFingerprint}`);
  console.log(op !== null ? `  operational  ${op.fingerprint} (automated restore proof: on)` : "  operational  none (break-glass-only: automated restore proof off)");
  console.log("  config wrap  generated (console-stored credentials are encrypted at rest)");
}

void main();
