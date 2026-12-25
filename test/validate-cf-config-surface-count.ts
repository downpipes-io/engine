// Cloudflare config-surface COUNT pin + canonical-number EMITTER.
//
// WHY THIS EXISTS
// ---------------
// The cf-config surface counts are quoted in prose across the platform: the website, the docs site
// and the console all state "216 surfaces", "7 in-band", the per-tier and per-scope breakdowns. Those
// numbers are easy to leave stale when src/sources/cf-config-surfaces.ts gains or loses a surface, or
// when a restoreTier is flipped. This validator does two things:
//
//   [1] PIN -- it asserts the DOCUMENTED counts (the numbers prose may quote) equal the LIVE registry
//       (CF_CONFIG_SURFACES) AND that the derived constants the registry exports match it. It also
//       checks the partitions are consistent: zone+account === total, the three tier counts sum to
//       total, and in-band === the surfaces with a write() function. Any drift FAILS here, loudly,
//       before any prose can quote a wrong number.
//
//   [2] EMIT -- it prints the canonical numbers to stdout as a single line of JSON:
//         {"total":216,"inband":7,"tiers":{...},"zone":89,"account":127}
//       This validator is the SINGLE SOURCE OF TRUTH for the documented counts. Any prose generator
//       (website/docs) consumes this printed line rather than hardcoding the numbers from a plan or by
//       hand, so there is exactly one place the numbers are decided.
//
// This is READ-ONLY over the registry: it does not touch the backup or restore paths.
//
// Run with: node test/validate-cf-config-surface-count.ts
// Print only (machine-readable line, no PASS banner): the JSON line is always emitted on its own.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { PROVEN_WRITE_SURFACES } from "../src/sources/cf-config-write-generated.ts";
import {
  CF_CONFIG_INBAND_COUNT,
  CF_CONFIG_SCOPE_COUNTS,
  CF_CONFIG_SURFACE_COUNT,
  CF_CONFIG_SURFACES,
  CF_CONFIG_TIER_COUNTS,
} from "../src/sources/cf-config-surfaces.ts";
import { countsAtTag, gradeReadmePin, readmeClaims, readmeTags, tagExists } from "./lib/cf-config-readme-pin.ts";
import { verdictReached } from "./lib/verdict-guard.ts";

// The DOCUMENTED counts: the numbers prose may quote. They are pinned here so a registry change that
// moves a number FAILS until this line and the prose are updated together.
// NOTE: the total rose from 214 to 256 with the OpenAPI-gap sweep (cf-config-registry-gaps.ts,
// 42 surfaces), then to 314 with the DEPTH half of the same sweep (cf-config-registry-gaps2.ts, 58
// surfaces in areas the registry touched only shallowly). The old 214 was built against Cloudflare's own tooling surface and so inherited that
// tooling's boundary; diffing the registry against Cloudflare's published OpenAPI found 71 product areas
// untouched. Every added surface was PROBED LIVE against a real account before being registered. The
// The in-band count then moved 7 -> 16: nine single-setting writers, each PROVEN by the live round trip
// in test/live-cf-roundtrip.ts (create, capture, damage, verify-the-damage-took, dry run, restore,
// re-read, re-run to convergence) against a real Cloudflare account. Four passed outright; two are
// plan-gated on the proving account and marked UNPROVEN rather than PASS; the rest share the same proven
// writer. `zaraz/default` deliberately has NO writer: Cloudflare's schema documents it GET-only.
//
// NOTE: the total dropped from 216 to 214 when two duplicate surface registrations were removed
// (engine-src-048-01/048-02): "hyperdrive" duplicated "hyperdrive-configs" and "vectorize-indexes"
// duplicated the richer "vectorize". Both removed surfaces were account-scoped + reprovision-tier and
// carried no write() (in-band count unchanged), so account 127->125 and reprovision 46->44. Prose
// across the website, docs and console still cites "216 surfaces" and needs a later (P5) regeneration
// from the canonical line this validator prints.
const DOCUMENTED = {
  total: 308,
  inband: 83,
  // `proven` is the count that may be QUOTED as automated restore. `inband` counts every surface
  // carrying a write(), most of which are generated from Cloudflare's schema and are off by default.
  proven: 58,
  tiers: { idempotent: 174, ordered: 76, reprovision: 58 },
  zone: 118,
  account: 190,
};

// Surfaces for Cloudflare APIs that Cloudflare has retired. None of them may be in the registry:
// the legacy Registrar domains API and the Magic Cloud Networking API (on-ramps, providers, catalog syncs).
const RETIRED_SURFACE_IDS = ["registrar-domains", "magic-cloud-onramps", "magic-cloud-providers", "r2-catalog-syncs"];

let failures = 0;
function check(name: string, expected: number, actual: number): void {
  if (expected !== actual) {
    failures += 1;
    console.error(`  FAIL ${name}: documented ${expected} != live ${actual}`);
  }
}

// LIVE counts computed straight off the registry (independent of the exported constants, so a bug in
// the exported derivation is also caught).
const liveTotal = CF_CONFIG_SURFACES.length;
const liveInband = CF_CONFIG_SURFACES.filter((s) => typeof s.write === "function").length;
const liveTiers = { idempotent: 0, ordered: 0, reprovision: 0 };
const liveScope = { zone: 0, account: 0 };
for (const s of CF_CONFIG_SURFACES) {
  liveTiers[s.restoreTier] += 1;
  liveScope[s.scope] += 1;
}

// [1a] documented == live registry
check("total surfaces", DOCUMENTED.total, liveTotal);
check("in-band (write) surfaces", DOCUMENTED.inband, liveInband);
const liveProven = CF_CONFIG_SURFACES.filter((s) => typeof s.write === "function" && PROVEN_WRITE_SURFACES.has(s.id)).length;
check("PROVEN write surfaces", DOCUMENTED.proven, liveProven);
// Every proven id must actually exist and carry a writer, or the default restore scope silently shrinks.
for (const id of PROVEN_WRITE_SURFACES) {
  const s = CF_CONFIG_SURFACES.find((x) => x.id === id);
  if (s === undefined) { failures += 1; console.error(`  FAIL PROVEN_WRITE_SURFACES names "${id}", which is not in the registry`); }
  else if (typeof s.write !== "function") { failures += 1; console.error(`  FAIL PROVEN_WRITE_SURFACES names "${id}", which has no write()`); }
}
check("tier idempotent", DOCUMENTED.tiers.idempotent, liveTiers.idempotent);
check("tier ordered", DOCUMENTED.tiers.ordered, liveTiers.ordered);
check("tier reprovision", DOCUMENTED.tiers.reprovision, liveTiers.reprovision);
check("scope zone", DOCUMENTED.zone, liveScope.zone);
check("scope account", DOCUMENTED.account, liveScope.account);

// [1b] the exported derived constants == live registry (so prose importing them gets the live number)
check("exported CF_CONFIG_SURFACE_COUNT", CF_CONFIG_SURFACE_COUNT, liveTotal);
check("exported CF_CONFIG_INBAND_COUNT", CF_CONFIG_INBAND_COUNT, liveInband);
check("exported tier idempotent", CF_CONFIG_TIER_COUNTS.idempotent, liveTiers.idempotent);
check("exported tier ordered", CF_CONFIG_TIER_COUNTS.ordered, liveTiers.ordered);
check("exported tier reprovision", CF_CONFIG_TIER_COUNTS.reprovision, liveTiers.reprovision);
check("exported scope zone", CF_CONFIG_SCOPE_COUNTS.zone, liveScope.zone);
check("exported scope account", CF_CONFIG_SCOPE_COUNTS.account, liveScope.account);

// [1c] partitions are internally consistent (catches a tier/scope added without updating total)
if (liveTiers.idempotent + liveTiers.ordered + liveTiers.reprovision !== liveTotal) {
  failures += 1;
  console.error(`  FAIL tier counts do not sum to total: ${JSON.stringify(liveTiers)} != ${liveTotal}`);
}
if (liveScope.zone + liveScope.account !== liveTotal) {
  failures += 1;
  console.error(`  FAIL scope counts do not sum to total: ${JSON.stringify(liveScope)} != ${liveTotal}`);
}

// [1d] no retired Cloudflare API is in the registry
for (const id of RETIRED_SURFACE_IDS) {
  if (CF_CONFIG_SURFACES.some((s) => s.id === id)) {
    failures += 1;
    console.error(`  FAIL retired surface "${id}" is in the registry`);
  }
}

// [1e] the README states the counts of the release tag it tells a reader to install.
// The Quick start clones one tag ("git clone --branch vX.Y.Z"), so the figures on the README are that tag's
// registry, read from the local git object store (test/lib/cf-config-readme-pin.ts), and not the counts of
// the commit the README sits on. It FAILS when the README and the tag's registry differ, when the named tag
// does not exist in this checkout, and when the README names no tag or two different tags. It needs no
// network: the tag is a local ref (a "git clone --branch" has it; CI checks out with fetch-tags).
const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");
for (const line of await gradeReadmePin(repoRoot, readme)) {
  failures += 1;
  console.error(`  FAIL ${line}`);
}

// [1f] negative controls for [1e]: each plant changes the real README one way, and the pin must refuse it for
// that reason. A plant the pin accepts, or refuses for another reason, is a failure of the pin itself.
{
  const named = readmeTags(readme);
  if (named.length === 1 && tagExists(repoRoot, named[0] ?? "")) {
    const tag = named[0] ?? "";
    const atTag = await countsAtTag(repoRoot, tag);
    const plant = (label: string, text: string, expectInLine: string): void => {
      if (text === readme) {
        failures += 1;
        console.error(`  FAIL negative control "${label}" did not change the README`);
        return;
      }
      // Each plant is graded on its own, so the pin's verdict on the real README above cannot hide it.
      pendingPlants.push(gradeReadmePin(repoRoot, text).then((lines) => {
        if (!lines.some((l) => l.includes(expectInLine))) {
          failures += 1;
          console.error(`  FAIL negative control "${label}" was not refused for its reason (wanted "${expectInLine}"; got: ${lines.length === 0 ? "accepted" : lines.join(" | ")})`);
        }
      }));
    };
    const pendingPlants: Promise<void>[] = [];
    const wrong = atTag.total === 308 ? "307" : "308";
    for (const claim of readmeClaims(atTag)) {
      plant(`planted ${wrong} against ${tag}: ${claim.slice(0, 30)}`, readme.replace(claim, claim.replace(String(atTag.total), wrong)), claim);
    }
    plant("a tag that does not exist", readme.replaceAll(tag, "v9.9.9"), "does not exist");
    plant("a branch name, not a tag", readme.replaceAll(`--branch ${tag}`, "--branch main"), "not a release tag");
    // The tag still appears in the prose, so only the clone line can fail it.
    plant("the clone line carries no tag, the prose still does", readme.replace(`git clone --branch ${tag} `, "git clone "), "names no release tag");
    plant("no clone line and no tag anywhere", readme.replaceAll(`--branch ${tag}`, "").replaceAll(tag, ""), "names no release tag");
    plant("a second clone line with another tag", `${readme}\ngit clone --branch v0.0.1 https://example.invalid/engine\n`, "more than one release tag");
    plant("the prose names another tag", readme.replace(`\`--branch ${tag}\` selects`, "`--branch stable` selects"), "more than one release tag");
    plant("a -b clone line names another tag", `${readme}\ngit clone -b stable https://example.invalid/engine\n`, "more than one release tag");
    plant("a --depth 1 --branch clone line names another tag", `${readme}\ngit clone --depth 1 --branch stable https://example.invalid/engine\n`, "more than one release tag");
    plant("a --branch=TAG form names another tag", `${readme}\ngit clone --branch=stable https://example.invalid/engine\n`, "more than one release tag");
    plant("a bare tag in prose names another tag", `${readme}\nInstall v0.0.1 first.\n`, "more than one release tag");
    await Promise.all(pendingPlants);
  }
}

// [2] EMIT the canonical line. Always printed (even on failure, so a CI log shows the live numbers to
// copy from). This is the authority prose generators consume.
const canonical = {
  total: liveTotal,
  inband: liveInband,
  // `proven` is the number prose may quote as automated restore. `inband` counts every surface carrying
  // a write() including the ones generated from Cloudflare's schema, which are off by default at restore
  // time because the schema fixes the path and the method but not the natural key or the body shape.
  // Quoting `inband` as "we restore this for you" would over-claim by a factor of five.
  proven: liveProven,
  tiers: liveTiers,
  zone: liveScope.zone,
  account: liveScope.account,
};
console.log(JSON.stringify(canonical));

// Silent on pass, FAILs to stderr, and its failures are incremented inline at five sites rather than
// through an ok() helper, so stdout carries one JSON line and nothing about how much was compared. The
// honest unit of work here is the surface registry it walks, so that total is what the guard is told,
// and it lands on the canonical VERDICT line.
verdictReached(failures, canonical.total);
if (failures > 0) {
  console.error(`\n${failures} CF-CONFIG SURFACE-COUNT FAILURE(S) -- update the DOCUMENTED counts in test/validate-cf-config-surface-count.ts and any prose to match the printed line above.`);
  process.exit(1);
}
console.error("CF-CONFIG SURFACE-COUNT PIN PASS");
