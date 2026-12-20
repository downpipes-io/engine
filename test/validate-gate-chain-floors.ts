// Every `node scripts/run-gate-chain.mjs <chain> <floor>` in package.json must name a floor EQUAL to the
// number of members its chain splits to.
//
// THE CLASS IT CLOSES, measured on this repo. The runner (scripts/run-gate-chain.mjs) refuses a chain that
// splits to fewer members than its floor, and its header says the floor is the member count rather than a
// round number under it: a floor under the count leaves slack, and one member can drop out of the chain
// without the runner noticing. `lint` carried a floor of 18 against a chain of 19 members, so one lint gate
// could have been deleted from `lint:chain` and the runner would still have passed.
//
// THE COUNT USES THE RUNNER'S OWN RULE: split the script body on "&&", trim, drop empty pieces.
//
// Run: node test/validate-gate-chain-floors.ts

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { verdictReached } from "./lib/verdict-guard.ts";

let failures = 0;
function ok(label: string, cond: boolean): void {
  console.log(cond ? `  ok   ${label}` : `  FAIL ${label}`);
  if (!cond) failures++;
}

const ENGINE_DIR = join(dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(readFileSync(join(ENGINE_DIR, "package.json"), "utf8")) as { scripts: Record<string, string> };
const scripts = pkg.scripts;

let wrapped = 0;
for (const [name, body] of Object.entries(scripts)) {
  for (const m of body.matchAll(/run-gate-chain\.mjs\s+([A-Za-z0-9:_-]+)\s+(\d+)/g)) {
    wrapped++;
    const chain = m[1] as string;
    const floor = Number(m[2]);
    const chainBody = scripts[chain];
    if (chainBody === undefined) {
      ok(`${name}: chain "${chain}" exists`, false);
      continue;
    }
    const members = chainBody.split("&&").map((s) => s.trim()).filter(Boolean).length;
    ok(`${name}: floor ${floor} equals the ${members} member(s) of "${chain}"`, floor === members);
  }
}

// The sweep must have found the three wrapped chains, or an empty result would read as a pass.
ok(`the sweep found the wrapped chains (${wrapped} >= 3)`, wrapped >= 3);

verdictReached(failures);
if (failures > 0) {
  console.error(`validate-gate-chain-floors: ${failures} failure(s)`);
  process.exit(1);
}
console.log("validate-gate-chain-floors: all floors equal their member counts");
