// The release page body that .github/workflows/release.yml writes must carry the full cosign
// verification command: the identity regexp and the OIDC issuer, the same values the sign job
// verifies under. A bare `cosign verify-blob --bundle <file>` refuses without them.
//
// Run with: node test/validate-release-notes-verify.ts

import { readFileSync } from "node:fs";
import { verdictReached } from "./lib/verdict-guard.ts";

const workflow = readFileSync(new URL("../.github/workflows/release.yml", import.meta.url), "utf8");
const lines = workflow.split("\n");

let failures = 0;
let checks = 0;
function check(name: string, ok: boolean): void {
  checks += 1;
  if (!ok) {
    failures += 1;
    console.error(`  FAIL ${name}`);
  }
}

const start = lines.findIndex((l) => l.includes("cat > verify.md <<VERIFY"));
const end = lines.findIndex((l, i) => i > start && l.trim() === "VERIFY");
check("the verify.md heredoc exists", start >= 0 && end > start);
const body = lines.slice(start + 1, end).join("\n");

const signLine = lines.find((l) => l.includes("--certificate-identity-regexp") && l.includes('"^https://github.com/'));
const signRegexp = signLine?.match(/"(\^https:\/\/github\.com\/[^"]+)"/)?.[1];
const issuerLine = lines.find((l) => l.includes("--certificate-oidc-issuer"));
const issuer = issuerLine?.match(/--certificate-oidc-issuer (\S+)/)?.[1];
check("the sign job pins an identity regexp", signRegexp !== undefined);
check("the sign job pins an OIDC issuer", issuer !== undefined);

check("the body runs cosign verify-blob", body.includes("cosign verify-blob --bundle"));
check("the body carries --certificate-identity-regexp", body.includes("--certificate-identity-regexp"));
check("the body carries --certificate-oidc-issuer", body.includes("--certificate-oidc-issuer"));
if (signRegexp !== undefined) check("the body names the sign job's identity regexp", body.includes(`'${signRegexp}'`));
if (issuer !== undefined) check("the body names the sign job's issuer", body.includes(`--certificate-oidc-issuer ${issuer}`));
check("the body does not tell the reader to pass a bare <file>", !body.includes("<file>"));
// gh release create uploads each asset under its base name, so a downloaded release is flat.
check("the body names release assets by their plain file name, not under dist/", !body.includes("dist/"));
// tools/publish-channel.mjs writes these names under provenance/<recommended engine version>/.
for (const name of ["engine.intoto.jsonl", `engine-\${VERSION}.mjs.cosign-bundle`, "engine.SHA256SUMS.txt", "engine.release-facts.json"]) {
  check(`the body names the channel sidecar ${name}`, body.includes(name));
}
check("the body names the channel sidecar folder", body.includes(`update.downpipes.io/provenance/\${VERSION}/`));

verdictReached(failures, checks);
if (failures > 0) {
  console.error(`\n${failures} RELEASE-NOTES VERIFY FAILURE(S)`);
  process.exit(1);
}
console.error("RELEASE-NOTES VERIFY PASS");
