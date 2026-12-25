// The README count pin: the figures the README states must equal the registry of the release tag the README tells
// a reader to install.
//
// The Quick start clones one release tag ("git clone --branch vX.Y.Z"). A reader who follows it runs that
// tag's registry, so the surface counts on the README must be that tag's, and not the counts of the commit
// the README happens to sit on. This module reads the tag out of the README, loads that tag's registry from
// the local git object store, and returns one failure line for every way the README and the tag differ.
//
// No network. The tag is a local ref: a clone made with "git clone --branch vX.Y.Z" has it, and CI checks out
// with fetch-tags. A checkout with no such tag fails closed here: it never falls back to the live registry.

import { execFileSync } from "node:child_process";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { ephemeralTmpDir } from "../testutil.ts";

export interface TagCounts {
  total: number;
  proven: number;
  tiers: { idempotent: number; ordered: number; reprovision: number };
  zone: number;
  account: number;
}

// Every way the README can name a ref to install: "--branch X", "--branch=X", "-b X" (in a clone line or in
// prose, with or without other options between), and any bare release tag vN.N.N. A tag is the text up to
// whitespace, a backtick, a quote, an angle bracket or a closing bracket.
const REF = "([^\\s`'\"<>)]+)";
const NAMED_REF_FORMS = [
  new RegExp(`--branch(?:=|\\s+)${REF}`, "g"),
  new RegExp(`(?:^|\\s)-b\\s+${REF}`, "gm"),
  /\bv\d+\.\d+\.\d+\b/g,
];
const TAG_SHAPE = /^v\d+\.\d+\.\d+$/;

/**
 * Every distinct ref the README names for a reader to install, in order of first appearance: each "--branch X",
 * "--branch=X" and "-b X", and each bare vN.N.N. The README is valid only when this is one release tag, so a
 * second clone line, a prose mention or a different option form that names another tag is found here.
 */
export function readmeTags(readme: string): string[] {
  const found: { at: number; ref: string }[] = [];
  for (const form of NAMED_REF_FORMS) {
    for (const m of readme.matchAll(form)) {
      found.push({ at: m.index ?? 0, ref: m[1] ?? m[0] });
    }
  }
  found.sort((a, b) => a.at - b.at);
  const seen: string[] = [];
  for (const f of found) if (!seen.includes(f.ref)) seen.push(f.ref);
  return seen;
}

function git(root: string, args: string[]): string {
  return execFileSync("git", ["-C", root, ...args], { stdio: ["ignore", "pipe", "pipe"], maxBuffer: 1 << 28 }).toString();
}

/** True when refs/tags/<tag> resolves to a commit in this checkout. */
export function tagExists(root: string, tag: string): boolean {
  try {
    git(root, ["rev-parse", "--verify", "--quiet", `refs/tags/${tag}^{commit}`]);
    return true;
  } catch {
    return false;
  }
}

const countCache = new Map<string, TagCounts>();

/**
 * The surface counts of the registry AT the tag. The tag's src/ and package.json are written to a scratch
 * folder with git archive, and the tag's own registry modules are imported from there, so the numbers come
 * from the tag's code and not from this tree. The scratch folder is removed by the test utilities on exit.
 */
export async function countsAtTag(root: string, tag: string): Promise<TagCounts> {
  const cached = countCache.get(tag);
  if (cached !== undefined) return cached;
  const dir = ephemeralTmpDir("downpipes-readme-pin-");
  const tar = join(dir, "tag.tar");
  mkdirSync(join(dir, "tree"));
  git(root, ["archive", "--format=tar", "-o", tar, `refs/tags/${tag}`, "src", "package.json"]);
  execFileSync("tar", ["-xf", tar, "-C", join(dir, "tree")], { stdio: ["ignore", "pipe", "pipe"] });
  const base = join(dir, "tree", "src", "sources");
  const surfaces = (await import(pathToFileURL(join(base, "cf-config-surfaces.ts")).href)) as {
    CF_CONFIG_SURFACES: { id: string; scope: "zone" | "account"; restoreTier: "idempotent" | "ordered" | "reprovision"; write?: unknown }[];
  };
  const generated = (await import(pathToFileURL(join(base, "cf-config-write-generated.ts")).href)) as {
    PROVEN_WRITE_SURFACES: Set<string>;
  };
  const tiers = { idempotent: 0, ordered: 0, reprovision: 0 };
  const scope = { zone: 0, account: 0 };
  let proven = 0;
  for (const s of surfaces.CF_CONFIG_SURFACES) {
    tiers[s.restoreTier] += 1;
    scope[s.scope] += 1;
    if (typeof s.write === "function" && generated.PROVEN_WRITE_SURFACES.has(s.id)) proven += 1;
  }
  const counts: TagCounts = { total: surfaces.CF_CONFIG_SURFACES.length, proven, tiers, zone: scope.zone, account: scope.account };
  countCache.set(tag, counts);
  return counts;
}

/** The four sentences the README must carry for these counts. */
export function readmeClaims(c: TagCounts): string[] {
  return [
    `captures ${c.total} configuration surfaces (${c.zone} zone-scoped, ${c.account} account-scoped)`,
    `| ${c.total} zone and account surfaces (`,
    `${c.proven} surfaces write back in-console; the ${c.total} split into ${c.tiers.idempotent} idempotent, ${c.tiers.ordered} ordered and ${c.tiers.reprovision} reprovision`,
  ];
}

/** Every README line that clones the engine repository. */
export function engineCloneLines(readme: string): string[] {
  return readme.split("\n").filter((l) => /git clone\b/.test(l) && l.includes("downpipes-io/engine"));
}

/** The refs one line names with "--branch X", "--branch=X" or "-b X". */
function refsOnLine(line: string): string[] {
  const refs: string[] = [];
  for (const form of NAMED_REF_FORMS.slice(0, 2)) for (const m of line.matchAll(form)) refs.push(m[1] ?? "");
  return refs;
}

/** One line per way the README disagrees with the registry of the tag it names. Empty when it agrees. */
export async function gradeReadmePin(root: string, readme: string): Promise<string[]> {
  // A tag named only in prose does not tell a reader what to install. The README needs at least one clone line
  // for this repository, and every such line must carry its own --branch (or -b) ref.
  const clones = engineCloneLines(readme);
  if (clones.length === 0) return ['README names no release tag: it has no "git clone" line for downpipes-io/engine'];
  const bare = clones.find((l) => refsOnLine(l).length === 0);
  if (bare !== undefined) return [`README names no release tag on its clone line: ${bare.trim()}`];
  const tags = readmeTags(readme);
  if (tags.length === 0) return ['README names no release tag: it has no "--branch vX.Y.Z" clone line'];
  if (tags.length > 1) return [`README names more than one release tag: ${tags.join(", ")}`];
  const tag = tags[0] ?? "";
  if (!TAG_SHAPE.test(tag)) return [`README names "${tag}", which is not a release tag of the form vX.Y.Z`];
  if (!tagExists(root, tag)) return [`README names release tag ${tag}, which does not exist in this checkout (fetch the tags)`];
  let counts: TagCounts;
  try {
    counts = await countsAtTag(root, tag);
  } catch (e) {
    return [`the registry at ${tag} could not be read: ${e instanceof Error ? e.message : String(e)}`];
  }
  const out: string[] = [];
  for (const claim of readmeClaims(counts)) {
    if (!readme.includes(claim)) out.push(`README.md does not contain the ${tag} count text: ${claim}`);
  }
  return out;
}
