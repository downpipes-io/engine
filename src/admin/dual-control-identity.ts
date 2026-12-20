// The one comparison form for the maker != checker rule, shared by every dual-control path: config change
// control, owner actions, restore approvals and retention-prune approvals. A leaf module (it imports nothing)
// so each of those can use it without an import cycle.
//
// Each sign-in method hands the engine the identity as its provider spelled it: an OIDC subject may carry
// outer whitespace, and an email may differ only in letter case or in Unicode form. One person must not be
// able to act as both maker and checker by presenting two spellings, so both sides of every comparison go
// through these two functions. They are used for the COMPARISON only; authority keys on the stored subject
// the DO's normaliseSubject produces (outer whitespace trimmed), which canonicalSubject mirrors.

// canonicalSubject is the comparison form for the subject axis: outer whitespace trimmed, the same form the
// DO's normaliseSubject keys authority on (role:sub:<subject>). A non-string (a damaged stored record)
// becomes the empty string, which never equals a real subject.
export function canonicalSubject(raw: unknown): string {
  return typeof raw === "string" ? raw.trim() : "";
}

// canonicalCompareEmail is the comparison form for the email floor: Unicode NFC, trimmed, lowercased. A
// non-string (a damaged stored record) becomes the empty string, which never equals a real approver email.
//
// This is deliberately NOT identity-roles.ts canonicalEmail. That function is the router's trust-boundary
// canonicaliser of a verified caller's display email (trim + lowercase) and returns null for an empty or
// absent address, because the router uses the null to tell the bare-token fallback from an attributable
// caller. A comparison needs a total function that never returns null, so a damaged or empty side can only
// fail closed (it compares as "" and never matches a real address). The router's contract is unchanged.
export function canonicalCompareEmail(raw: unknown): string {
  return typeof raw === "string" ? raw.normalize("NFC").trim().toLowerCase().normalize("NFC") : "";
}

// sameSubject reports whether two stored or presented subjects name the same principal. Two damaged sides
// compare equal, which refuses: the rule fails closed.
export function sameSubject(a: unknown, b: unknown): boolean {
  return canonicalSubject(a) === canonicalSubject(b);
}

// sameEmail is the email-floor counterpart of sameSubject.
export function sameEmail(a: unknown, b: unknown): boolean {
  return canonicalCompareEmail(a) === canonicalCompareEmail(b);
}
