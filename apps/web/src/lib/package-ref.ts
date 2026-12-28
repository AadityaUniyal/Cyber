// Parse and validate what a user types into the lookup box. Mirrors the server-side rules
// in packages/core (PackageRef) closely enough to reject junk before calling the API; the
// API validates again and remains the authority.

export interface PackageRef {
  ecosystem: "npm";
  name: string;
  version: string;
}

const NAME = /^(?:@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*$/;
const VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

export type ParseResult = { ok: true; ref: PackageRef } | { ok: false; error: string };

export function parsePackageRef(input: string): ParseResult {
  let text = input.trim();
  if (text.startsWith("npm:")) text = text.slice(4);
  if (!text) return { ok: false, error: "Enter a package, for example left-pad@1.3.0." };
  // The version separator is the last "@" that is not the leading scope marker.
  const at = text.lastIndexOf("@");
  if (at <= 0) {
    return { ok: false, error: "Add a version: name@1.2.3 (analysis is per exact version)." };
  }
  const name = text.slice(0, at).toLowerCase();
  const version = text.slice(at + 1);
  if (name.length > 214 || !NAME.test(name)) {
    return { ok: false, error: `"${name}" is not a valid npm package name.` };
  }
  if (version.length > 256 || !VERSION.test(version)) {
    return { ok: false, error: `"${version}" is not an exact semver version like 1.2.3.` };
  }
  return { ok: true, ref: { ecosystem: "npm", name, version } };
}

/** Dashboard path for a package version. Scoped names keep their slash: /@scope/name. */
export function packagePath(ref: PackageRef): string {
  const name = ref.name.split("/").map(encodeURIComponent).join("/");
  return `/packages/${ref.ecosystem}/${name}/${encodeURIComponent(ref.version)}`;
}

/** Inverse of packagePath for the [...ref] route segments. */
export function refFromSegments(ecosystem: string, segments: string[]): ParseResult {
  if (ecosystem !== "npm") return { ok: false, error: "Only npm is supported." };
  const parts = segments.map((s) => decodeURIComponent(s));
  if (parts.length < 2) return { ok: false, error: "Missing version." };
  const version = parts[parts.length - 1];
  return parsePackageRef(`${parts.slice(0, -1).join("/")}@${version}`);
}
