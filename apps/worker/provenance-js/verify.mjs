// Verify one Sigstore bundle (npm provenance) with Sigstore's JavaScript libraries, the
// ones the npm CLI itself uses. Called by the Python worker (packsentinel_worker.provenance).
//
// stdin:  {"bundle": <Sigstore bundle JSON>}
// stdout: {"ok": true, "issuer", "san", "source_repo_der"} when the certificate chains to
//         Fulcio, the signing event is in Rekor and the DSSE signature is valid; otherwise
//         {"ok": false, "kind": "invalid" | "unavailable", "error"}.
//
// Only cryptographic checks happen here. Python decides what the identity must be and
// that the signed statement describes the downloaded tarball.
import { bundleFromJSON } from "@sigstore/bundle";
import { getTrustedRoot } from "@sigstore/tuf";
import { toSignedEntity, toTrustMaterial, Verifier } from "@sigstore/verify";

const SOURCE_REPOSITORY_URI = "1.3.6.1.4.1.57264.1.12";
const MAX_INPUT_BYTES = 1024 * 1024;

function reply(result) {
  process.stdout.write(JSON.stringify(result));
}

async function readInput() {
  const chunks = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    size += chunk.length;
    if (size > MAX_INPUT_BYTES) throw new Error("input larger than 1 MB");
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

async function main() {
  let bundle;
  try {
    bundle = bundleFromJSON((await readInput()).bundle);
  } catch (error) {
    return reply({ ok: false, kind: "invalid", error: `bundle: ${String(error.message).slice(0, 200)}` });
  }
  let trust;
  try {
    // TUF-verified trust root (Fulcio CAs, Rekor and CT log keys), cached on disk.
    trust = toTrustMaterial(await getTrustedRoot({ cachePath: process.env.SIGSTORE_TUF_CACHE }));
  } catch (error) {
    return reply({ ok: false, kind: "unavailable", error: `trust root: ${String(error.message).slice(0, 200)}` });
  }
  try {
    const signer = new Verifier(trust).verify(toSignedEntity(bundle));
    const repo = signer.identity?.oids?.find((o) => o.oid.id.join(".") === SOURCE_REPOSITORY_URI);
    reply({
      ok: true,
      issuer: signer.identity?.extensions?.issuer ?? null,
      san: signer.identity?.subjectAlternativeName ?? null,
      source_repo_der: repo ? Buffer.from(repo.value).toString("base64") : null,
    });
  } catch (error) {
    reply({ ok: false, kind: "invalid", error: String(error.message).slice(0, 200) });
  }
}

await main();
