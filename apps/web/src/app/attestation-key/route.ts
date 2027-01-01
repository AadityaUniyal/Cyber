import { getAttestationKey } from "@/lib/api";

// The public key that verifies signed verdicts, as a PEM file for `packsentinel verify`.
export async function GET() {
  const result = await getAttestationKey();
  if (!result.ok) return new Response(result.message, { status: result.status === 404 ? 404 : 502 });
  return new Response(result.data.public_key_pem, {
    headers: {
      "Content-Type": "application/x-pem-file",
      "Content-Disposition": 'attachment; filename="packsentinel-attestation.pub.pem"',
      "Cache-Control": "no-store",
    },
  });
}
