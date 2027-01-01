import { getScanAttestation } from "@/lib/api";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// Relays the signed verdict (DSSE envelope) as a download. The dashboard only passes it
// through: it holds no signing key, so it cannot alter what it relays undetected.
export async function GET(_request: Request, { params }: RouteContext<"/scans/[id]/attestation">) {
  const { id } = await params;
  if (!UUID.test(id)) return new Response("Not found", { status: 404 });
  const result = await getScanAttestation(id);
  if (!result.ok) {
    const status = result.status === 404 || result.status === 409 ? result.status : 502;
    return new Response(result.message, { status });
  }
  return new Response(JSON.stringify(result.data, null, 2), {
    headers: {
      "Content-Type": "application/vnd.dsse.envelope.v1+json",
      "Content-Disposition": `attachment; filename="packsentinel-${id.toLowerCase()}.intoto.json"`,
      "Cache-Control": "no-store",
    },
  });
}
