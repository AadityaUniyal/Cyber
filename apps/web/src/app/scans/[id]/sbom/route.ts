import { getScanSbom } from "@/lib/api";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// The browser cannot reach the API (its key stays on the server), so the dashboard relays
// the CycloneDX document as a download.
export async function GET(_request: Request, { params }: RouteContext<"/scans/[id]/sbom">) {
  const { id } = await params;
  if (!UUID.test(id)) return new Response("Not found", { status: 404 });
  const result = await getScanSbom(id);
  if (!result.ok) {
    return new Response(result.message, { status: result.status === 404 ? 404 : 502 });
  }
  return new Response(JSON.stringify(result.data, null, 2), {
    headers: {
      "Content-Type": "application/vnd.cyclonedx+json; version=1.6",
      "Content-Disposition": `attachment; filename="packsentinel-${id.toLowerCase()}.cdx.json"`,
      "Cache-Control": "no-store",
    },
  });
}
