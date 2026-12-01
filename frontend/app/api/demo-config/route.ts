import { connection } from "next/server";

/** Runtime demo settings, so one prebuilt image works for any deployment.
 *  The key is a read-only viewer key for fictional data; it is meant to be public. */
export async function GET() {
  await connection(); // read env at request time, never at build time
  const baseUrl = process.env.AEGIS_DEMO_API_URL ?? "";
  const apiKey = process.env.AEGIS_DEMO_KEY ?? "";
  return Response.json(baseUrl && apiKey ? { baseUrl, apiKey } : null, { headers: { "Cache-Control": "no-store" } });
}
