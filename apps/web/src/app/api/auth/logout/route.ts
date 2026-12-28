import { NextResponse } from "next/server";
import { SESSION_COOKIE, sessionCookieOptions } from "@/server/auth";

// JWTs stay valid until they expire or the password fingerprint changes.
// Logout clears the browser cookie; native clients also drop the locally
// stored bearer token. There is no server-side refresh token.
export async function POST(req: Request) {
  const res = NextResponse.json({ ok: true });
  res.cookies.set(SESSION_COOKIE, "", sessionCookieOptions(req, 0));
  res.headers.set("Cache-Control", "no-store");
  return res;
}
