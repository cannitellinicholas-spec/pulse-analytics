
import { NextResponse } from "next/server";
import { getAuthUser, publicUser } from "@/server/auth";
import { errorResponse, unauthorized } from "@/server/errors";
export async function POST(req: Request) {
  try {
    const user = await getAuthUser(req);
    if (!user) throw unauthorized();
    const res = NextResponse.json({ user: publicUser(user) });
    res.headers.set("Cache-Control", "no-store");
    return res;
  } catch (error) { return errorResponse(error); }
}
