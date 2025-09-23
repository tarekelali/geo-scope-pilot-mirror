import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { APS_CLIENT_ID, APS_SCOPES_3L } from "../_shared/env.ts";
import { authCors } from "../_shared/cors.ts";
import { setSessionCookie, readSessionCookie, ensureSession } from "../_shared/cookies.ts";

Deno.serve(async (req) => {
  const origin = req.headers.get("origin") || "";
  const corsHeaders = authCors(origin);
  
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "GET") {
    return new Response(JSON.stringify({ ok:false, code:"method_not_allowed" }), { status:405, headers: { "content-type":"application/json", ...corsHeaders }});
  }

  const url = new URL(req.url);
  const requested = url.searchParams.get("return") || origin;

  // Validate return URL against allowlist and select single origin
  const allowlist = (Deno.env.get("WEB_ORIGIN") || "").split(",").map(s => s.trim()).filter(Boolean);
  let returnTo = allowlist[0] || "https://preview--geo-scope-pilot.lovable.app"; // default fallback
  
  try {
    const r = new URL(requested);
    if (allowlist.includes(r.origin)) {
      returnTo = r.origin;
    }
  } catch {
    // Invalid URL, use default
  }

  // Encode return URL in OAuth state (base64url)
  const state = btoa(JSON.stringify({ r: returnTo, n: crypto.randomUUID() }))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    
  const authUrl = new URL("https://developer.api.autodesk.com/authentication/v2/authorize");
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", APS_CLIENT_ID!);
  authUrl.searchParams.set("redirect_uri", Deno.env.get("APS_REDIRECT_URL")!);
  authUrl.searchParams.set("scope", APS_SCOPES_3L);
  authUrl.searchParams.set("state", state);

  // Handle session management
  const headers = new Headers();
  const sessionId = readSessionCookie(req) || ensureSession(headers, null);
  await setSessionCookie(headers, sessionId);

  const setCookies = [
    `aps_state=${state}; Secure; HttpOnly; SameSite=None; Path=/; Max-Age=600`,
  ];
  
  // Add session cookie
  for (const [key, value] of headers.entries()) {
    if (key.toLowerCase() === 'set-cookie') {
      setCookies.push(value);
    }
  }
  
  const responseHeaders = new Headers({
    Location: authUrl.toString(),
    ...corsHeaders,
    "Set-Cookie": setCookies.join(", "),
  });

  return new Response(null, { status: 302, headers: responseHeaders });
});