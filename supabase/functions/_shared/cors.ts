export const cors = (requestOrigin: string, allowedCsv?: string) => {
  const allowlist = (allowedCsv || Deno.env.get("WEB_ORIGIN") || "")
    .split(",")
    .map(s => s.trim())
    .filter(Boolean);

  // If the request origin is in allowlist, echo it. Otherwise use the first allowed.
  const originHeader = allowlist.includes(requestOrigin)
    ? requestOrigin
    : (allowlist[0] || "");

  return {
    "access-control-allow-origin": originHeader,
    "access-control-allow-headers": "authorization, x-client-info, apikey, content-type, x-aps-at, x-aps-rt",
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-allow-credentials": "true",
    "vary": "Origin",
  };
};

export const authCors = (requestOrigin: string, allowedOrigins?: string) => ({
  ...cors(requestOrigin, allowedOrigins),
  "cache-control": "no-store",
  "referrer-policy": "no-referrer",
});

export const dataCors = (requestOrigin: string, allowedOrigins?: string) => ({
  ...cors(requestOrigin, allowedOrigins),
  "cache-control": "public, max-age=30",
});