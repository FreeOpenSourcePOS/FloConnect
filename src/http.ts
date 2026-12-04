import type { ErrorBody, ErrorCode } from "../shared/protocol.ts";

export const BASE_HEADERS: Record<string, string> = {
  "Cache-Control": "no-store",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "X-Content-Type-Options": "nosniff",
};

export function json(body: unknown, status = 200, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...BASE_HEADERS, "Content-Type": "application/json", ...extra },
  });
}

export function errorResponse(
  code: ErrorCode,
  message: string,
  status: number,
  extra: Partial<ErrorBody> = {},
  headers: Record<string, string> = {},
): Response {
  return json({ error: { code, message, ...extra } }, status, headers);
}
