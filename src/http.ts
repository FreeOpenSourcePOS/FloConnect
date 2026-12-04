import type { ApiResult, ErrorBody, ErrorCode } from "../shared/protocol.ts";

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

/**
 * Error body: `{ error:{code,message,...}, message }`. The top-level `message`
 * is for RevFlo, whose error parser reads `error` only when it is a string and
 * otherwise falls back to `message`.
 */
export function errorBody(code: ErrorCode, message: string, extra: Partial<ErrorBody> = {}): { error: ErrorBody; message: string } {
  return { error: { code, message, ...extra }, message };
}

export function errorResponse(
  code: ErrorCode,
  message: string,
  status: number,
  extra: Partial<ErrorBody> = {},
  headers: Record<string, string> = {},
): Response {
  return json(errorBody(code, message, extra), status, headers);
}

/** An error as a Durable Object RPC result. */
export function apiError(
  code: ErrorCode,
  message: string,
  status: number,
  extra: Partial<ErrorBody> = {},
  headers?: Record<string, string>,
): ApiResult {
  return { status, body: errorBody(code, message, extra), headers };
}

export function toResponse(r: ApiResult): Response {
  return json(r.body, r.status, r.headers);
}
