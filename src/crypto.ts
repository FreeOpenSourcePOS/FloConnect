const enc = new TextEncoder();

function toHex(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

export function randomHex(bytes: number): string {
  return toHex(crypto.getRandomValues(new Uint8Array(bytes)));
}

export function randomBase64Url(bytes: number): string {
  const raw = crypto.getRandomValues(new Uint8Array(bytes));
  let s = "";
  for (const b of raw) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export async function sha256Hex(text: string): Promise<string> {
  return toHex(await crypto.subtle.digest("SHA-256", enc.encode(text)));
}

/** Constant-time equality for two hex digests of equal length. */
export function safeEqual(a: string, b: string): boolean {
  const x = enc.encode(a);
  const y = enc.encode(b);
  if (x.byteLength !== y.byteLength) return false;
  return crypto.subtle.timingSafeEqual(x, y);
}

/** Constant-time comparison of arbitrary secrets (compares their digests). */
export async function secretsMatch(a: string, b: string): Promise<boolean> {
  return safeEqual(await sha256Hex(a), await sha256Hex(b));
}

async function hmacHex(secret: string, message: string): Promise<string> {
  if (!secret) throw new Error("STORE_ID_SECRET is not configured");
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return toHex(await crypto.subtle.sign("HMAC", key, enc.encode(message)));
}

/** `<16 hex random><8 hex MAC>`. The MAC lets the Worker reject forged ids statelessly. */
export async function mintStoreId(secret: string): Promise<string> {
  const rand = randomHex(8);
  return rand + (await hmacHex(secret, rand)).slice(0, 8);
}

export async function verifyStoreId(secret: string, storeId: string): Promise<boolean> {
  if (!/^[0-9a-f]{24}$/.test(storeId)) return false;
  const mac = (await hmacHex(secret, storeId.slice(0, 16))).slice(0, 8);
  return safeEqual(mac, storeId.slice(16));
}
