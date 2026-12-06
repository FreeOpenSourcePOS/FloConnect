// The POS enforces its own pairing limits (docs/protocol.md 5.2), because a malicious relay is the
// server and ignores the server's. Pure reference-POS tests: no server involved.
import { describe, expect, it } from "vitest";
import { LIMITS } from "../shared/protocol.ts";
import { RefPhone } from "./ref/phone.ts";
import { RefPos } from "./ref/pos.ts";

const STORE = "0123456789abcdef01234567";
const DEVICE = "fedcba9876543210";
const HOST = "connect.test";
const IDS = { deviceId: DEVICE, deviceName: "Test Phone", platform: "android" };
const aid = (i: number) => STORE + (i + 1).toString(16).padStart(16, "0");
const TTL = 300_000;

function posWithClock() {
  const clock = { t: 1_800_000_000_000 };
  const pos = new RefPos(STORE, HOST);
  pos.now = () => clock.t;
  const open = (code = "7K3M9Q2X") => pos.sessionOpened(code, clock.t + TTL);
  return { pos, clock, open };
}

describe("POS-side pairing limits", () => {
  it("refuses pair.claim with no open session, and after the session expired", async () => {
    const { pos, clock, open } = posWithClock();
    await expect(pos.onClaim({ attemptId: aid(0), ...IDS })).rejects.toThrow(/no open pairing session/);
    open();
    await expect(pos.onClaim({ attemptId: aid(0), ...IDS })).resolves.toMatch(/^[0-9a-f]{64}$/);
    pos.expireAttempts();
    clock.t += TTL + 1;
    await expect(pos.onClaim({ attemptId: aid(1), ...IDS })).rejects.toThrow(/no open pairing session/);
  });

  it("clamps server-supplied expires_at to pairTtlMs and fails closed on non-finite values", async () => {
    const { pos, clock } = posWithClock();
    // Far-future expires_at from a malicious relay is clamped to LIMITS.pairTtlMs.
    pos.sessionOpened("7K3M9Q2X", clock.t + 365 * 86_400_000);
    clock.t += LIMITS.pairTtlMs + 1;
    await expect(pos.onClaim({ attemptId: aid(0), ...IDS })).rejects.toThrow(/no open pairing session/);

    // Missing / NaN / Infinity expires_at fails closed immediately.
    for (const badExpiry of [undefined as unknown as number, Number.NaN, Number.POSITIVE_INFINITY, "never" as unknown as number]) {
      pos.sessionOpened("7K3M9Q2X", badExpiry);
      await expect(pos.onClaim({ attemptId: aid(1), ...IDS })).rejects.toThrow(/no open pairing session/);
    }
  });

  it("allows one outstanding attempt and never replaces a prompt that is on screen", async () => {
    const { pos, open } = posWithClock();
    open();
    const phone = new RefPhone(HOST, "Test Phone", "android");
    const commit = await pos.onClaim({ attemptId: aid(0), ...IDS });
    const { pka, na } = await phone.afterClaim(STORE, "7K3M9Q2X", { attemptId: aid(0), attemptSecret: "s", deviceId: DEVICE, commitHex: commit });
    const shown = await pos.onReveal(aid(0), pka, na); // the owner now sees this number

    await expect(pos.onClaim({ attemptId: aid(1), ...IDS })).rejects.toThrow(/outstanding/);
    // The prompt on screen is untouched: the same attempt still reveals once, and approves.
    await expect(pos.onReveal(aid(0), pka, na)).rejects.toThrow(/already/);
    expect(await phone.onReveal(shown.pkb, shown.nb)).toBe(shown.sas);
    await pos.approve(aid(0));
  });

  it("allows 3 attempts per code, counted on the POS, then burns the code", async () => {
    const { pos, open } = posWithClock();
    open();
    for (let i = 0; i < LIMITS.maxAttemptsPerCode; i++) {
      await pos.onClaim({ attemptId: aid(i), ...IDS });
      pos.expireAttempts(); // the attempt ended (deadline, or the owner ignored it)
    }
    await expect(pos.onClaim({ attemptId: aid(3), ...IDS })).rejects.toThrow(/code used up/);
    // Burned: every later claim fails with no session, not just with the count.
    await expect(pos.onClaim({ attemptId: aid(4), ...IDS })).rejects.toThrow(/no open pairing session/);
    // A new pair.open is a new code with its own 3.
    open("2222AAAA");
    await expect(pos.onClaim({ attemptId: aid(5), ...IDS })).resolves.toMatch(/^[0-9a-f]{64}$/);
  });

  it("losing the socket ends the attempt but does not reset the per-code count", async () => {
    const { pos, open } = posWithClock();
    open();
    for (let i = 0; i < LIMITS.maxAttemptsPerCode; i++) {
      await pos.onClaim({ attemptId: aid(i), ...IDS });
      pos.onSocketLost(); // a relay that drops the socket to free the POS
    }
    await expect(pos.onClaim({ attemptId: aid(3), ...IDS })).rejects.toThrow(/code used up/);
  });

  it("a relay that claims and reveals 1000 times gets at most 3 numbers out of the POS", async () => {
    const { pos, open } = posWithClock();
    open();
    const numbers = new Set<string>();
    let accepted = 0;
    for (let i = 0; i < 1000; i++) {
      try {
        await pos.onClaim({ attemptId: aid(i), ...IDS });
      } catch {
        pos.onSocketLost(); // the relay also tries closing the socket between tries
        continue;
      }
      accepted++;
      const guess = new RefPhone(HOST, "Test Phone", "android");
      const g = await guess.afterClaim(STORE, "7K3M9Q2X", { attemptId: aid(i), attemptSecret: "s", deviceId: DEVICE, commitHex: "0".repeat(64) });
      numbers.add((await pos.onReveal(aid(i), g.pka, g.na)).sas);
      // ...and re-reveals the same attempt with other keys, which the POS ignores.
      const again = await guess.afterClaim(STORE, "7K3M9Q2X", { attemptId: aid(i), attemptSecret: "s", deviceId: DEVICE, commitHex: "0".repeat(64) });
      await expect(pos.onReveal(aid(i), again.pka, again.na)).rejects.toThrow(/already/);
      pos.onSocketLost();
    }
    expect(accepted).toBeLessThanOrEqual(LIMITS.maxAttemptsPerCode);
    expect(numbers.size).toBeLessThanOrEqual(LIMITS.maxAttemptsPerCode);
  });

  it("caps claims per day over all codes, and frees them after 24 hours", async () => {
    const { pos, clock, open } = posWithClock();
    let n = 0;
    // The owner keeps opening fresh codes (each worth 3 attempts) and a relay burns them.
    for (let code = 0; n < LIMITS.posClaimsPerDay; code++) {
      open(`CODE${code}`.padEnd(8, "A").slice(0, 8));
      for (let k = 0; k < LIMITS.maxAttemptsPerCode && n < LIMITS.posClaimsPerDay; k++, n++) {
        await pos.onClaim({ attemptId: aid(n), ...IDS });
        pos.expireAttempts();
      }
    }
    open("ZZZZZZZZ");
    await expect(pos.onClaim({ attemptId: aid(500), ...IDS })).rejects.toThrow(/daily/);
    clock.t += 24 * 3600_000 + 1;
    open("YYYYYYYY");
    await expect(pos.onClaim({ attemptId: aid(501), ...IDS })).resolves.toMatch(/^[0-9a-f]{64}$/);
  });

  it("an attempt lives 120 s on the POS too, whatever the server says", async () => {
    const { pos, clock, open } = posWithClock();
    open();
    const phone = new RefPhone(HOST, "Test Phone", "android");
    const commit = await pos.onClaim({ attemptId: aid(0), ...IDS });
    const { pka, na } = await phone.afterClaim(STORE, "7K3M9Q2X", { attemptId: aid(0), attemptSecret: "s", deviceId: DEVICE, commitHex: commit });
    clock.t += LIMITS.attemptDeadlineMs + 1;
    await expect(pos.onReveal(aid(0), pka, na)).rejects.toThrow(/unknown attempt/);
    await expect(pos.onClaim({ attemptId: aid(1), ...IDS })).resolves.toMatch(/^[0-9a-f]{64}$/); // freed
  });

  it("refuses an attempt_id of the wrong shape or for another store", async () => {
    const { pos, open } = posWithClock();
    open();
    await expect(pos.onClaim({ attemptId: "a1", ...IDS })).rejects.toThrow(/bad claim/);
    await expect(pos.onClaim({ attemptId: "f".repeat(24) + "0".repeat(16), ...IDS })).rejects.toThrow(/bad claim/);
    await expect(pos.onClaim({ attemptId: aid(0), ...IDS, deviceId: "xyz" })).rejects.toThrow(/bad claim/);
  });

  it("approve and reject burn the code on the POS", async () => {
    for (const approve of [true, false]) {
      const { pos, open } = posWithClock();
      open();
      const phone = new RefPhone(HOST, "Test Phone", "android");
      const commit = await pos.onClaim({ attemptId: aid(0), ...IDS });
      const { pka, na } = await phone.afterClaim(STORE, "7K3M9Q2X", { attemptId: aid(0), attemptSecret: "s", deviceId: DEVICE, commitHex: commit });
      await pos.onReveal(aid(0), pka, na);
      if (approve) await pos.approve(aid(0));
      else pos.reject(aid(0));
      await expect(pos.onClaim({ attemptId: aid(1), ...IDS })).rejects.toThrow(/no open pairing session/);
    }
  });

  it("R3: concurrent onReveal calls allow only the first reveal to succeed", async () => {
    const { pos, open } = posWithClock();
    open();
    const phone1 = new RefPhone(HOST, "Test Phone", "android");
    const phone2 = new RefPhone(HOST, "Test Phone", "android");
    const commit = await pos.onClaim({ attemptId: aid(0), ...IDS });
    const g1 = await phone1.afterClaim(STORE, "7K3M9Q2X", { attemptId: aid(0), attemptSecret: "s", deviceId: DEVICE, commitHex: commit });
    const g2 = await phone2.afterClaim(STORE, "7K3M9Q2X", { attemptId: aid(0), attemptSecret: "s", deviceId: DEVICE, commitHex: commit });

    const results = await Promise.allSettled([pos.onReveal(aid(0), g1.pka, g1.na), pos.onReveal(aid(0), g2.pka, g2.na)]);
    const fulfilled = results.filter((r) => r.status === "fulfilled");
    const rejected = results.filter((r): r is PromiseRejectedResult => r.status === "rejected");
    expect(fulfilled).toHaveLength(1);
    expect(rejected).toHaveLength(1);
    expect(String(rejected[0]!.reason)).toMatch(/already revealed/);
  });
});
