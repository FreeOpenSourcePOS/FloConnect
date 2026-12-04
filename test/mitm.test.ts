// Numeric-comparison pairing against a man in the middle. Pure crypto: no server involved, because the
// relay (the Worker, or anything between the apps) only forwards bytes. The reference sides are the same
// ones the integration tests use. What stops a relay from re-rolling attempts is in pos-limits.test.ts.
import { describe, expect, it } from "vitest";
import { RefPhone } from "./ref/phone.ts";
import { RefPos } from "./ref/pos.ts";

const STORE = "0123456789abcdef01234567";
const DEVICE = "fedcba9876543210";
const CODE = "7K3M9Q2X";
const HOST = "connect.test";
const IDS = { deviceId: DEVICE, deviceName: "Test Phone", platform: "android" };
// attempt_id = store_id + 16 hex, as the server mints it; the POS checks the shape.
const A1 = STORE + "0000000000000001";
const gid = (i: number) => STORE + (0x100 + i).toString(16).padStart(16, "0");

/** A POS with an open pairing session (the only state in which it accepts `pair.claim`). */
function openPos(host: string): RefPos {
  const pos = new RefPos(STORE, host);
  pos.sessionOpened(CODE, Date.now() + 60_000);
  return pos;
}

async function honestStart(posHost = HOST, phoneHost = HOST) {
  const pos = openPos(posHost);
  const phone = new RefPhone(phoneHost, "Test Phone", "android");
  const commitHex = await pos.onClaim({ attemptId: A1, ...IDS });
  const { pka, na } = await phone.afterClaim(STORE, CODE, { attemptId: A1, attemptSecret: "s", deviceId: DEVICE, commitHex });
  return { pos, phone, pka, na };
}

describe("numeric comparison", () => {
  it("honest run: both sides show the same number, and the phone unwraps K_dev", async () => {
    const { pos, phone, pka, na } = await honestStart();
    const r = await pos.onReveal(A1, pka, na);
    expect(await phone.onReveal(r.pkb, r.nb)).toBe(r.sas);
    const w = await pos.approve(A1);
    const kDev = await phone.unwrap(w.wrappedKey, w.keyId);
    expect(kDev).toEqual(pos.keys.get(DEVICE)!.kDev);
  });

  it("the POS accepts only the first reveal per attempt", async () => {
    const { pos, pka, na } = await honestStart();
    await pos.onReveal(A1, pka, na);
    await expect(pos.onReveal(A1, pka, na)).rejects.toThrow(/already/);
  });

  it("a relay that swaps the POS key but keeps the POS commitment is caught by the phone", async () => {
    const { pos, phone, pka, na } = await honestStart();
    await pos.onReveal(A1, pka, na);
    const relay = openPos(HOST);
    await relay.onClaim({ attemptId: A1, ...IDS });
    const fake = await relay.onReveal(A1, pka, na); // the relay's own (pkb', nb')
    await expect(phone.onReveal(fake.pkb, fake.nb)).rejects.toThrow("commit_mismatch");
  });

  it("a full relay (own commitment each way) produces different numbers, and only the relay can unwrap", async () => {
    const pos = openPos(HOST);
    const phone = new RefPhone(HOST, "Test Phone", "android");
    const relayFacingPhone = openPos(HOST); // the relay pretends to be the POS
    const relayFacingPos = new RefPhone(HOST, "Test Phone", "android"); // and pretends to be the phone

    // Phone side gets the relay's commitment; POS side gets the relay's claim.
    const fakeCommit = await relayFacingPhone.onClaim({ attemptId: A1, ...IDS });
    const realCommit = await pos.onClaim({ attemptId: A1, ...IDS });
    const { pka, na } = await phone.afterClaim(STORE, CODE, { attemptId: A1, attemptSecret: "s", deviceId: DEVICE, commitHex: fakeCommit });
    const up = await relayFacingPos.afterClaim(STORE, CODE, { attemptId: A1, attemptSecret: "s", deviceId: DEVICE, commitHex: realCommit });

    const posView = await pos.onReveal(A1, up.pka, up.na); // POS sees the relay's key
    const phoneView = await relayFacingPhone.onReveal(A1, pka, na); // phone sees the relay's key
    const phoneSas = await phone.onReveal(phoneView.pkb, phoneView.nb);
    await relayFacingPos.onReveal(posView.pkb, posView.nb);

    expect(phoneSas).not.toBe(posView.sas); // an owner who compares rejects (10^-6 chance of a collision)

    // Residual risk, stated plainly: if the owner approved anyway, only the relay could unwrap.
    const w = await pos.approve(A1);
    await expect(phone.unwrap(w.wrappedKey, w.keyId)).rejects.toThrow();
    expect(await relayFacingPos.unwrap(w.wrappedKey, w.keyId)).toEqual(pos.keys.get(DEVICE)!.kDev);
  });

  it("grinding fails: the relay must commit to (pka, Na) before it learns Nb", async () => {
    // Fix what the phone will show, then try 100 random keys and nonces against fresh POS attempts.
    // (Fresh POS objects stand in for a relay with unlimited attempts, which a real POS refuses:
    // see pos-limits.test.ts. This test is about the cryptography alone.)
    const relayPos = openPos(HOST);
    const phone = new RefPhone(HOST, "Test Phone", "android");
    const commit = await relayPos.onClaim({ attemptId: A1, ...IDS });
    const { pka, na } = await phone.afterClaim(STORE, CODE, { attemptId: A1, attemptSecret: "s", deviceId: DEVICE, commitHex: commit });
    const r = await relayPos.onReveal(A1, pka, na);
    const target = await phone.onReveal(r.pkb, r.nb);

    let hits = 0;
    for (let i = 0; i < 100; i++) {
      const pos = openPos(HOST);
      await pos.onClaim({ attemptId: gid(i), ...IDS });
      const guess = new RefPhone(HOST, "Test Phone", "android");
      const g = await guess.afterClaim(STORE, CODE, { attemptId: gid(i), attemptSecret: "s", deviceId: DEVICE, commitHex: "0".repeat(64) });
      const shown = await pos.onReveal(gid(i), g.pka, g.na);
      if (shown.sas === target) hits++;
    }
    expect(hits).toBe(0); // each try matches with probability 10^-6
  });

  it("a relay on another host changes the transcript: the phone rejects the commitment", async () => {
    const { pos, phone, pka, na } = await honestStart("connect.test", "evil.test");
    const r = await pos.onReveal(A1, pka, na);
    await expect(phone.onReveal(r.pkb, r.nb)).rejects.toThrow("commit_mismatch");
  });

  it("a changed device name or platform changes the transcript too", async () => {
    const pos = openPos(HOST);
    const phone = new RefPhone(HOST, "Test Phone", "android");
    const commit = await pos.onClaim({ attemptId: A1, ...IDS, deviceName: "Someone Else" });
    const { pka, na } = await phone.afterClaim(STORE, CODE, { attemptId: A1, attemptSecret: "s", deviceId: DEVICE, commitHex: commit });
    const r = await pos.onReveal(A1, pka, na);
    await expect(phone.onReveal(r.pkb, r.nb)).rejects.toThrow("commit_mismatch");
  });
});
