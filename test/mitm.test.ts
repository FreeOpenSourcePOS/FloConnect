// Numeric-comparison pairing against a man in the middle. Pure crypto: no server involved, because the
// relay (the Worker, or anything between the apps) only forwards bytes. The reference sides are the same
// ones the integration tests use.
import { describe, expect, it } from "vitest";
import { RefPhone } from "./ref/phone.ts";
import { RefPos } from "./ref/pos.ts";

const STORE = "0123456789abcdef01234567";
const DEVICE = "fedcba9876543210";
const CODE = "7K3M9Q2X";
const HOST = "connect.test";
const IDS = { deviceId: DEVICE, deviceName: "Test Phone", platform: "android", code: CODE };

async function honestStart(posHost = HOST, phoneHost = HOST) {
  const pos = new RefPos(STORE, posHost);
  const phone = new RefPhone(phoneHost, "Test Phone", "android");
  const commitHex = await pos.onClaim({ attemptId: "a1", ...IDS });
  const { pka, na } = await phone.afterClaim(STORE, CODE, { attemptId: "a1", attemptSecret: "s", deviceId: DEVICE, commitHex });
  return { pos, phone, pka, na };
}

describe("numeric comparison", () => {
  it("honest run: both sides show the same number, and the phone unwraps K_dev", async () => {
    const { pos, phone, pka, na } = await honestStart();
    const r = await pos.onReveal("a1", pka, na);
    expect(await phone.onReveal(r.pkb, r.nb)).toBe(r.sas);
    const w = await pos.approve("a1");
    const kDev = await phone.unwrap(w.wrappedKey, w.keyId);
    expect(kDev).toEqual(pos.keys.get(DEVICE)!.kDev);
  });

  it("the POS accepts only the first reveal per attempt", async () => {
    const { pos, pka, na } = await honestStart();
    await pos.onReveal("a1", pka, na);
    await expect(pos.onReveal("a1", pka, na)).rejects.toThrow(/already/);
  });

  it("a relay that swaps the POS key but keeps the POS commitment is caught by the phone", async () => {
    const { pos, phone, pka, na } = await honestStart();
    await pos.onReveal("a1", pka, na);
    const relay = new RefPos(STORE, HOST);
    await relay.onClaim({ attemptId: "a1", ...IDS });
    const fake = await relay.onReveal("a1", pka, na); // the relay's own (pkb', nb')
    await expect(phone.onReveal(fake.pkb, fake.nb)).rejects.toThrow("commit_mismatch");
  });

  it("a full relay (own commitment each way) produces different numbers, and only the relay can unwrap", async () => {
    const pos = new RefPos(STORE, HOST);
    const phone = new RefPhone(HOST, "Test Phone", "android");
    const relayFacingPhone = new RefPos(STORE, HOST); // the relay pretends to be the POS
    const relayFacingPos = new RefPhone(HOST, "Test Phone", "android"); // and pretends to be the phone

    // Phone side gets the relay's commitment; POS side gets the relay's claim.
    const fakeCommit = await relayFacingPhone.onClaim({ attemptId: "a1", ...IDS });
    const realCommit = await pos.onClaim({ attemptId: "a1", ...IDS });
    const { pka, na } = await phone.afterClaim(STORE, CODE, { attemptId: "a1", attemptSecret: "s", deviceId: DEVICE, commitHex: fakeCommit });
    const up = await relayFacingPos.afterClaim(STORE, CODE, { attemptId: "a1", attemptSecret: "s", deviceId: DEVICE, commitHex: realCommit });

    const posView = await pos.onReveal("a1", up.pka, up.na); // POS sees the relay's key
    const phoneView = await relayFacingPhone.onReveal("a1", pka, na); // phone sees the relay's key
    const phoneSas = await phone.onReveal(phoneView.pkb, phoneView.nb);
    await relayFacingPos.onReveal(posView.pkb, posView.nb);

    expect(phoneSas).not.toBe(posView.sas); // an owner who compares rejects (10^-6 chance of a collision)

    // Residual risk, stated plainly: if the owner approved anyway, only the relay could unwrap.
    const w = await pos.approve("a1");
    await expect(phone.unwrap(w.wrappedKey, w.keyId)).rejects.toThrow();
    expect(await relayFacingPos.unwrap(w.wrappedKey, w.keyId)).toEqual(pos.keys.get(DEVICE)!.kDev);
  });

  it("grinding fails: the relay must commit to (pka, Na) before it learns Nb", async () => {
    // Fix what the phone will show, then try 100 random keys and nonces against fresh POS attempts.
    const relayPos = new RefPos(STORE, HOST);
    const phone = new RefPhone(HOST, "Test Phone", "android");
    const commit = await relayPos.onClaim({ attemptId: "a1", ...IDS });
    const { pka, na } = await phone.afterClaim(STORE, CODE, { attemptId: "a1", attemptSecret: "s", deviceId: DEVICE, commitHex: commit });
    const r = await relayPos.onReveal("a1", pka, na);
    const target = await phone.onReveal(r.pkb, r.nb);

    let hits = 0;
    for (let i = 0; i < 100; i++) {
      const pos = new RefPos(STORE, HOST);
      await pos.onClaim({ attemptId: `g${i}`, ...IDS });
      const guess = new RefPhone(HOST, "Test Phone", "android");
      const g = await guess.afterClaim(STORE, CODE, { attemptId: `g${i}`, attemptSecret: "s", deviceId: DEVICE, commitHex: "0".repeat(64) });
      const shown = await pos.onReveal(`g${i}`, g.pka, g.na);
      if (shown.sas === target) hits++;
    }
    expect(hits).toBe(0); // each try matches with probability 10^-6
  });

  it("a relay on another host changes the transcript: the phone rejects the commitment", async () => {
    const { pos, phone, pka, na } = await honestStart("connect.test", "evil.test");
    const r = await pos.onReveal("a1", pka, na);
    await expect(phone.onReveal(r.pkb, r.nb)).rejects.toThrow("commit_mismatch");
  });

  it("a changed device name or platform changes the transcript too", async () => {
    const pos = new RefPos(STORE, HOST);
    const phone = new RefPhone(HOST, "Test Phone", "android");
    const commit = await pos.onClaim({ attemptId: "a1", ...IDS, deviceName: "Someone Else" });
    const { pka, na } = await phone.afterClaim(STORE, CODE, { attemptId: "a1", attemptSecret: "s", deviceId: DEVICE, commitHex: commit });
    const r = await pos.onReveal("a1", pka, na);
    await expect(phone.onReveal(r.pkb, r.nb)).rejects.toThrow("commit_mismatch");
  });
});
