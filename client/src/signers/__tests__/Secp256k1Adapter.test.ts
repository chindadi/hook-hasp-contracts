/**
 * Unit tests for Secp256k1Adapter.
 *
 * Tests the core normalization and validation logic without a real browser
 * environment by mocking `window.ethereum`.
 */

import { Secp256k1Adapter } from "../Secp256k1Adapter";

// ── Mock window.ethereum ──────────────────────────────────────────────────────

function buildEthMock(signResult: string): void {
  (global as unknown as { window: unknown }).window = {
    ethereum: {
      async request({ method }: { method: string; params?: unknown[] }) {
        if (method === "eth_requestAccounts") {
          return ["0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"];
        }
        if (method === "eth_sign") {
          return signResult;
        }
        throw new Error(`Unexpected method: ${method}`);
      },
    },
  };
}

/** Builds a hex signature string with the given v byte. */
function buildSigHex(r: Uint8Array, s: Uint8Array, v: number): string {
  const bytes = new Uint8Array(65);
  bytes.set(r, 0);
  bytes.set(s, 32);
  bytes[64] = v;
  return (
    "0x" +
    Array.from(bytes)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("")
  );
}

/** Low-S value: s = 1 (well below half-order). */
const LOW_S = new Uint8Array(32).fill(0);
LOW_S[31] = 0x01;

/** High-S value: s = HALF_ORDER + 1 — first byte 0x80, rest max. */
const HIGH_S = new Uint8Array(32).fill(0xff);
HIGH_S[0] = 0x80;

const SAMPLE_R = new Uint8Array(32).fill(0xab);
const HASH = new Uint8Array(32).fill(0x11);

// ── Tests ─────────────────────────────────────────────────────────────────────

describe("Secp256k1Adapter", () => {
  afterEach(() => {
    delete (global as unknown as Record<string, unknown>).window;
  });

  describe("signAuthHash — recovery id normalization", () => {
    it("normalizes v=27 to recovery_id=0", async () => {
      buildEthMock(buildSigHex(SAMPLE_R, LOW_S, 27));
      const adapter = new Secp256k1Adapter();
      // Bypass connect() by injecting the account directly.
      (adapter as unknown as { account: string }).account =
        "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

      const sig = await adapter.signAuthHash(HASH);
      expect(sig[64]).toBe(0); // recovery_id normalized from 27 → 0
    });

    it("normalizes v=28 to recovery_id=1", async () => {
      buildEthMock(buildSigHex(SAMPLE_R, LOW_S, 28));
      const adapter = new Secp256k1Adapter();
      (adapter as unknown as { account: string }).account =
        "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

      const sig = await adapter.signAuthHash(HASH);
      expect(sig[64]).toBe(1); // recovery_id normalized from 28 → 1
    });

    it("passes v=0 unchanged", async () => {
      buildEthMock(buildSigHex(SAMPLE_R, LOW_S, 0));
      const adapter = new Secp256k1Adapter();
      (adapter as unknown as { account: string }).account =
        "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

      const sig = await adapter.signAuthHash(HASH);
      expect(sig[64]).toBe(0);
    });

    it("passes v=1 unchanged", async () => {
      buildEthMock(buildSigHex(SAMPLE_R, LOW_S, 1));
      const adapter = new Secp256k1Adapter();
      (adapter as unknown as { account: string }).account =
        "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

      const sig = await adapter.signAuthHash(HASH);
      expect(sig[64]).toBe(1);
    });
  });

  describe("signAuthHash — high-S rejection", () => {
    it("rejects a high-S signature", async () => {
      buildEthMock(buildSigHex(SAMPLE_R, HIGH_S, 27));
      const adapter = new Secp256k1Adapter();
      (adapter as unknown as { account: string }).account =
        "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

      await expect(adapter.signAuthHash(HASH)).rejects.toThrow(
        /high-S signature rejected/i
      );
    });

    it("accepts a low-S signature", async () => {
      buildEthMock(buildSigHex(SAMPLE_R, LOW_S, 27));
      const adapter = new Secp256k1Adapter();
      (adapter as unknown as { account: string }).account =
        "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

      const sig = await adapter.signAuthHash(HASH);
      expect(sig).toHaveLength(65);
    });
  });

  describe("signAuthHash — preconditions", () => {
    it("throws when connect() was not called first", async () => {
      buildEthMock(buildSigHex(SAMPLE_R, LOW_S, 27));
      const adapter = new Secp256k1Adapter();
      await expect(adapter.signAuthHash(HASH)).rejects.toThrow(
        /connect\(\) before signAuthHash/i
      );
    });
  });

  describe("disconnect", () => {
    it("clears account and connectedSigner", async () => {
      buildEthMock(buildSigHex(SAMPLE_R, LOW_S, 27));
      const adapter = new Secp256k1Adapter();
      (adapter as unknown as { account: string }).account = "0xabc";
      await adapter.disconnect();
      expect(
        (adapter as unknown as { account: unknown }).account
      ).toBeUndefined();
    });
  });

  describe("isAvailable", () => {
    it("returns true when window.ethereum is present", async () => {
      buildEthMock(buildSigHex(SAMPLE_R, LOW_S, 0));
      const adapter = new Secp256k1Adapter();
      expect(await adapter.isAvailable()).toBe(true);
    });

    it("returns false when window.ethereum is absent", async () => {
      (global as unknown as { window: unknown }).window = {};
      const adapter = new Secp256k1Adapter();
      expect(await adapter.isAvailable()).toBe(false);
    });
  });
});
