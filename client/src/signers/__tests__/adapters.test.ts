/**
 * Unit tests for WebAuthnAdapter, FreighterAdapter, and EphemeralP256Adapter.
 *
 * All browser APIs (navigator.credentials, window.freighter, crypto.subtle)
 * are mocked so the tests run in any Node environment.
 */

import { EphemeralP256Adapter } from "../EphemeralP256Adapter";
import { FreighterAdapter } from "../FreighterAdapter";
import { WebAuthnAdapter } from "../WebAuthnAdapter";

// ── Global mocks ──────────────────────────────────────────────────────────────

function setGlobal(key: string, value: unknown): void {
  (global as unknown as Record<string, unknown>)[key] = value;
}

afterEach(() => {
  delete (global as unknown as Record<string, unknown>).window;
  delete (global as unknown as Record<string, unknown>).navigator;
  delete (global as unknown as Record<string, unknown>).crypto;
});

// ── EphemeralP256Adapter ──────────────────────────────────────────────────────

describe("EphemeralP256Adapter", () => {
  function buildSubtleMock(): typeof crypto.subtle {
    const fakePrivateKey = { type: "private" } as CryptoKey;
    const fakePublicKey = { type: "public" } as CryptoKey;

    return {
      generateKey: jest.fn().mockResolvedValue({
        privateKey: fakePrivateKey,
        publicKey: fakePublicKey,
      }),
      exportKey: jest.fn().mockResolvedValue({
        x: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", // 32 zero bytes base64url
        y: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      }),
      sign: jest.fn().mockResolvedValue(new ArrayBuffer(64)),
    } as unknown as typeof crypto.subtle;
  }

  beforeEach(() => {
    setGlobal("crypto", { subtle: buildSubtleMock() });
  });

  it("isAvailable returns true when crypto.subtle is present", async () => {
    const adapter = new EphemeralP256Adapter();
    expect(await adapter.isAvailable()).toBe(true);
  });

  it("isAvailable returns false when crypto.subtle is absent", async () => {
    setGlobal("crypto", {});
    const adapter = new EphemeralP256Adapter();
    expect(await adapter.isAvailable()).toBe(false);
  });

  it("connect generates a key pair and returns a ConnectedSigner", async () => {
    const adapter = new EphemeralP256Adapter();
    const signer = await adapter.connect();

    expect(signer.adapterId).toBe("ephemeral-p256");
    expect(signer.kind).toBe("p256");
    expect(signer.publicKey).toHaveLength(65);
    expect(signer.publicKey[0]).toBe(0x04); // uncompressed SEC1 prefix
  });

  it("signAuthHash returns 64 bytes after connect()", async () => {
    const adapter = new EphemeralP256Adapter();
    await adapter.connect();

    const hash = new Uint8Array(32).fill(0xaa);
    const sig = await adapter.signAuthHash(hash);
    expect(sig).toHaveLength(64);
  });

  it("signAuthHash throws when connect() was not called", async () => {
    const adapter = new EphemeralP256Adapter();
    await expect(
      adapter.signAuthHash(new Uint8Array(32))
    ).rejects.toThrow(/connect\(\) before signAuthHash/i);
  });

  it("disconnect clears the key pair", async () => {
    const adapter = new EphemeralP256Adapter();
    await adapter.connect();
    await adapter.disconnect();

    // After disconnect, signAuthHash must throw.
    await expect(
      adapter.signAuthHash(new Uint8Array(32))
    ).rejects.toThrow(/connect\(\) before signAuthHash/i);
  });

  it("connect after disconnect generates a fresh key pair", async () => {
    const adapter = new EphemeralP256Adapter();
    const subtle = (global as unknown as { crypto: { subtle: { generateKey: jest.Mock } } })
      .crypto.subtle;

    await adapter.connect();
    await adapter.disconnect();
    await adapter.connect();

    expect(subtle.generateKey).toHaveBeenCalledTimes(2);
  });
});

// ── FreighterAdapter ──────────────────────────────────────────────────────────

describe("FreighterAdapter", () => {
  // A real Stellar G-address for a known 32-byte key.
  // G... strkey encodes version(1) + key(32) + checksum(2) in base32.
  // We use a minimal mock instead of a real key.
  const MOCK_G_ADDRESS =
    "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN";
  const MOCK_SIG_B64 = btoa(new Array(64).fill(0xcd).map(String.fromCharCode).join(""));

  function buildFreighterMock(): void {
    setGlobal("window", {
      freighter: {
        isConnected: jest.fn().mockResolvedValue(true),
        getPublicKey: jest.fn().mockResolvedValue(MOCK_G_ADDRESS),
        signAuthEntry: jest.fn().mockResolvedValue(MOCK_SIG_B64),
      },
    });
  }

  beforeEach(buildFreighterMock);

  it("isAvailable returns true when window.freighter is present", async () => {
    const adapter = new FreighterAdapter();
    expect(await adapter.isAvailable()).toBe(true);
  });

  it("isAvailable returns false when window.freighter is absent", async () => {
    setGlobal("window", {});
    const adapter = new FreighterAdapter();
    expect(await adapter.isAvailable()).toBe(false);
  });

  it("connect returns a ConnectedSigner with ed25519 kind", async () => {
    const adapter = new FreighterAdapter();
    const signer = await adapter.connect();

    expect(signer.adapterId).toBe("freighter");
    expect(signer.kind).toBe("ed25519");
    expect(signer.publicKey).toHaveLength(32);
  });

  it("signAuthHash returns 64-byte signature", async () => {
    const adapter = new FreighterAdapter();
    await adapter.connect();

    const sig = await adapter.signAuthHash(new Uint8Array(32).fill(0x42));
    expect(sig).toHaveLength(64);
  });

  it("disconnect clears connectedSigner without throwing", async () => {
    const adapter = new FreighterAdapter();
    await adapter.connect();
    await expect(adapter.disconnect()).resolves.toBeUndefined();
  });
});

// ── WebAuthnAdapter ───────────────────────────────────────────────────────────

describe("WebAuthnAdapter", () => {
  /**
   * Builds a minimal authenticator data blob that contains a fake COSE_Key
   * with x and y set to 32 bytes of 0xAA and 0xBB respectively.
   */
  function buildAuthData(includeCredential = true): ArrayBuffer {
    // rpIdHash (32) + flags (1) + signCount (4) = 37 bytes preamble
    const preamble = new Uint8Array(37);
    // aaguid (16) + credIdLen (2) + credId (4) + COSE_Key
    const aaguid = new Uint8Array(16);
    const credIdLen = new Uint8Array([0x00, 0x04]); // len = 4
    const credId = new Uint8Array(4).fill(0x01);

    // Minimal COSE_Key map (5-entry map header 0xa5):
    //   kty: 2 (EC2), alg: -7 (ES256), crv: 1 (P-256)
    //   -2 (x): bstr[32], -3 (y): bstr[32]
    const x = new Uint8Array(32).fill(0xaa);
    const y = new Uint8Array(32).fill(0xbb);
    const cose = new Uint8Array([
      0xa5,                   // map(5)
      0x01, 0x02,             // kty: 2
      0x03, 0x26,             // alg: -7 (0x26 = negative(6) → -7)
      0x20, 0x01,             // crv: 1
      0x21, 0x58, 0x20, ...x, // -2: bstr(32) = x
      0x22, 0x58, 0x20, ...y, // -3: bstr(32) = y
    ]);

    if (!includeCredential) {
      return new Uint8Array([...preamble]).buffer;
    }

    return new Uint8Array([
      ...preamble,
      ...aaguid,
      ...credIdLen,
      ...credId,
      ...cose,
    ]).buffer;
  }

  /** DER-encodes a 64-byte r||s into an ASN.1 SEQUENCE. */
  function rawToDer(r: Uint8Array, s: Uint8Array): ArrayBuffer {
    const encodeInt = (val: Uint8Array): Uint8Array => {
      // Prepend 0x00 if high bit set.
      const padded =
        val[0] >= 0x80
          ? new Uint8Array([0x00, ...val])
          : val;
      return new Uint8Array([0x02, padded.length, ...padded]);
    };
    const rDer = encodeInt(r);
    const sDer = encodeInt(s);
    const inner = new Uint8Array([...rDer, ...sDer]);
    return new Uint8Array([0x30, inner.length, ...inner]).buffer;
  }

  const MOCK_R = new Uint8Array(32).fill(0x11);
  const MOCK_S = new Uint8Array(32).fill(0x22);
  const MOCK_SIG_DER = rawToDer(MOCK_R, MOCK_S);
  const MOCK_CREDENTIAL_ID = new Uint8Array([0xc0, 0xff, 0xee]).buffer;

  function buildCredentialsMock(): void {
    setGlobal("window", {
      PublicKeyCredential: class {},
    });
    setGlobal("navigator", {
      credentials: {
        create: jest.fn().mockResolvedValue({
          rawId: MOCK_CREDENTIAL_ID,
          response: {
            getAuthenticatorData: () => buildAuthData(true),
          },
        }),
        get: jest.fn().mockResolvedValue({
          rawId: MOCK_CREDENTIAL_ID,
          response: {
            authenticatorData: buildAuthData(true),
            signature: MOCK_SIG_DER,
          },
        }),
      },
    });
  }

  beforeEach(buildCredentialsMock);

  it("isAvailable returns true when navigator.credentials is present", async () => {
    const adapter = new WebAuthnAdapter();
    expect(await adapter.isAvailable()).toBe(true);
  });

  it("isAvailable returns false when window.PublicKeyCredential is absent", async () => {
    setGlobal("window", {});
    const adapter = new WebAuthnAdapter();
    expect(await adapter.isAvailable()).toBe(false);
  });

  it("connect (new credential) returns a ConnectedSigner with webauthn kind", async () => {
    const adapter = new WebAuthnAdapter();
    const signer = await adapter.connect();

    expect(signer.adapterId).toBe("webauthn");
    expect(signer.kind).toBe("webauthn");
    expect(signer.publicKey).toHaveLength(65);
    expect(signer.publicKey[0]).toBe(0x04);
  });

  it("connect (new credential) stores x=0xAA and y=0xBB from auth data", async () => {
    const adapter = new WebAuthnAdapter();
    const signer = await adapter.connect();

    // x occupies bytes [1..32], y bytes [33..64]
    expect(signer.publicKey[1]).toBe(0xaa);
    expect(signer.publicKey[33]).toBe(0xbb);
  });

  it("signAuthHash decodes DER signature to raw r||s (64 bytes)", async () => {
    const adapter = new WebAuthnAdapter();
    await adapter.connect();

    const hash = new Uint8Array(32).fill(0x99);
    const sig = await adapter.signAuthHash(hash);

    expect(sig).toHaveLength(64);
    // First 32 bytes = r = 0x11, next 32 = s = 0x22
    expect(sig[0]).toBe(0x11);
    expect(sig[32]).toBe(0x22);
  });

  it("signAuthHash throws when connect() was not called", async () => {
    const adapter = new WebAuthnAdapter();
    await expect(
      adapter.signAuthHash(new Uint8Array(32))
    ).rejects.toThrow(/connect\(\) before signAuthHash/i);
  });

  it("disconnect clears credential and connectedSigner", async () => {
    const adapter = new WebAuthnAdapter();
    await adapter.connect();
    await adapter.disconnect();

    await expect(
      adapter.signAuthHash(new Uint8Array(32))
    ).rejects.toThrow(/connect\(\) before signAuthHash/i);
  });
});
