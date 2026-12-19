/**
 * Ephemeral P-256 session key adapter — maps to the `p256-verifier` on-chain
 * contract.
 *
 * Generates a one-time `P-256` key pair via the Web Crypto API and stores
 * it only in memory for the duration of the session.  On `disconnect()` the
 * private key is explicitly cleared and the reference is dropped.
 *
 * Intended for short-lived session keys where the signer needs no hardware or
 * browser-extension interaction (e.g. automated trading bots, server-side
 * relayers, test harnesses).
 */

import type {
  ConnectedSigner,
  SignContext,
  SignerAdapter,
  SignerKind,
} from "./types";

// ── Helpers ───────────────────────────────────────────────────────────────────

/**
 * Extracts the raw 65-byte uncompressed SEC1 point (0x04 || X || Y) from a
 * CryptoKey in JWK form.
 */
async function exportUncompressedPublicKey(key: CryptoKey): Promise<Uint8Array> {
  const jwk = await crypto.subtle.exportKey("jwk", key);
  if (!jwk.x || !jwk.y) {
    throw new Error("EphemeralP256Adapter: JWK missing x/y coordinates");
  }
  const decode = (b64url: string): Uint8Array => {
    const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/");
    const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    const binary = atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  };
  const x = decode(jwk.x);
  const y = decode(jwk.y);
  const out = new Uint8Array(65);
  out[0] = 0x04;
  out.set(x, 1);
  out.set(y, 33);
  return out;
}

/**
 * Converts a DER-encoded ECDSA signature to raw `r || s` (64 bytes).
 * SubtleCrypto's `sign` returns IEEE P1363 format (raw r || s) for
 * `ECDSA` with `namedCurve: "P-256"` — no DER decoding is needed here.
 * This helper is kept for completeness in case a future import path differs.
 */
function p1363ToRawRS(sig: ArrayBuffer): Uint8Array {
  // SubtleCrypto P-256 sign returns exactly 64 bytes in P1363 (r || s).
  return new Uint8Array(sig);
}

// ── Adapter ───────────────────────────────────────────────────────────────────

export class EphemeralP256Adapter implements SignerAdapter {
  readonly id = "ephemeral-p256";
  readonly verifierKind: SignerKind = "p256";

  private keyPair: CryptoKeyPair | undefined;
  private connectedSigner: ConnectedSigner | undefined;

  async isAvailable(): Promise<boolean> {
    return (
      typeof crypto !== "undefined" &&
      typeof crypto.subtle?.generateKey === "function"
    );
  }

  /**
   * Generates a fresh ephemeral P-256 key pair and returns the public key.
   * The private key is held only in memory and never exported.
   */
  async connect(): Promise<ConnectedSigner> {
    if (!(await this.isAvailable())) {
      throw new Error(
        "EphemeralP256Adapter: Web Crypto API (crypto.subtle) is not available"
      );
    }

    this.keyPair = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      false, // not extractable — private key stays in the browser's key store
      ["sign"]
    );

    const publicKey = await exportUncompressedPublicKey(this.keyPair.publicKey);
    this.connectedSigner = {
      adapterId: this.id,
      kind: this.verifierKind,
      publicKey,
      label: "Ephemeral P-256 session key",
    };
    return this.connectedSigner;
  }

  /**
   * Signs the 32-byte hash with the ephemeral P-256 private key and returns
   * the raw 64-byte `r || s` signature (P1363 format, as returned by
   * SubtleCrypto).
   */
  async signAuthHash(
    hash: Uint8Array,
    _context?: SignContext
  ): Promise<Uint8Array> {
    if (!this.keyPair) {
      throw new Error(
        "EphemeralP256Adapter: call connect() before signAuthHash()"
      );
    }

    const sig = await crypto.subtle.sign(
      { name: "ECDSA", hash: { name: "SHA-256" } },
      this.keyPair.privateKey,
      hash
    );

    return p1363ToRawRS(sig);
  }

  /**
   * Clears the in-memory key pair. Because the private key was generated with
   * `extractable: false`, it cannot be exported; dropping the reference is
   * sufficient to prevent further use.
   */
  async disconnect(): Promise<void> {
    this.keyPair = undefined;
    this.connectedSigner = undefined;
  }
}
