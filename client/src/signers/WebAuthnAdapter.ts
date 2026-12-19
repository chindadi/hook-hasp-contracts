/**
 * WebAuthn passkey adapter — maps to the `webauthn-verifier` on-chain
 * contract (P-256 with a WebAuthn ceremony).
 *
 * Uses `navigator.credentials` to create/get a passkey and returns the
 * raw `r || s` (64 bytes) extracted from the authenticator's DER-encoded
 * ECDSA signature.
 */

import type {
  ConnectedSigner,
  SignContext,
  SignerAdapter,
  SignerKind,
} from "./types";

// ── DER helpers ───────────────────────────────────────────────────────────────

/**
 * Decodes a DER-encoded ECDSA signature into raw `r || s` (64 bytes).
 * DER layout: 0x30 <total-len> 0x02 <r-len> <r> 0x02 <s-len> <s>
 */
function derToRawRS(der: Uint8Array): Uint8Array {
  if (der[0] !== 0x30) {
    throw new Error("WebAuthnAdapter: not a DER SEQUENCE");
  }
  let offset = 2; // skip 0x30 <len>
  if (der[offset] !== 0x02) {
    throw new Error("WebAuthnAdapter: expected INTEGER tag for r");
  }
  offset += 1;
  const rLen = der[offset++];
  // DER integers are big-endian and may have a leading 0x00 padding byte.
  const rStart = rLen > 32 ? offset + (rLen - 32) : offset;
  const rPad = rLen < 32 ? 32 - rLen : 0;
  offset += rLen;

  if (der[offset] !== 0x02) {
    throw new Error("WebAuthnAdapter: expected INTEGER tag for s");
  }
  offset += 1;
  const sLen = der[offset++];
  const sStart = sLen > 32 ? offset + (sLen - 32) : offset;
  const sPad = sLen < 32 ? 32 - sLen : 0;

  const out = new Uint8Array(64);
  out.fill(0, 0, rPad);
  out.set(der.slice(rStart, rStart + Math.min(rLen, 32)), rPad);
  out.fill(0, 32, 32 + sPad);
  out.set(der.slice(sStart, sStart + Math.min(sLen, 32)), 32 + sPad);
  return out;
}

// ── Adapter ───────────────────────────────────────────────────────────────────

export class WebAuthnAdapter implements SignerAdapter {
  readonly id = "webauthn";
  readonly verifierKind: SignerKind = "webauthn";

  /**
   * Optional credential ID of an already-registered passkey. When provided,
   * `connect()` calls `navigator.credentials.get()` to retrieve rather than
   * `create()`.
   */
  private credentialId: BufferSource | undefined;
  private connectedSigner: ConnectedSigner | undefined;

  constructor(options?: { credentialId?: BufferSource }) {
    this.credentialId = options?.credentialId;
  }

  async isAvailable(): Promise<boolean> {
    return (
      typeof window !== "undefined" &&
      typeof window.PublicKeyCredential !== "undefined" &&
      typeof navigator?.credentials?.create === "function"
    );
  }

  async connect(): Promise<ConnectedSigner> {
    if (!(await this.isAvailable())) {
      throw new Error("WebAuthnAdapter: WebAuthn is not available");
    }

    let publicKeyBytes: Uint8Array;
    let label: string;

    if (this.credentialId) {
      // Retrieve existing passkey — perform a zero-byte assertion to extract
      // the public key from the response's authenticator data.
      const assertion = (await navigator.credentials.get({
        publicKey: {
          challenge: crypto.getRandomValues(new Uint8Array(32)),
          allowCredentials: [
            { type: "public-key", id: this.credentialId },
          ],
          userVerification: "preferred",
        },
      })) as PublicKeyCredential;

      const authData = new Uint8Array(
        (assertion.response as AuthenticatorAssertionResponse).authenticatorData
      );
      publicKeyBytes = extractP256PublicKey(authData);
      label = "Passkey (existing)";
    } else {
      // Register a new passkey.
      const credential = (await navigator.credentials.create({
        publicKey: {
          challenge: crypto.getRandomValues(new Uint8Array(32)),
          rp: { name: "Hook-Hasp" },
          user: {
            id: crypto.getRandomValues(new Uint8Array(16)),
            name: "hook-hasp-user",
            displayName: "Hook-Hasp User",
          },
          pubKeyCredParams: [{ type: "public-key", alg: -7 }], // ES256
          authenticatorSelection: {
            residentKey: "preferred",
            userVerification: "preferred",
          },
        },
      })) as PublicKeyCredential;

      const attResp =
        credential.response as AuthenticatorAttestationResponse;
      const authData = new Uint8Array(attResp.getAuthenticatorData());
      publicKeyBytes = extractP256PublicKey(authData);
      this.credentialId = credential.rawId;
      label = "Passkey (new)";
    }

    this.connectedSigner = {
      adapterId: this.id,
      kind: this.verifierKind,
      publicKey: publicKeyBytes,
      label,
    };
    return this.connectedSigner;
  }

  async signAuthHash(
    hash: Uint8Array,
    _context?: SignContext
  ): Promise<Uint8Array> {
    if (!this.credentialId) {
      throw new Error(
        "WebAuthnAdapter: call connect() before signAuthHash()"
      );
    }

    const assertion = (await navigator.credentials.get({
      publicKey: {
        challenge: hash,
        allowCredentials: [{ type: "public-key", id: this.credentialId }],
        userVerification: "preferred",
      },
    })) as PublicKeyCredential;

    const sig = new Uint8Array(
      (assertion.response as AuthenticatorAssertionResponse).signature
    );
    return derToRawRS(sig);
  }

  async disconnect(): Promise<void> {
    this.connectedSigner = undefined;
    // credentialId is not sensitive (it's a public handle), but clear it
    // so connect() will prompt for a fresh credential next time.
    this.credentialId = undefined;
  }
}

// ── Internal helpers ──────────────────────────────────────────────────────────

/**
 * Extracts the 65-byte uncompressed P-256 public key from CBOR-encoded
 * COSE_Key data embedded in the authenticator data blob returned during
 * credential creation.
 *
 * Authenticator data layout (spec §6.1):
 *   rpIdHash[32] | flags[1] | signCount[4] | attestedCredentialData...
 * attestedCredentialData:
 *   aaguid[16] | credIdLen[2] | credId[credIdLen] | COSE_Key[...]
 *
 * We do a minimal CBOR parse: locate the -2 (x) and -3 (y) integer keys
 * and read the 32-byte values that follow, then prepend 0x04.
 */
function extractP256PublicKey(authData: Uint8Array): Uint8Array {
  // Skip rpIdHash (32) + flags (1) + signCount (4) + aaguid (16) = 53 bytes.
  const credIdLenOffset = 53;
  const credIdLen =
    (authData[credIdLenOffset] << 8) | authData[credIdLenOffset + 1];
  const coseOffset = credIdLenOffset + 2 + credIdLen;
  const cose = authData.slice(coseOffset);

  // Minimal CBOR map scan: find key -2 (0x21) and -3 (0x22) byte values.
  let x: Uint8Array | undefined;
  let y: Uint8Array | undefined;
  let i = 0;

  // Skip the outer map header (0xa5 for 5-entry map, etc.).
  if ((cose[i] & 0xe0) === 0xa0) i += 1;

  while (i < cose.length - 2 && (!x || !y)) {
    // Negative integer key: 0x20 = -1, 0x21 = -2, 0x22 = -3
    const keyByte = cose[i];
    if (keyByte === 0x21 || keyByte === 0x22) {
      i += 1;
      // Expect a byte string of length 32: 0x58 0x20 or 0x40..0x57
      if (cose[i] === 0x58 && cose[i + 1] === 0x20) {
        i += 2;
        const val = cose.slice(i, i + 32);
        if (keyByte === 0x21) x = val;
        else y = val;
        i += 32;
      } else {
        i += 1;
      }
    } else {
      i += 1;
    }
  }

  if (!x || !y) {
    throw new Error(
      "WebAuthnAdapter: could not extract P-256 public key from authenticator data"
    );
  }

  const out = new Uint8Array(65);
  out[0] = 0x04;
  out.set(x, 1);
  out.set(y, 33);
  return out;
}
