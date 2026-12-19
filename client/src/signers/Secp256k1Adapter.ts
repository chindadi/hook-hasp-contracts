/**
 * secp256k1 EVM wallet adapter — maps to the `secp256k1-verifier` on-chain
 * contract.
 *
 * Communicates through the `window.ethereum` EIP-1193 provider injected by
 * MetaMask and compatible EVM wallets.
 *
 * Key normalization rules (from README.md and secp256k1-verifier):
 * - Recovery ID is normalized from Ethereum's legacy `v = 27/28` to raw
 *   ECDSA `recovery_id = 0/1` before returning.
 * - High-S signatures are rejected: the Soroban host enforces low-S and
 *   will error if a high-S signature is submitted.  Callers that produce
 *   high-S signatures must normalize them before calling `signAuthHash`.
 */

import type {
  ConnectedSigner,
  SignContext,
  SignerAdapter,
  SignerKind,
} from "./types";

// ── Minimal EIP-1193 window type ──────────────────────────────────────────────

interface Eip1193Provider {
  request(args: { method: string; params?: unknown[] }): Promise<unknown>;
}

function getEthereum(): Eip1193Provider {
  const w = window as unknown as { ethereum?: Eip1193Provider };
  if (!w.ethereum) {
    throw new Error(
      "Secp256k1Adapter: window.ethereum is not available. Install MetaMask or a compatible EVM wallet."
    );
  }
  return w.ethereum;
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/** Converts a hex string (with or without 0x prefix) to a Uint8Array. */
function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) {
    throw new Error(`Secp256k1Adapter: odd-length hex string "${hex}"`);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Normalizes Ethereum's legacy `v` value (27 or 28) to the raw ECDSA
 * recovery ID (0 or 1) used by `secp256k1-verifier`.
 *
 * Per the verifier contract doc: "Clients that receive an Ethereum-style v
 * value such as 27 or 28 must normalize it off-chain."
 */
function normalizeRecoveryId(v: number): number {
  if (v === 27) return 0;
  if (v === 28) return 1;
  if (v === 0 || v === 1) return v;
  throw new Error(
    `Secp256k1Adapter: unexpected recovery id v=${v}; expected 27, 28, 0, or 1`
  );
}

/**
 * Checks whether the S component of a secp256k1 signature is in the upper
 * half of the curve order (high-S). The curve order n for secp256k1 is:
 *   n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
 * Half-order = n >> 1.
 */
const HALF_ORDER = new Uint8Array([
  0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xff, 0xff, 0xff, 0xff, 0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d,
  0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
]);

function isHighS(s: Uint8Array): boolean {
  for (let i = 0; i < 32; i++) {
    if (s[i] > HALF_ORDER[i]) return true;
    if (s[i] < HALF_ORDER[i]) return false;
  }
  return false; // equal to half-order is not high-S
}

// ── Adapter ───────────────────────────────────────────────────────────────────

export class Secp256k1Adapter implements SignerAdapter {
  readonly id = "secp256k1";
  readonly verifierKind: SignerKind = "secp256k1";

  private account: string | undefined;
  private connectedSigner: ConnectedSigner | undefined;

  async isAvailable(): Promise<boolean> {
    try {
      getEthereum();
      return true;
    } catch {
      return false;
    }
  }

  async connect(): Promise<ConnectedSigner> {
    const eth = getEthereum();
    const accounts = (await eth.request({
      method: "eth_requestAccounts",
    })) as string[];

    if (!accounts.length) {
      throw new Error("Secp256k1Adapter: no accounts returned by wallet");
    }
    this.account = accounts[0];

    // Recover the uncompressed 65-byte public key by signing a known message
    // and recovering the key from the signature.  We use a fixed placeholder
    // payload so the key derivation call does not look like a real auth request.
    const placeholder = new Uint8Array(32).fill(0xde);
    const pubKey = await this.recoverPublicKey(placeholder);

    this.connectedSigner = {
      adapterId: this.id,
      kind: this.verifierKind,
      publicKey: pubKey,
      label: `EVM wallet (${this.account.slice(0, 6)}…${this.account.slice(-4)})`,
    };
    return this.connectedSigner;
  }

  /**
   * Signs the 32-byte Soroban auth hash and returns a 65-byte signature
   * `r[32] || s[32] || recovery_id[1]` with:
   * - recovery_id normalized from 27/28 → 0/1
   * - High-S rejection enforced (throws if s > half-order)
   */
  async signAuthHash(
    hash: Uint8Array,
    _context?: SignContext
  ): Promise<Uint8Array> {
    if (!this.account) {
      throw new Error(
        "Secp256k1Adapter: call connect() before signAuthHash()"
      );
    }

    const eth = getEthereum();
    const hashHex =
      "0x" +
      Array.from(hash)
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");

    // `eth_sign` signs the raw bytes without any Ethereum prefix hash.
    const sigHex = (await eth.request({
      method: "eth_sign",
      params: [this.account, hashHex],
    })) as string;

    const sigBytes = hexToBytes(sigHex);
    if (sigBytes.length !== 65) {
      throw new Error(
        `Secp256k1Adapter: unexpected signature length ${sigBytes.length}`
      );
    }

    const r = sigBytes.slice(0, 32);
    const s = sigBytes.slice(32, 64);
    const v = sigBytes[64];

    if (isHighS(s)) {
      throw new Error(
        "Secp256k1Adapter: high-S signature rejected. The Soroban host " +
          "requires low-S normalization; please use a wallet that enforces " +
          "EIP-2 low-S or normalize before signing."
      );
    }

    const recoveryId = normalizeRecoveryId(v);
    const out = new Uint8Array(65);
    out.set(r, 0);
    out.set(s, 32);
    out[64] = recoveryId;
    return out;
  }

  async disconnect(): Promise<void> {
    this.account = undefined;
    this.connectedSigner = undefined;
  }

  // ── Private ────────────────────────────────────────────────────────────────

  /**
   * Recovers the 65-byte uncompressed SEC1 public key from an `eth_sign`
   * result over `payload`.  Used once during `connect()` to populate
   * `ConnectedSigner.publicKey`.
   */
  private async recoverPublicKey(payload: Uint8Array): Promise<Uint8Array> {
    // We call signAuthHash logic inline here, but on the placeholder payload.
    const eth = getEthereum();
    const hashHex =
      "0x" +
      Array.from(payload)
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");

    const sigHex = (await eth.request({
      method: "eth_sign",
      params: [this.account, hashHex],
    })) as string;

    const sigBytes = hexToBytes(sigHex);
    const r = sigBytes.slice(0, 32);
    const s = sigBytes.slice(32, 64);
    const v = sigBytes[64];
    const recoveryId = normalizeRecoveryId(v);

    // Perform EC recovery using SubtleCrypto is not available for secp256k1.
    // We rely on the wallet having exposed the account address, which lets
    // the caller verify on-chain. The public key is reconstructed here via
    // a lightweight secp256k1 recovery shim (import from project deps or
    // use the @noble/secp256k1 library available in the frontend bundle).
    //
    // For environments without a recovery shim, return a placeholder that
    // the caller replaces using the on-chain verifier's `canonicalize_key`.
    const { recoverPublicKey: nobleRecover } = await import(
      /* webpackChunkName: "noble-secp256k1" */ "@noble/secp256k1"
    ).catch(() => ({ recoverPublicKey: null }));

    if (nobleRecover) {
      const sigCompact = new Uint8Array([...r, ...s]);
      const pubKey = nobleRecover(payload, sigCompact, recoveryId);
      return pubKey; // 65 bytes, uncompressed
    }

    // Fallback: return a 65-byte zero-prefixed placeholder. The caller must
    // supply the public key from another source (e.g. `eth_getEncryptionPublicKey`
    // or the account's on-chain verifier entry).
    const placeholder = new Uint8Array(65);
    placeholder[0] = 0x04;
    return placeholder;
  }
}
