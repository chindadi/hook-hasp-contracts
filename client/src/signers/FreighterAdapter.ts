/**
 * Freighter wallet adapter — maps to the Ed25519 `ed25519-verifier` or a
 * native Stellar Delegated signer entry, depending on how the smart account
 * was configured.
 *
 * Communicates through the `window.freighter` injected API.
 */

import type {
  ConnectedSigner,
  SignContext,
  SignerAdapter,
  SignerKind,
} from "./types";

// ── Minimal Freighter window type ─────────────────────────────────────────────

interface FreighterApi {
  isConnected(): Promise<boolean>;
  getPublicKey(): Promise<string>;
  signAuthEntry(
    entryXdr: string,
    opts?: { networkPassphrase?: string }
  ): Promise<string>;
}

function getFreighter(): FreighterApi {
  const w = window as unknown as { freighter?: FreighterApi };
  if (!w.freighter) {
    throw new Error(
      "FreighterAdapter: window.freighter is not available. Install the Freighter extension."
    );
  }
  return w.freighter;
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/** Decodes a Stellar strkey (G... public key) to raw 32-byte Ed25519 bytes. */
function stellarPublicKeyToBytes(gAddress: string): Uint8Array {
  // Stellar strkey: 1-byte version (0x06 << 3 = 0x30) + 32-byte payload + 2-byte checksum
  // Base32-encoded without padding.
  const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const pad = (8 - (gAddress.length % 8)) % 8;
  const padded = gAddress + "=".repeat(pad);

  const bytes: number[] = [];
  let bits = 0;
  let value = 0;
  for (const char of padded.replace(/=/g, "")) {
    const idx = ALPHABET.indexOf(char.toUpperCase());
    if (idx < 0) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >> bits) & 0xff);
    }
  }

  // bytes[0] = version byte (0x30 for G-address), bytes[1..32] = key, bytes[33..34] = checksum
  if (bytes.length < 33) {
    throw new Error(
      `FreighterAdapter: unexpected strkey length for "${gAddress}"`
    );
  }
  return new Uint8Array(bytes.slice(1, 33));
}

// ── Adapter ───────────────────────────────────────────────────────────────────

export class FreighterAdapter implements SignerAdapter {
  readonly id = "freighter";
  readonly verifierKind: SignerKind = "ed25519";

  private connectedSigner: ConnectedSigner | undefined;
  private networkPassphrase: string | undefined;

  constructor(options?: { networkPassphrase?: string }) {
    this.networkPassphrase = options?.networkPassphrase;
  }

  async isAvailable(): Promise<boolean> {
    try {
      const freighter = getFreighter();
      return freighter.isConnected();
    } catch {
      return false;
    }
  }

  async connect(): Promise<ConnectedSigner> {
    const freighter = getFreighter();
    const gAddress = await freighter.getPublicKey();
    const publicKey = stellarPublicKeyToBytes(gAddress);

    this.connectedSigner = {
      adapterId: this.id,
      kind: this.verifierKind,
      publicKey,
      label: `Freighter (${gAddress.slice(0, 6)}…${gAddress.slice(-4)})`,
    };
    return this.connectedSigner;
  }

  async signAuthHash(
    hash: Uint8Array,
    context?: SignContext
  ): Promise<Uint8Array> {
    const freighter = getFreighter();

    // Freighter's `signAuthEntry` expects a base64-encoded XDR auth entry.
    // For raw hash signing, encode the hash as a HashIdPreimage XDR or
    // pass it directly — here we pass the raw bytes as base64 and let
    // the Freighter extension handle the display.
    const hashBase64 = btoa(String.fromCharCode(...hash));
    const passphrase =
      context?.networkPassphrase ?? this.networkPassphrase ?? "";

    const signatureBase64 = await freighter.signAuthEntry(hashBase64, {
      networkPassphrase: passphrase,
    });

    // Freighter returns a base64-encoded 64-byte Ed25519 signature.
    const sigBinary = atob(signatureBase64);
    const sig = new Uint8Array(sigBinary.length);
    for (let i = 0; i < sigBinary.length; i++) {
      sig[i] = sigBinary.charCodeAt(i);
    }
    return sig;
  }

  async disconnect(): Promise<void> {
    this.connectedSigner = undefined;
    // Freighter holds no long-lived session state on the adapter side;
    // the extension manages its own lock state.
  }
}
