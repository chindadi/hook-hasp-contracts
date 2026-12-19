/**
 * Pluggable signer adapter types for Hook-Hasp smart accounts.
 *
 * Defines the unified `SignerAdapter` interface and supporting types shared
 * by all concrete adapters (WebAuthn, Freighter, Secp256k1, EphemeralP256).
 */

// ── Signer kinds ──────────────────────────────────────────────────────────────

/**
 * Maps each adapter to the on-chain verifier contract it targets.
 *
 * - `webauthn`    → webauthn-verifier  (P-256 + WebAuthn ceremony)
 * - `ed25519`     → ed25519-verifier   (Stellar native / Freighter delegated)
 * - `secp256k1`   → secp256k1-verifier (EVM wallets)
 * - `p256`        → p256-verifier      (raw P-256, ephemeral session keys)
 */
export type SignerKind = "webauthn" | "ed25519" | "secp256k1" | "p256";

// ── Context passed to signAuthHash ────────────────────────────────────────────

/**
 * Optional context a caller can pass to `signAuthHash` to aid the adapter in
 * building a richer signing prompt (e.g. the network passphrase or ledger
 * expiry shown in the WebAuthn authenticator dialog).
 */
export interface SignContext {
  /** Stellar network passphrase being authorized. */
  networkPassphrase?: string;
  /** Ledger sequence number at which the authorization expires. */
  signatureExpirationLedger?: number;
  /** Human-readable description shown in wallet UI where supported. */
  description?: string;
}

// ── Connected signer ──────────────────────────────────────────────────────────

/**
 * A live, connected signer returned by `SignerAdapter.connect()`.
 * Carries the public key material needed to derive the verifier signer entry
 * stored on-chain.
 */
export interface ConnectedSigner {
  /** Identifies which adapter produced this signer. */
  adapterId: string;
  /** The signer kind, used to look up the verifier contract address. */
  kind: SignerKind;
  /**
   * Raw public key bytes.
   * - ed25519 / Freighter: 32-byte Ed25519 public key.
   * - secp256k1: 65-byte uncompressed SEC1 point (0x04 || X || Y).
   * - p256 / webauthn: 65-byte uncompressed SEC1 point (0x04 || X || Y).
   */
  publicKey: Uint8Array;
  /**
   * Optional human-readable label displayed in signing modals.
   * Example: "Ledger Nano X (slot 0)" or "Passkey – Touch ID".
   */
  label?: string;
}

// ── Adapter interface ─────────────────────────────────────────────────────────

/**
 * Unified interface every signer adapter must implement.
 *
 * Adding a new adapter requires only implementing this interface and
 * registering it via `SignerRegistry.register()` — no changes to transaction
 * composer or any other downstream component are needed.
 */
export interface SignerAdapter {
  /** Stable identifier, e.g. `"webauthn"`, `"freighter"`, `"ledger"`. */
  readonly id: string;
  /** On-chain verifier kind this adapter produces signatures for. */
  readonly verifierKind: SignerKind;

  /**
   * Returns `true` when the adapter's underlying facility is available in the
   * current browser/runtime (e.g. `navigator.credentials` present for WebAuthn,
   * `window.freighter` injected for Freighter).
   */
  isAvailable(): Promise<boolean>;

  /**
   * Initiates the connection flow (permission dialog, device selection, etc.)
   * and returns a `ConnectedSigner` carrying the public key.
   */
  connect(): Promise<ConnectedSigner>;

  /**
   * Signs the 32-byte Soroban authorization hash and returns the raw
   * signature bytes in the format expected by the target verifier contract.
   *
   * - ed25519: 64-byte raw signature.
   * - secp256k1: 65 bytes — `r[32] || s[32] || recovery_id[1]`, where
   *   `recovery_id` is the raw ECDSA value `0` or `1` (Ethereum's 27/28
   *   is normalized to 0/1 by `Secp256k1Adapter` before returning).
   * - p256 / webauthn: 64-byte raw `r || s` (DER decoding handled internally).
   */
  signAuthHash(hash: Uint8Array, context?: SignContext): Promise<Uint8Array>;

  /**
   * Clears all sensitive in-memory state (private keys, session tokens, etc.)
   * and closes any open device connections.
   */
  disconnect(): Promise<void>;
}
