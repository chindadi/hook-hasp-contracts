/**
 * Public API for the Hook-Hasp signer adapter registry.
 */

export type {
  ConnectedSigner,
  SignContext,
  SignerAdapter,
  SignerKind,
} from "./types";

export { EphemeralP256Adapter } from "./EphemeralP256Adapter";
export { FreighterAdapter } from "./FreighterAdapter";
export { Secp256k1Adapter } from "./Secp256k1Adapter";
export { WebAuthnAdapter } from "./WebAuthnAdapter";

export type { SignerRegistryContextValue, SignerRegistryProviderProps } from "./SignerRegistry";
export { SignerRegistryProvider, useSignerRegistry } from "./SignerRegistry";
