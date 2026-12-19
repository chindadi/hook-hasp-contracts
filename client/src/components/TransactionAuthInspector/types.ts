/**
 * Types for the TransactionAuthInspector component and its decoder pipeline.
 */

// ── Risk level ────────────────────────────────────────────────────────────────

/** Risk classification for a decoded invocation node. */
export type RiskLevel = "safe" | "warning" | "critical";

// ── Known contract registry ───────────────────────────────────────────────────

/**
 * A named, well-known contract address resolved from the network config.
 * Used to display friendly labels instead of raw contract IDs.
 */
export interface KnownContract {
  address: string;
  name: string;
  /** Optional emoji/icon hint for the UI. */
  icon?: string;
}

/** Map of contract address → KnownContract for quick lookup. */
export type KnownContractMap = Record<string, KnownContract>;

// ── Decoded invocation tree ───────────────────────────────────────────────────

/**
 * A decoded, human-readable representation of one node in the
 * SorobanAuthorizedInvocation tree.
 */
export interface DecodedInvocation {
  /** Raw contract address (Stellar strkey). */
  contractAddress: string;
  /** Friendly contract name if resolved from the known-contract map. */
  contractName?: string;
  /** Optional icon hint. */
  contractIcon?: string;
  /** Raw function name symbol. */
  functionName: string;
  /** Human-readable plain-English summary of what this call does. */
  summary: string;
  /** Decoded arguments as displayable key-value pairs. */
  args: DecodedArg[];
  /** Risk classification for this specific invocation. */
  riskLevel: RiskLevel;
  /** Optional human-readable risk explanation shown in the callout. */
  riskReason?: string;
  /** Recursively decoded sub-invocations. */
  subInvocations: DecodedInvocation[];
}

/** A single decoded function argument displayed in the UI. */
export interface DecodedArg {
  name: string;
  /** Display value — may be decimal-adjusted token amount, address, etc. */
  value: string;
  /** Raw ScVal string for the developer toggle. */
  raw: string;
}

// ── Top-level authorization entry ─────────────────────────────────────────────

/**
 * Everything the inspector needs to render one SorobanAuthorizationEntry,
 * plus the metadata shown in the header card (expiry ledger, network, hash).
 */
export interface DecodedAuthEntry {
  /** The 32-byte authorization hash being signed, as hex. */
  signatureHashHex: string;
  /** Ledger sequence at which this authorization expires. */
  signatureExpirationLedger: number;
  /** Stellar network passphrase for which this hash was computed. */
  networkPassphrase: string;
  /** The decoded invocation tree rooted at rootInvocation. */
  rootInvocation: DecodedInvocation;
}

// ── Component props ───────────────────────────────────────────────────────────

export interface TransactionAuthInspectorProps {
  /**
   * Base64-encoded SorobanAuthorizationEntry XDR to decode and display.
   * The component re-decodes whenever this prop changes.
   */
  authEntryXdr: string;
  /** Stellar network passphrase (e.g. "Test SDF Network ; September 2015"). */
  networkPassphrase: string;
  /**
   * Well-known contract addresses to resolve into friendly names and icons.
   * Include the smart account itself, the factory, fee-forwarder, verifiers,
   * policies, and any verified SEP-41 tokens.
   */
  knownContracts?: KnownContractMap;
  /**
   * Number of decimal places for token amounts. Used when decoding transfer,
   * approve, and forward calls involving a token contract address.
   * Defaults to 7 (Stellar's standard stroop decimals).
   */
  tokenDecimals?: Record<string, number>;
  /** Called when the user confirms (clicks "Approve"). */
  onApprove?: () => void;
  /** Called when the user rejects (clicks "Reject"). */
  onReject?: () => void;
  /** Additional CSS class names for the root element. */
  className?: string;
}
