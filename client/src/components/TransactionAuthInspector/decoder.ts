/**
 * Decodes a SorobanAuthorizationEntry XDR into a human-readable
 * DecodedAuthEntry, recursively traversing rootInvocation and all
 * subInvocations.
 *
 * Does not import from @stellar/stellar-sdk at the type level to keep this
 * file testable with plain fixtures.  The actual XDR parsing is delegated
 * to the `xdr` namespace passed in from the caller so the decoder can be
 * unit-tested without a real SDK.
 */

import type {
  DecodedArg,
  DecodedAuthEntry,
  DecodedInvocation,
  KnownContractMap,
  RiskLevel,
} from "./types";

// ── XDR shape (minimal, matches @stellar/stellar-sdk xdr types) ───────────────

export interface XdrScVal {
  switch(): { name: string };
  address?(): XdrScAddress;
  i128?(): { lo(): bigint; hi(): bigint } | null;
  u32?(): number | null;
  u64?(): bigint | null;
  bytes?(): Uint8Array | null;
  str?(): string | null;
  sym?(): string | null;
  vec?(): XdrScVal[] | null;
  map?(): Array<{ key(): XdrScVal; val(): XdrScVal }> | null;
  bool?(): boolean | null;
}

export interface XdrScAddress {
  switch(): { name: string };
  contractId?(): Uint8Array;
  accountId?(): { publicKey(): { ed25519(): Uint8Array } };
}

export interface XdrSorobanAuthorizedInvocation {
  contractAddress(): XdrScAddress;
  functionName(): string;
  args(): XdrScVal[];
  subInvocations(): XdrSorobanAuthorizedInvocation[];
}

export interface XdrSorobanAuthorizationEntry {
  rootInvocation(): XdrSorobanAuthorizedInvocation;
  signatureExpirationLedger(): number;
}

// ── High-risk function names ──────────────────────────────────────────────────

const HIGH_RISK_FNS = new Set([
  "upgrade",
  "add_signer",
  "remove_signer",
  "set_threshold",
  "add_context_rule",
  "remove_context_rule",
  "set_admin",
  "grant_role",
  "revoke_role",
]);

const WARNING_FNS = new Set([
  "approve",
  "forward",
  "forward_with_permit",
  "install",
  "uninstall",
  "deploy_contract",
]);

/** Token amount decimal places when no contract-specific override is found. */
const DEFAULT_TOKEN_DECIMALS = 7;

// ── ScVal → display string ────────────────────────────────────────────────────

function scValToRaw(val: XdrScVal): string {
  try {
    const kind = val.switch().name;
    switch (kind) {
      case "scvAddress": {
        const addr = val.address?.();
        if (!addr) return "(address)";
        return scAddressToString(addr);
      }
      case "scvI128": {
        const i = val.i128?.();
        if (!i) return "0";
        return i.lo().toString();
      }
      case "scvU32":
        return String(val.u32?.() ?? 0);
      case "scvU64":
        return String(val.u64?.() ?? 0n);
      case "scvBytes": {
        const b = val.bytes?.();
        if (!b) return "(bytes)";
        return "0x" + Buffer.from(b).toString("hex");
      }
      case "scvString":
        return val.str?.() ?? "(string)";
      case "scvSymbol":
        return val.sym?.() ?? "(symbol)";
      case "scvBool":
        return String(val.bool?.() ?? false);
      case "scvVec": {
        const items = val.vec?.() ?? [];
        return "[" + items.map(scValToRaw).join(", ") + "]";
      }
      case "scvMap": {
        const entries = val.map?.() ?? [];
        return (
          "{" +
          entries
            .map((e) => `${scValToRaw(e.key())}: ${scValToRaw(e.val())}`)
            .join(", ") +
          "}"
        );
      }
      default:
        return `(${kind})`;
    }
  } catch {
    return "(undecodable)";
  }
}

function scAddressToString(addr: XdrScAddress): string {
  try {
    const kind = addr.switch().name;
    if (kind === "scAddressTypeContract") {
      const id = addr.contractId?.();
      if (!id) return "(contract)";
      return encodeContractStrkey(id);
    }
    if (kind === "scAddressTypeAccount") {
      const pk = addr.accountId?.()?.publicKey().ed25519();
      if (!pk) return "(account)";
      return encodeAccountStrkey(pk);
    }
  } catch {
    // fall through
  }
  return "(address)";
}

/** Encodes a 32-byte contract ID as a Stellar C-strkey. */
function encodeContractStrkey(id: Uint8Array): string {
  return encodeStrkey(0x02 << 3, id); // version byte for contract = 0x10
}

/** Encodes a 32-byte Ed25519 public key as a Stellar G-strkey. */
function encodeAccountStrkey(key: Uint8Array): string {
  return encodeStrkey(0x06 << 3, key); // version byte for account = 0x30
}

function encodeStrkey(versionByte: number, payload: Uint8Array): string {
  const data = new Uint8Array(payload.length + 3);
  data[0] = versionByte;
  data.set(payload, 1);
  const checksum = crc16xmodem(data.slice(0, payload.length + 1));
  data[payload.length + 1] = checksum & 0xff;
  data[payload.length + 2] = (checksum >> 8) & 0xff;
  return base32Encode(data.slice(0, payload.length + 3));
}

function crc16xmodem(data: Uint8Array): number {
  let crc = 0x0000;
  for (const byte of data) {
    crc ^= byte << 8;
    for (let i = 0; i < 8; i++) {
      crc = crc & 0x8000 ? (crc << 1) ^ 0x1021 : crc << 1;
    }
  }
  return crc & 0xffff;
}

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32Encode(data: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of data) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

// ── Decimal amount formatting ─────────────────────────────────────────────────

function formatAmount(
  raw: XdrScVal,
  decimals: number
): string {
  try {
    const kind = raw.switch().name;
    let amount = 0n;
    if (kind === "scvI128") {
      amount = raw.i128?.()?.lo() ?? 0n;
    } else if (kind === "scvU64") {
      amount = raw.u64?.() ?? 0n;
    } else {
      return scValToRaw(raw);
    }
    if (decimals === 0) return amount.toString();
    const divisor = 10n ** BigInt(decimals);
    const whole = amount / divisor;
    const frac = amount % divisor;
    const fracStr = frac.toString().padStart(decimals, "0").replace(/0+$/, "");
    return fracStr.length > 0 ? `${whole}.${fracStr}` : whole.toString();
  } catch {
    return "(amount)";
  }
}

// ── Function-specific decoders ────────────────────────────────────────────────

interface FunctionDecodeResult {
  summary: string;
  args: DecodedArg[];
  riskLevel: RiskLevel;
  riskReason?: string;
}

function decodeTransfer(
  fnArgs: XdrScVal[],
  contractAddress: string,
  contractName: string,
  knownContracts: KnownContractMap,
  tokenDecimals: Record<string, number>
): FunctionDecodeResult {
  const from = fnArgs[0] ? scValToRaw(fnArgs[0]) : "?";
  const to = fnArgs[1] ? scValToRaw(fnArgs[1]) : "?";
  const toName = knownContracts[to]?.name ?? to.slice(0, 8) + "…";
  const decimals = tokenDecimals[contractAddress] ?? DEFAULT_TOKEN_DECIMALS;
  const amount = fnArgs[2] ? formatAmount(fnArgs[2], decimals) : "?";
  const token = contractName || contractAddress.slice(0, 8) + "…";

  return {
    summary: `Transfer ${amount} ${token} to ${toName}`,
    args: [
      { name: "from", value: knownContracts[from]?.name ?? from, raw: scValToRaw(fnArgs[0]) },
      { name: "to", value: knownContracts[to]?.name ?? to, raw: scValToRaw(fnArgs[1]) },
      { name: "amount", value: amount, raw: fnArgs[2] ? scValToRaw(fnArgs[2]) : "?" },
    ],
    riskLevel: "safe",
  };
}

function decodeApprove(
  fnArgs: XdrScVal[],
  contractAddress: string,
  contractName: string,
  tokenDecimals: Record<string, number>
): FunctionDecodeResult {
  const spender = fnArgs[1] ? scValToRaw(fnArgs[1]) : "?";
  const decimals = tokenDecimals[contractAddress] ?? DEFAULT_TOKEN_DECIMALS;
  const amount = fnArgs[2] ? formatAmount(fnArgs[2], decimals) : "?";
  const token = contractName || contractAddress.slice(0, 8) + "…";

  // Flag unlimited approvals (i128::MAX or very large values).
  const isUnlimited =
    fnArgs[2]?.switch().name === "scvI128" &&
    (fnArgs[2]?.i128?.()?.lo() ?? 0n) > 2n ** 100n;

  return {
    summary: isUnlimited
      ? `Unlimited approve ${token} to spender`
      : `Approve ${amount} ${token} to spender`,
    args: [
      { name: "spender", value: spender, raw: spender },
      { name: "amount", value: isUnlimited ? "unlimited" : amount, raw: fnArgs[2] ? scValToRaw(fnArgs[2]) : "?" },
      { name: "expiration_ledger", value: fnArgs[3] ? scValToRaw(fnArgs[3]) : "?", raw: fnArgs[3] ? scValToRaw(fnArgs[3]) : "?" },
    ],
    riskLevel: isUnlimited ? "critical" : "warning",
    riskReason: isUnlimited
      ? "Unlimited token approval grants the spender unrestricted access to this token balance."
      : "Token approval grants the spender access up to the specified amount.",
  };
}

function decodeHighRisk(
  fnName: string,
  fnArgs: XdrScVal[]
): FunctionDecodeResult {
  const readableArgs: DecodedArg[] = fnArgs.map((arg, i) => ({
    name: `arg_${i}`,
    value: scValToRaw(arg),
    raw: scValToRaw(arg),
  }));

  const reasons: Record<string, string> = {
    upgrade: "Upgrades the smart account contract code. This can change all account behavior.",
    add_signer: "Adds a new signer to the account. The new signer gains signing authority.",
    remove_signer: "Removes an existing signer. This permanently revokes their signing authority.",
    set_threshold: "Changes the signing threshold. This alters how many signers are required.",
    add_context_rule: "Adds a new context rule, potentially broadening what signers can authorize.",
    remove_context_rule: "Removes a context rule, which may revoke a session key or policy.",
    set_admin: "Transfers admin authority to a new address.",
    grant_role: "Grants a privileged role to an address.",
    revoke_role: "Revokes a privileged role from an address.",
  };

  return {
    summary: `⚠️ Account mutation: ${fnName}`,
    args: readableArgs,
    riskLevel: "critical",
    riskReason:
      reasons[fnName] ??
      `${fnName} is a sensitive operation that modifies account configuration.`,
  };
}

function decodeGeneric(
  fnName: string,
  fnArgs: XdrScVal[],
  contractName: string
): FunctionDecodeResult {
  const args: DecodedArg[] = fnArgs.map((arg, i) => ({
    name: `arg_${i}`,
    value: scValToRaw(arg),
    raw: scValToRaw(arg),
  }));

  const riskLevel: RiskLevel = WARNING_FNS.has(fnName) ? "warning" : "safe";

  return {
    summary: `${contractName ? contractName + ": " : ""}${fnName}(${args.map((a) => a.value).join(", ")})`,
    args,
    riskLevel,
    riskReason:
      riskLevel === "warning"
        ? `${fnName} is an operation that changes state or approvals — review arguments carefully.`
        : undefined,
  };
}

// ── Invocation node decoder ───────────────────────────────────────────────────

function decodeInvocation(
  node: XdrSorobanAuthorizedInvocation,
  knownContracts: KnownContractMap,
  tokenDecimals: Record<string, number>
): DecodedInvocation {
  const contractAddress = scAddressToString(node.contractAddress());
  const known = knownContracts[contractAddress];
  const contractName = known?.name ?? "";
  const contractIcon = known?.icon;
  const fnName = node.functionName();
  const fnArgs = node.args();

  let decoded: FunctionDecodeResult;

  if (HIGH_RISK_FNS.has(fnName)) {
    decoded = decodeHighRisk(fnName, fnArgs);
  } else if (fnName === "transfer") {
    decoded = decodeTransfer(fnArgs, contractAddress, contractName, knownContracts, tokenDecimals);
  } else if (fnName === "approve") {
    decoded = decodeApprove(fnArgs, contractAddress, contractName, tokenDecimals);
  } else {
    decoded = decodeGeneric(fnName, fnArgs, contractName);
  }

  const subInvocations = node.subInvocations().map((sub) =>
    decodeInvocation(sub, knownContracts, tokenDecimals)
  );

  // Promote risk level if any sub-invocation is higher risk.
  let effectiveRisk = decoded.riskLevel;
  for (const sub of subInvocations) {
    if (sub.riskLevel === "critical") { effectiveRisk = "critical"; break; }
    if (sub.riskLevel === "warning" && effectiveRisk === "safe") effectiveRisk = "warning";
  }

  return {
    contractAddress,
    contractName: contractName || undefined,
    contractIcon,
    functionName: fnName,
    summary: decoded.summary,
    args: decoded.args,
    riskLevel: effectiveRisk,
    riskReason: decoded.riskReason,
    subInvocations,
  };
}

// ── Public entry point ────────────────────────────────────────────────────────

/**
 * Decodes a SorobanAuthorizationEntry XDR into a DecodedAuthEntry.
 *
 * @param entry          Parsed XDR object (from stellar-sdk xdr.SorobanAuthorizationEntry).
 * @param signatureHash  The 32-byte hash that will be signed, as hex.
 * @param networkPassphrase  Stellar network passphrase.
 * @param knownContracts Map of address → KnownContract for label resolution.
 * @param tokenDecimals  Map of token address → decimal places.
 */
export function decodeAuthEntry(
  entry: XdrSorobanAuthorizationEntry,
  signatureHash: string,
  networkPassphrase: string,
  knownContracts: KnownContractMap = {},
  tokenDecimals: Record<string, number> = {}
): DecodedAuthEntry {
  const rootInvocation = decodeInvocation(
    entry.rootInvocation(),
    knownContracts,
    tokenDecimals
  );

  return {
    signatureHashHex: signatureHash,
    signatureExpirationLedger: entry.signatureExpirationLedger(),
    networkPassphrase,
    rootInvocation,
  };
}
