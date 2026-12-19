/**
 * Unit tests for the TransactionAuthInspector decoder.
 *
 * Uses plain JS fixtures that match the XDR interface shape, so the tests
 * run without a real stellar-sdk XDR parser.
 *
 * Covers:
 *   1. Single call (transfer)
 *   2. Nested fee-forwarder call (forward → approve → swap)
 *   3. Batch transfer (multiple sub-invocations)
 *   4. Unknown contract / unknown function fallback
 */

import { decodeAuthEntry } from "../../components/TransactionAuthInspector/decoder";
import type {
  XdrScVal,
  XdrScAddress,
  XdrSorobanAuthorizedInvocation,
  XdrSorobanAuthorizationEntry,
} from "../../components/TransactionAuthInspector/decoder";
import type { KnownContractMap } from "../../components/TransactionAuthInspector/types";

// ── Fixture helpers ────────────────────────────────────────────────────────────

function makeContractAddress(id: Uint8Array): XdrScAddress {
  return {
    switch: () => ({ name: "scAddressTypeContract" }),
    contractId: () => id,
  };
}

function makeI128Val(lo: bigint): XdrScVal {
  return {
    switch: () => ({ name: "scvI128" }),
    i128: () => ({ lo: () => lo, hi: () => 0n }),
    address: undefined,
    u32: undefined,
    u64: undefined,
  } as unknown as XdrScVal;
}

function makeAddressVal(id: Uint8Array): XdrScVal {
  return {
    switch: () => ({ name: "scvAddress" }),
    address: () => makeContractAddress(id),
  } as unknown as XdrScVal;
}

function makeU32Val(n: number): XdrScVal {
  return {
    switch: () => ({ name: "scvU32" }),
    u32: () => n,
  } as unknown as XdrScVal;
}

function makeInvocation(
  contractId: Uint8Array,
  fnName: string,
  args: XdrScVal[],
  subInvocations: XdrSorobanAuthorizedInvocation[] = []
): XdrSorobanAuthorizedInvocation {
  return {
    contractAddress: () => makeContractAddress(contractId),
    functionName: () => fnName,
    args: () => args,
    subInvocations: () => subInvocations,
  };
}

function makeEntry(
  root: XdrSorobanAuthorizedInvocation,
  expirationLedger = 1000
): XdrSorobanAuthorizationEntry {
  return {
    rootInvocation: () => root,
    signatureExpirationLedger: () => expirationLedger,
  };
}

// Fixed 32-byte contract IDs for fixtures.
const USDC_ID = new Uint8Array(32).fill(0x01);
const DEX_ID = new Uint8Array(32).fill(0x02);
const FWD_ID = new Uint8Array(32).fill(0x03);
const UNKNOWN_ID = new Uint8Array(32).fill(0xee);
const ACCOUNT_ID = new Uint8Array(32).fill(0x0a);

const KNOWN_CONTRACTS: KnownContractMap = {
  // We use placeholder strkeys — the decoder encodes them from the raw bytes.
  // For test assertions we match on contractName, not address.
};

// Build a known-contract map keyed on the encoded strkey. We pre-compute by
// calling the encoder via a lightweight inline base32 (same as decoder.ts).
function encodeContractStrkey(id: Uint8Array): string {
  const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const data = new Uint8Array(id.length + 3);
  data[0] = 0x02 << 3; // 0x10 contract version
  data.set(id, 1);
  let crc = 0;
  for (const b of data.slice(0, id.length + 1)) {
    crc ^= b << 8;
    for (let i = 0; i < 8; i++) crc = crc & 0x8000 ? (crc << 1) ^ 0x1021 : crc << 1;
  }
  crc &= 0xffff;
  data[id.length + 1] = crc & 0xff;
  data[id.length + 2] = (crc >> 8) & 0xff;
  let bits = 0, value = 0, out = "";
  for (const byte of data.slice(0, id.length + 3)) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) { out += BASE32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += BASE32[(value << (5 - bits)) & 31];
  return out;
}

const USDC_STRKEY = encodeContractStrkey(USDC_ID);
const DEX_STRKEY = encodeContractStrkey(DEX_ID);
const FWD_STRKEY = encodeContractStrkey(FWD_ID);

const RICH_KNOWN: KnownContractMap = {
  [USDC_STRKEY]: { address: USDC_STRKEY, name: "USDC", icon: "💵" },
  [DEX_STRKEY]: { address: DEX_STRKEY, name: "AquaDEX", icon: "🌊" },
  [FWD_STRKEY]: { address: FWD_STRKEY, name: "FeeForwarder", icon: "⛽" },
};

const TOKEN_DECIMALS: Record<string, number> = {
  [USDC_STRKEY]: 6,
};

// ── Tests ─────────────────────────────────────────────────────────────────────

describe("decodeAuthEntry", () => {
  const HASH = "0".repeat(64);
  const NETWORK = "Test SDF Network ; September 2015";

  // 1. Single call: transfer
  it("decodes a single transfer call", () => {
    const root = makeInvocation(
      USDC_ID,
      "transfer",
      [makeAddressVal(ACCOUNT_ID), makeAddressVal(DEX_ID), makeI128Val(5_000_000n)]
    );
    const entry = makeEntry(root, 500);
    const result = decodeAuthEntry(entry, HASH, NETWORK, RICH_KNOWN, TOKEN_DECIMALS);

    expect(result.signatureExpirationLedger).toBe(500);
    expect(result.networkPassphrase).toBe(NETWORK);
    expect(result.rootInvocation.functionName).toBe("transfer");
    expect(result.rootInvocation.contractName).toBe("USDC");
    expect(result.rootInvocation.riskLevel).toBe("safe");
    // 5_000_000 stroops with 6 decimals = "5" USDC
    expect(result.rootInvocation.summary).toContain("5");
    expect(result.rootInvocation.subInvocations).toHaveLength(0);
  });

  // 2. Nested fee-forwarder: forward → approve → swap
  it("decodes a nested fee-forwarder tree (forward → approve → swap)", () => {
    const swapNode = makeInvocation(DEX_ID, "swap", [makeI128Val(1_000_000n)]);
    const approveNode = makeInvocation(
      USDC_ID,
      "approve",
      [makeAddressVal(ACCOUNT_ID), makeAddressVal(FWD_ID), makeI128Val(500_000n), makeU32Val(999)],
      [swapNode]
    );
    const forwardNode = makeInvocation(
      FWD_ID,
      "forward",
      [makeAddressVal(USDC_ID), makeI128Val(1000n)],
      [approveNode]
    );
    const entry = makeEntry(forwardNode, 1234);
    const result = decodeAuthEntry(entry, HASH, NETWORK, RICH_KNOWN, TOKEN_DECIMALS);

    // Root: forward on FeeForwarder
    expect(result.rootInvocation.contractName).toBe("FeeForwarder");
    expect(result.rootInvocation.functionName).toBe("forward");
    // forward is a WARNING_FN so at least warning, promoted to warning by approve sub
    expect(["warning", "critical"]).toContain(result.rootInvocation.riskLevel);

    // Sub 1: approve on USDC
    const approveSub = result.rootInvocation.subInvocations[0];
    expect(approveSub.functionName).toBe("approve");
    expect(approveSub.riskLevel).toBe("warning");

    // Sub 2: swap on DEX (nested under approve)
    const swapSub = approveSub.subInvocations[0];
    expect(swapSub.contractName).toBe("AquaDEX");
    expect(swapSub.functionName).toBe("swap");
  });

  // 3. Batch transfer — multiple sibling sub-invocations
  it("decodes batch transfers as multiple sub-invocations", () => {
    const sub1 = makeInvocation(USDC_ID, "transfer", [
      makeAddressVal(ACCOUNT_ID), makeAddressVal(DEX_ID), makeI128Val(1_000_000n),
    ]);
    const sub2 = makeInvocation(USDC_ID, "transfer", [
      makeAddressVal(ACCOUNT_ID), makeAddressVal(UNKNOWN_ID), makeI128Val(2_000_000n),
    ]);
    // A parent "batch" call wrapping two transfers.
    const root = makeInvocation(FWD_ID, "forward", [], [sub1, sub2]);
    const entry = makeEntry(root);
    const result = decodeAuthEntry(entry, HASH, NETWORK, RICH_KNOWN, TOKEN_DECIMALS);

    expect(result.rootInvocation.subInvocations).toHaveLength(2);
    expect(result.rootInvocation.subInvocations[0].functionName).toBe("transfer");
    expect(result.rootInvocation.subInvocations[1].functionName).toBe("transfer");
    // Both are safe; root inherits safe (forward is warning but sub promotions are safe)
    expect(result.rootInvocation.subInvocations[0].riskLevel).toBe("safe");
  });

  // 4. Unknown contract and unknown function fallback
  it("decodes unknown contract/function without crashing", () => {
    const root = makeInvocation(UNKNOWN_ID, "mystery_fn", [makeI128Val(999n)]);
    const entry = makeEntry(root);
    const result = decodeAuthEntry(entry, HASH, NETWORK, {}, {});

    expect(result.rootInvocation.contractName).toBeUndefined();
    expect(result.rootInvocation.functionName).toBe("mystery_fn");
    // Falls through to generic decoder — not critical
    expect(result.rootInvocation.riskLevel).toBe("safe");
    expect(result.rootInvocation.summary).toContain("mystery_fn");
    // Must not crash on args
    expect(result.rootInvocation.args).toHaveLength(1);
  });

  // 5. High-risk function (upgrade) flagged as critical
  it("flags upgrade as critical risk", () => {
    const root = makeInvocation(ACCOUNT_ID, "upgrade", [makeAddressVal(USDC_ID)]);
    const entry = makeEntry(root);
    const result = decodeAuthEntry(entry, HASH, NETWORK, {}, {});

    expect(result.rootInvocation.riskLevel).toBe("critical");
    expect(result.rootInvocation.riskReason).toMatch(/upgrade/i);
  });

  // 6. Unlimited approve flagged as critical
  it("flags unlimited approve as critical risk", () => {
    // Amount > 2^100
    const unlimitedAmount = 2n ** 127n;
    const root = makeInvocation(USDC_ID, "approve", [
      makeAddressVal(ACCOUNT_ID),
      makeAddressVal(FWD_ID),
      makeI128Val(unlimitedAmount),
      makeU32Val(9999),
    ]);
    const entry = makeEntry(root);
    const result = decodeAuthEntry(entry, HASH, NETWORK, RICH_KNOWN, TOKEN_DECIMALS);

    expect(result.rootInvocation.riskLevel).toBe("critical");
    expect(result.rootInvocation.summary).toContain("Unlimited");
  });

  // 7. expiration ledger and hash passthrough
  it("preserves signatureExpirationLedger and signatureHashHex", () => {
    const root = makeInvocation(USDC_ID, "transfer", [
      makeAddressVal(ACCOUNT_ID), makeAddressVal(DEX_ID), makeI128Val(0n),
    ]);
    const entry = makeEntry(root, 42000);
    const customHash = "ab".repeat(32);
    const result = decodeAuthEntry(entry, customHash, NETWORK, {}, {});

    expect(result.signatureExpirationLedger).toBe(42000);
    expect(result.signatureHashHex).toBe(customHash);
  });
});
