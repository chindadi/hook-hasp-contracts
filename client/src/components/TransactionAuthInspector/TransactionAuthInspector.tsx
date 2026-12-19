/**
 * TransactionAuthInspector
 *
 * Recursively decodes a SorobanAuthorizationEntry XDR tree and renders each
 * sub-invocation as a human-readable action card with risk indicators.
 * Provides a collapsible "Raw XDR & ScVal Tree" developer toggle.
 */

import React, { useCallback, useMemo, useState } from "react";

import type {
  DecodedAuthEntry,
  DecodedInvocation,
  TransactionAuthInspectorProps,
} from "./types";

// ── Lazy SDK import ───────────────────────────────────────────────────────────
// stellar-sdk is a large dependency; import only the XDR namespace so tree
// shaking can exclude the rest of the SDK when unused.
async function parseSdkAuthEntry(
  xdrBase64: string
): Promise<import("@stellar/stellar-sdk").xdr.SorobanAuthorizationEntry> {
  const { xdr } = await import("@stellar/stellar-sdk");
  return xdr.SorobanAuthorizationEntry.fromXDR(xdrBase64, "base64");
}

// ── Risk badge ────────────────────────────────────────────────────────────────

function RiskBadge({ level }: { level: DecodedInvocation["riskLevel"] }) {
  const styles: Record<string, React.CSSProperties> = {
    safe: { background: "#d1fae5", color: "#065f46", border: "1px solid #6ee7b7" },
    warning: { background: "#fef3c7", color: "#92400e", border: "1px solid #fbbf24" },
    critical: { background: "#fee2e2", color: "#991b1b", border: "1px solid #fca5a5" },
  };
  const labels = { safe: "Safe", warning: "⚠ Review", critical: "🔴 High Risk" };
  return (
    <span
      style={{
        ...styles[level],
        padding: "2px 8px",
        borderRadius: "9999px",
        fontSize: "0.75rem",
        fontWeight: 600,
        whiteSpace: "nowrap",
      }}
    >
      {labels[level]}
    </span>
  );
}

// ── Single invocation card ────────────────────────────────────────────────────

function InvocationCard({
  node,
  depth,
  showRaw,
}: {
  node: DecodedInvocation;
  depth: number;
  showRaw: boolean;
}) {
  const indent = depth * 16;
  const borderColor =
    node.riskLevel === "critical"
      ? "#fca5a5"
      : node.riskLevel === "warning"
      ? "#fbbf24"
      : "#d1d5db";
  const bgColor =
    node.riskLevel === "critical"
      ? "#fff5f5"
      : node.riskLevel === "warning"
      ? "#fffbeb"
      : "#ffffff";

  return (
    <div
      style={{
        marginLeft: indent,
        marginBottom: 8,
        border: `1px solid ${borderColor}`,
        borderRadius: 8,
        background: bgColor,
        padding: "12px 16px",
        fontFamily: "system-ui, sans-serif",
      }}
    >
      {/* Header row */}
      <div
        style={{
          display: "flex",
          alignItems: "center",
          gap: 8,
          marginBottom: 6,
        }}
      >
        {node.contractIcon && (
          <span style={{ fontSize: "1.25rem" }}>{node.contractIcon}</span>
        )}
        <span style={{ fontWeight: 700, fontSize: "0.9rem" }}>
          {node.contractName ?? node.contractAddress.slice(0, 10) + "…"}
        </span>
        <span style={{ color: "#6b7280", fontSize: "0.85rem" }}>
          · {node.functionName}
        </span>
        <div style={{ marginLeft: "auto" }}>
          <RiskBadge level={node.riskLevel} />
        </div>
      </div>

      {/* Summary */}
      <div style={{ fontSize: "0.9rem", marginBottom: 6, color: "#111827" }}>
        {node.summary}
      </div>

      {/* Risk callout */}
      {node.riskReason && (
        <div
          style={{
            background:
              node.riskLevel === "critical" ? "#fee2e2" : "#fef3c7",
            border: `1px solid ${borderColor}`,
            borderRadius: 6,
            padding: "6px 10px",
            fontSize: "0.8rem",
            color: node.riskLevel === "critical" ? "#991b1b" : "#92400e",
            marginBottom: 6,
          }}
        >
          {node.riskReason}
        </div>
      )}

      {/* Arguments */}
      {node.args.length > 0 && (
        <table
          style={{
            width: "100%",
            fontSize: "0.8rem",
            borderCollapse: "collapse",
            marginBottom: 4,
          }}
        >
          <tbody>
            {node.args.map((arg) => (
              <tr key={arg.name}>
                <td
                  style={{
                    color: "#6b7280",
                    paddingRight: 8,
                    whiteSpace: "nowrap",
                    verticalAlign: "top",
                  }}
                >
                  {arg.name}
                </td>
                <td style={{ color: "#111827", wordBreak: "break-all" }}>
                  {showRaw ? arg.raw : arg.value}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {/* Raw contract address in dev mode */}
      {showRaw && (
        <div
          style={{
            fontFamily: "monospace",
            fontSize: "0.72rem",
            color: "#6b7280",
            marginTop: 4,
          }}
        >
          {node.contractAddress}
        </div>
      )}

      {/* Sub-invocations */}
      {node.subInvocations.map((sub, i) => (
        <InvocationCard key={i} node={sub} depth={0} showRaw={showRaw} />
      ))}
    </div>
  );
}

// ── Header card ───────────────────────────────────────────────────────────────

function HeaderCard({ entry }: { entry: DecodedAuthEntry }) {
  return (
    <div
      style={{
        background: "#f9fafb",
        border: "1px solid #e5e7eb",
        borderRadius: 8,
        padding: "12px 16px",
        marginBottom: 12,
        fontFamily: "system-ui, sans-serif",
        fontSize: "0.85rem",
      }}
    >
      <div style={{ fontWeight: 700, marginBottom: 6, fontSize: "0.95rem" }}>
        Authorization Details
      </div>
      <div style={{ display: "grid", gridTemplateColumns: "auto 1fr", gap: "4px 12px" }}>
        <span style={{ color: "#6b7280" }}>Network</span>
        <span style={{ wordBreak: "break-all" }}>{entry.networkPassphrase}</span>
        <span style={{ color: "#6b7280" }}>Expires ledger</span>
        <span>{entry.signatureExpirationLedger.toLocaleString()}</span>
        <span style={{ color: "#6b7280" }}>Signing hash</span>
        <span
          style={{
            fontFamily: "monospace",
            fontSize: "0.72rem",
            wordBreak: "break-all",
          }}
        >
          {entry.signatureHashHex}
        </span>
      </div>
    </div>
  );
}

// ── Main component ────────────────────────────────────────────────────────────

/**
 * Decodes and displays a SorobanAuthorizationEntry XDR as a structured,
 * human-readable action tree with risk indicators and a developer raw toggle.
 */
export function TransactionAuthInspector({
  authEntryXdr,
  networkPassphrase,
  knownContracts = {},
  tokenDecimals = {},
  onApprove,
  onReject,
  className,
}: TransactionAuthInspectorProps) {
  const [decoded, setDecoded] = useState<DecodedAuthEntry | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [showRaw, setShowRaw] = useState(false);

  // Decode whenever xdr or config changes.
  useMemo(() => {
    setError(null);
    setDecoded(null);

    parseSdkAuthEntry(authEntryXdr)
      .then(async (entry) => {
        const { decodeAuthEntry } = await import("./decoder");
        // Compute the signature hash via stellar-sdk.
        const { hash, Networks } = await import("@stellar/stellar-sdk");
        const hashBytes = hash(
          Buffer.concat([
            Buffer.from(networkPassphrase),
            Buffer.from(authEntryXdr, "base64"),
          ])
        );
        const hashHex = Buffer.from(hashBytes).toString("hex");

        const result = decodeAuthEntry(
          entry as unknown as Parameters<typeof decodeAuthEntry>[0],
          hashHex,
          networkPassphrase,
          knownContracts,
          tokenDecimals
        );
        setDecoded(result);
      })
      .catch((e: unknown) => {
        setError(
          e instanceof Error ? e.message : "Failed to decode authorization entry."
        );
      });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [authEntryXdr, networkPassphrase]);

  const handleToggleRaw = useCallback(() => setShowRaw((v) => !v), []);

  if (error) {
    return (
      <div
        className={className}
        style={{
          border: "1px solid #fca5a5",
          borderRadius: 8,
          background: "#fff5f5",
          padding: "16px",
          color: "#991b1b",
          fontFamily: "system-ui, sans-serif",
        }}
      >
        <strong>Decode error:</strong> {error}
      </div>
    );
  }

  if (!decoded) {
    return (
      <div
        className={className}
        style={{
          padding: "16px",
          color: "#6b7280",
          fontFamily: "system-ui, sans-serif",
        }}
      >
        Decoding authorization…
      </div>
    );
  }

  return (
    <div
      className={className}
      style={{ fontFamily: "system-ui, sans-serif", maxWidth: 640 }}
    >
      <HeaderCard entry={decoded} />

      {/* Developer toggle */}
      <div style={{ marginBottom: 10, display: "flex", alignItems: "center", gap: 8 }}>
        <button
          onClick={handleToggleRaw}
          style={{
            fontSize: "0.78rem",
            padding: "3px 10px",
            borderRadius: 6,
            border: "1px solid #d1d5db",
            background: showRaw ? "#1f2937" : "#f9fafb",
            color: showRaw ? "#f9fafb" : "#374151",
            cursor: "pointer",
          }}
        >
          {showRaw ? "Hide Raw XDR" : "Show Raw XDR & ScVal Tree"}
        </button>
      </div>

      {/* Invocation tree */}
      <InvocationCard node={decoded.rootInvocation} depth={0} showRaw={showRaw} />

      {/* Action buttons */}
      {(onApprove || onReject) && (
        <div
          style={{
            marginTop: 16,
            display: "flex",
            gap: 10,
            justifyContent: "flex-end",
          }}
        >
          {onReject && (
            <button
              onClick={onReject}
              style={{
                padding: "8px 20px",
                borderRadius: 8,
                border: "1px solid #d1d5db",
                background: "#ffffff",
                color: "#374151",
                fontWeight: 600,
                cursor: "pointer",
              }}
            >
              Reject
            </button>
          )}
          {onApprove && (
            <button
              onClick={onApprove}
              style={{
                padding: "8px 20px",
                borderRadius: 8,
                border: "none",
                background:
                  decoded.rootInvocation.riskLevel === "critical"
                    ? "#dc2626"
                    : "#2563eb",
                color: "#ffffff",
                fontWeight: 600,
                cursor: "pointer",
              }}
            >
              {decoded.rootInvocation.riskLevel === "critical"
                ? "Approve (High Risk)"
                : "Approve"}
            </button>
          )}
        </div>
      )}
    </div>
  );
}
