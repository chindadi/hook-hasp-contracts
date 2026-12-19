/**
 * Signer adapter registry — React context and hook exposing all registered
 * adapters, the currently connected signers, and active signing modal state.
 *
 * Adding a new adapter requires only:
 *   1. Implementing `SignerAdapter`.
 *   2. Calling `registry.register(newAdapter)` (or passing it to the provider).
 *
 * No changes to any downstream transaction composer component are needed.
 */

import React, {
  createContext,
  useCallback,
  useContext,
  useMemo,
  useReducer,
} from "react";
import type { ConnectedSigner, SignContext, SignerAdapter } from "./types";

// ── State ─────────────────────────────────────────────────────────────────────

interface RegistryState {
  /** All registered adapters, keyed by their `id`. */
  adapters: Map<string, SignerAdapter>;
  /** Currently connected signers, keyed by adapter `id`. */
  connectedSigners: Map<string, ConnectedSigner>;
  /** Id of the adapter whose signing modal is currently open, if any. */
  activeModalAdapterId: string | null;
}

type RegistryAction =
  | { type: "REGISTER"; adapter: SignerAdapter }
  | { type: "UNREGISTER"; adapterId: string }
  | { type: "CONNECTED"; adapterId: string; signer: ConnectedSigner }
  | { type: "DISCONNECTED"; adapterId: string }
  | { type: "OPEN_MODAL"; adapterId: string }
  | { type: "CLOSE_MODAL" };

function reducer(state: RegistryState, action: RegistryAction): RegistryState {
  switch (action.type) {
    case "REGISTER": {
      const adapters = new Map(state.adapters);
      adapters.set(action.adapter.id, action.adapter);
      return { ...state, adapters };
    }
    case "UNREGISTER": {
      const adapters = new Map(state.adapters);
      adapters.delete(action.adapterId);
      const connectedSigners = new Map(state.connectedSigners);
      connectedSigners.delete(action.adapterId);
      return { ...state, adapters, connectedSigners };
    }
    case "CONNECTED": {
      const connectedSigners = new Map(state.connectedSigners);
      connectedSigners.set(action.adapterId, action.signer);
      return { ...state, connectedSigners };
    }
    case "DISCONNECTED": {
      const connectedSigners = new Map(state.connectedSigners);
      connectedSigners.delete(action.adapterId);
      return { ...state, connectedSigners };
    }
    case "OPEN_MODAL":
      return { ...state, activeModalAdapterId: action.adapterId };
    case "CLOSE_MODAL":
      return { ...state, activeModalAdapterId: null };
    default:
      return state;
  }
}

// ── Context value ─────────────────────────────────────────────────────────────

export interface SignerRegistryContextValue {
  /** All registered adapters. */
  adapters: SignerAdapter[];
  /** Connected signers indexed by adapter id. */
  connectedSigners: Map<string, ConnectedSigner>;
  /** Adapter id whose signing modal is open, or null. */
  activeModalAdapterId: string | null;

  /** Registers a new adapter. No-op if an adapter with the same id exists. */
  register(adapter: SignerAdapter): void;
  /** Removes a registered adapter and disconnects it. */
  unregister(adapterId: string): Promise<void>;

  /**
   * Connects the adapter identified by `adapterId`, stores the resulting
   * `ConnectedSigner`, and returns it.
   */
  connect(adapterId: string): Promise<ConnectedSigner>;

  /**
   * Disconnects the adapter identified by `adapterId` and clears its
   * connected signer and any sensitive in-memory state.
   */
  disconnect(adapterId: string): Promise<void>;

  /**
   * Opens the signing modal for `adapterId`, invokes `signAuthHash` on the
   * adapter, then closes the modal and returns the signature.
   */
  requestSignature(
    adapterId: string,
    hash: Uint8Array,
    context?: SignContext
  ): Promise<Uint8Array>;
}

// ── Context ───────────────────────────────────────────────────────────────────

const SignerRegistryContext = createContext<SignerRegistryContextValue | null>(
  null
);
SignerRegistryContext.displayName = "SignerRegistryContext";

// ── Provider ──────────────────────────────────────────────────────────────────

export interface SignerRegistryProviderProps {
  /** Initial set of adapters to register. */
  adapters?: SignerAdapter[];
  /**
   * Optional network-config lookup: given a `SignerKind`, returns the verifier
   * contract address on the current network.  Used by `requestSignature` to
   * attach network context to the signing modal.
   */
  resolveVerifierAddress?: (kind: string) => string | undefined;
  children: React.ReactNode;
}

export function SignerRegistryProvider({
  adapters: initialAdapters = [],
  resolveVerifierAddress,
  children,
}: SignerRegistryProviderProps): React.ReactElement {
  const [state, dispatch] = useReducer(reducer, {
    adapters: new Map(initialAdapters.map((a) => [a.id, a])),
    connectedSigners: new Map(),
    activeModalAdapterId: null,
  });

  const register = useCallback((adapter: SignerAdapter) => {
    dispatch({ type: "REGISTER", adapter });
  }, []);

  const unregister = useCallback(
    async (adapterId: string) => {
      const adapter = state.adapters.get(adapterId);
      if (adapter) {
        await adapter.disconnect();
      }
      dispatch({ type: "UNREGISTER", adapterId });
    },
    [state.adapters]
  );

  const connect = useCallback(
    async (adapterId: string): Promise<ConnectedSigner> => {
      const adapter = state.adapters.get(adapterId);
      if (!adapter) {
        throw new Error(
          `SignerRegistry: no adapter registered with id "${adapterId}"`
        );
      }
      const signer = await adapter.connect();
      dispatch({ type: "CONNECTED", adapterId, signer });
      return signer;
    },
    [state.adapters]
  );

  const disconnect = useCallback(
    async (adapterId: string): Promise<void> => {
      const adapter = state.adapters.get(adapterId);
      if (adapter) {
        await adapter.disconnect();
      }
      dispatch({ type: "DISCONNECTED", adapterId });
    },
    [state.adapters]
  );

  const requestSignature = useCallback(
    async (
      adapterId: string,
      hash: Uint8Array,
      context?: SignContext
    ): Promise<Uint8Array> => {
      const adapter = state.adapters.get(adapterId);
      if (!adapter) {
        throw new Error(
          `SignerRegistry: no adapter registered with id "${adapterId}"`
        );
      }

      // Attach the verifier contract address to the context if a resolver is
      // provided, so the signing modal can display it.
      const enrichedContext: SignContext = {
        ...context,
      };
      if (resolveVerifierAddress) {
        const verifierAddress = resolveVerifierAddress(adapter.verifierKind);
        if (verifierAddress && !enrichedContext.description) {
          enrichedContext.description = `Verifier: ${verifierAddress}`;
        }
      }

      dispatch({ type: "OPEN_MODAL", adapterId });
      try {
        return await adapter.signAuthHash(hash, enrichedContext);
      } finally {
        dispatch({ type: "CLOSE_MODAL" });
      }
    },
    [state.adapters, resolveVerifierAddress]
  );

  const value = useMemo<SignerRegistryContextValue>(
    () => ({
      adapters: Array.from(state.adapters.values()),
      connectedSigners: state.connectedSigners,
      activeModalAdapterId: state.activeModalAdapterId,
      register,
      unregister,
      connect,
      disconnect,
      requestSignature,
    }),
    [
      state.adapters,
      state.connectedSigners,
      state.activeModalAdapterId,
      register,
      unregister,
      connect,
      disconnect,
      requestSignature,
    ]
  );

  return React.createElement(
    SignerRegistryContext.Provider,
    { value },
    children
  );
}

// ── Hook ──────────────────────────────────────────────────────────────────────

/**
 * Returns the `SignerRegistryContextValue` from the nearest
 * `SignerRegistryProvider`.  Throws if used outside the provider.
 */
export function useSignerRegistry(): SignerRegistryContextValue {
  const ctx = useContext(SignerRegistryContext);
  if (!ctx) {
    throw new Error(
      "useSignerRegistry must be used inside a <SignerRegistryProvider>"
    );
  }
  return ctx;
}
