//! # Target Denylist Policy
//!
//! An open-by-default policy that blocks `CallContract` authorizations
//! targeting any address in the account's configured denylist, plus an
//! optional self-call guard that prevents low-privilege signers from
//! invoking sensitive operations (e.g. `upgrade`, `add_signer`) on the
//! smart account itself.
//!
//! # How it works
//!
//! - `install` — called once per `(smart_account, context_rule)` pair with a
//!   list of `denied_targets` (capped at [`MAX_DENIED_TARGETS`] = 64) and a
//!   `block_self_calls` flag (defaults to `true`). Deduplicates addresses
//!   before storing.
//! - `enforce` — called on every authorized `CallContract` invocation;
//!   panics if the target contract address is in the denylist, or if
//!   `block_self_calls` is `true` and the target is the smart account itself.
//! - `add_denied_target` / `remove_denied_target` — mutate the denylist
//!   after installation. Require smart account authorization.
//! - `is_target_denied` — dry-run view to check a single address.
//! - `check_policy` — dry-run view that runs the full enforce logic without
//!   emitting events, for off-chain simulation.
//! - `reclaim_storage` — removes the installed data once uninstalled (or
//!   to free storage if already uninstalled).
//! - `uninstall` — removes all stored denylist data for the account and
//!   context rule.
//!
//! # Composition
//!
//! Works seamlessly alongside other policies (e.g. `composite-policy`):
//! each installed policy is enforced independently by the smart account.
#![no_std]

use soroban_sdk::{
    auth::{Context, ContractContext},
    contract, contracterror, contractevent, contractimpl, contracttype, panic_with_error, Address,
    Env, Vec,
};
use stellar_accounts::{
    policies::Policy,
    smart_account::{ContextRule, ContextRuleType, Signer},
};

// ── Events ───────────────────────────────────────────────────────────────────

/// Emitted when the denylist policy blocks a target invocation.
#[contractevent]
#[derive(Clone)]
pub struct TargetDenied {
    #[topic]
    pub smart_account: Address,
    pub context_rule_id: u32,
    pub target: Address,
}

/// Emitted when the denylist policy is installed on a smart account.
#[contractevent]
#[derive(Clone, Debug)]
pub struct DenylistInstalled {
    #[topic]
    pub smart_account: Address,
    pub context_rule_id: u32,
    pub denied_targets: Vec<Address>,
    pub block_self_calls: bool,
}

/// Emitted when the denylist policy is uninstalled from a smart account.
#[contractevent]
#[derive(Clone, Debug)]
pub struct DenylistUninstalled {
    #[topic]
    pub smart_account: Address,
    pub context_rule_id: u32,
}

/// Emitted when a target is added to the denylist.
#[contractevent]
#[derive(Clone, Debug)]
pub struct TargetAdded {
    #[topic]
    pub smart_account: Address,
    pub context_rule_id: u32,
    pub target: Address,
}

/// Emitted when a target is removed from the denylist.
#[contractevent]
#[derive(Clone, Debug)]
pub struct TargetRemoved {
    #[topic]
    pub smart_account: Address,
    pub context_rule_id: u32,
    pub target: Address,
}

// ── Installation params ───────────────────────────────────────────────────────

/// Installation parameters for the target denylist policy.
#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct TargetDenylistParams {
    /// Addresses that must never be targeted by signers operating under this
    /// context rule. Deduplicated on install. Capped at
    /// [`MAX_DENIED_TARGETS`].
    pub denied_targets: Vec<Address>,
    /// When `true` (the recommended default), any sub-invocation whose
    /// target equals the smart account itself is also blocked, preventing
    /// low-privilege session keys from invoking `upgrade` or `add_signer`
    /// on the account.
    pub block_self_calls: bool,
}

/// Stored denylist configuration for one `(smart_account, context_rule)`.
#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct DenylistData {
    /// The addresses blocked by this policy.
    pub denied_targets: Vec<Address>,
    /// Whether invocations targeting the smart account itself are blocked.
    pub block_self_calls: bool,
}

// ── Errors ────────────────────────────────────────────────────────────────────

/// Error codes for target denylist policy operations.
///
/// Numbered starting at `1`; this is a standalone contract and not part of
/// the upstream `stellar-accounts` error-numbering convention.
#[contracterror]
#[derive(Copy, Clone, Debug, PartialEq)]
#[repr(u32)]
pub enum TargetDenylistError {
    /// No denylist policy is installed for this smart account and context rule.
    SmartAccountNotInstalled = 1,
    /// Only the `CallContract` context rule type is supported.
    OnlyCallContractAllowed = 2,
    /// `denied_targets` exceeded [`MAX_DENIED_TARGETS`].
    TooManyDeniedTargets = 3,
    /// The context is a `CallContract` invocation to a denied target.
    TargetDenied = 4,
    /// The policy was already installed for this smart account and context rule.
    AlreadyInstalled = 5,
    /// The target address is already in the denylist.
    TargetAlreadyDenied = 6,
    /// The target address is not in the denylist.
    TargetNotDenied = 7,
}

// ── Storage keys ──────────────────────────────────────────────────────────────

/// Storage keys for denylist policy data.
#[contracttype]
pub enum DenylistStorageKey {
    /// Denylist config keyed by `(smart_account, context_rule_id)`.
    AccountContext(Address, u32),
}

// ── Constants ─────────────────────────────────────────────────────────────────

const DAY_IN_LEDGERS: u32 = 17280;
/// TTL extension applied on every read/write.
pub const DENYLIST_EXTEND_AMOUNT: u32 = 30 * DAY_IN_LEDGERS;
/// Minimum remaining TTL before the extension is re-applied.
pub const DENYLIST_TTL_THRESHOLD: u32 = DENYLIST_EXTEND_AMOUNT - DAY_IN_LEDGERS;
/// Maximum number of denied targets per `(smart_account, context_rule)`.
pub const MAX_DENIED_TARGETS: u32 = 64;

// ── Helpers ────────────────────────────────────────────────────────────────────

fn load_data(e: &Env, smart_account: &Address, context_rule_id: u32) -> DenylistData {
    let key = DenylistStorageKey::AccountContext(smart_account.clone(), context_rule_id);
    e.storage()
        .persistent()
        .get::<_, DenylistData>(&key)
        .inspect(|_| {
            e.storage().persistent().extend_ttl(
                &key,
                DENYLIST_TTL_THRESHOLD,
                DENYLIST_EXTEND_AMOUNT,
            );
        })
        .unwrap_or_else(|| panic_with_error!(e, TargetDenylistError::SmartAccountNotInstalled))
}

fn save_data(e: &Env, smart_account: &Address, context_rule_id: u32, data: &DenylistData) {
    let key = DenylistStorageKey::AccountContext(smart_account.clone(), context_rule_id);
    e.storage().persistent().set(&key, data);
    e.storage().persistent().extend_ttl(&key, DENYLIST_TTL_THRESHOLD, DENYLIST_EXTEND_AMOUNT);
}

/// Deduplicates `addresses` in-place, returning a new `Vec` with unique
/// entries only. O(n²) but bounded by [`MAX_DENIED_TARGETS`] = 64.
fn dedup(e: &Env, addresses: &Vec<Address>) -> Vec<Address> {
    let mut out: Vec<Address> = Vec::new(e);
    for addr in addresses.iter() {
        if !out.contains(addr.clone()) {
            out.push_back(addr);
        }
    }
    out
}

/// Core enforcement logic shared by `enforce` and `check_policy`.
/// Returns the denied target address if blocked, or `None` if the
/// invocation is allowed.
fn check(
    e: &Env,
    context: &Context,
    smart_account: &Address,
    context_rule_id: u32,
) -> Option<Address> {
    let data = load_data(e, smart_account, context_rule_id);

    match context {
        Context::Contract(ContractContext { contract, .. }) => {
            // Self-call guard.
            if data.block_self_calls && contract == smart_account {
                return Some(contract.clone());
            }
            // Denylist check.
            if data.denied_targets.contains(contract.clone()) {
                return Some(contract.clone());
            }
            None
        }
        _ => None,
    }
}

// ── Contract ──────────────────────────────────────────────────────────────────

#[contract]
pub struct TargetDenylistPolicy;

#[contractimpl]
impl Policy for TargetDenylistPolicy {
    type AccountParams = TargetDenylistParams;

    /// Blocks any `CallContract` authorization whose target is in the
    /// denylist or, when `block_self_calls` is `true`, the smart account
    /// itself. Requires smart account authorization.
    ///
    /// # Errors
    ///
    /// * [`TargetDenylistError::SmartAccountNotInstalled`] — policy not
    ///   installed for this account/rule.
    /// * [`TargetDenylistError::TargetDenied`] — the target is blocked.
    ///
    /// # Events
    ///
    /// * topics — `["target_denied", smart_account: Address]`
    /// * data — `[context_rule_id: u32, target: Address]`
    fn enforce(
        e: &Env,
        context: Context,
        _authenticated_signers: Vec<Signer>,
        context_rule: ContextRule,
        smart_account: Address,
    ) {
        smart_account.require_auth();

        if let Some(target) = check(e, &context, &smart_account, context_rule.id) {
            TargetDenied {
                smart_account: smart_account.clone(),
                context_rule_id: context_rule.id,
                target,
            }
            .publish(e);
            panic_with_error!(e, TargetDenylistError::TargetDenied);
        }
    }

    /// Installs the denylist policy. Only `CallContract` context rules are
    /// supported. Deduplicates `denied_targets` before storing. Requires
    /// smart account authorization.
    ///
    /// # Errors
    ///
    /// * [`TargetDenylistError::OnlyCallContractAllowed`] — context rule is
    ///   not `CallContract`.
    /// * [`TargetDenylistError::TooManyDeniedTargets`] — deduplicated list
    ///   exceeds [`MAX_DENIED_TARGETS`].
    /// * [`TargetDenylistError::AlreadyInstalled`] — already installed for
    ///   this account/rule.
    ///
    /// # Events
    ///
    /// * topics — `["denylist_installed", smart_account: Address]`
    /// * data — `[context_rule_id: u32, denied_targets: Vec<Address>,
    ///            block_self_calls: bool]`
    fn install(
        e: &Env,
        params: Self::AccountParams,
        context_rule: ContextRule,
        smart_account: Address,
    ) {
        smart_account.require_auth();

        if !matches!(context_rule.context_type, ContextRuleType::CallContract(_)) {
            panic_with_error!(e, TargetDenylistError::OnlyCallContractAllowed);
        }

        let key = DenylistStorageKey::AccountContext(smart_account.clone(), context_rule.id);
        if e.storage().persistent().has(&key) {
            panic_with_error!(e, TargetDenylistError::AlreadyInstalled);
        }

        let unique = dedup(e, &params.denied_targets);
        if unique.len() > MAX_DENIED_TARGETS {
            panic_with_error!(e, TargetDenylistError::TooManyDeniedTargets);
        }

        let data = DenylistData { denied_targets: unique.clone(), block_self_calls: params.block_self_calls };
        save_data(e, &smart_account, context_rule.id, &data);

        DenylistInstalled {
            smart_account: smart_account.clone(),
            context_rule_id: context_rule.id,
            denied_targets: unique,
            block_self_calls: params.block_self_calls,
        }
        .publish(e);
    }

    /// Uninstalls the denylist policy, removing all stored data for the
    /// account and context rule. Requires smart account authorization.
    ///
    /// # Errors
    ///
    /// * [`TargetDenylistError::SmartAccountNotInstalled`] — policy not
    ///   installed.
    ///
    /// # Events
    ///
    /// * topics — `["denylist_uninstalled", smart_account: Address]`
    /// * data — `[context_rule_id: u32]`
    fn uninstall(e: &Env, context_rule: ContextRule, smart_account: Address) {
        smart_account.require_auth();

        let key = DenylistStorageKey::AccountContext(smart_account.clone(), context_rule.id);
        if !e.storage().persistent().has(&key) {
            panic_with_error!(e, TargetDenylistError::SmartAccountNotInstalled);
        }

        e.storage().persistent().remove(&key);

        DenylistUninstalled {
            smart_account: smart_account.clone(),
            context_rule_id: context_rule.id,
        }
        .publish(e);
    }
}

// ── Mutation & query entrypoints ──────────────────────────────────────────────

#[contractimpl]
impl TargetDenylistPolicy {
    /// Adds `target` to the denylist. No-op if already present (returns
    /// immediately without error when target is a duplicate). Requires smart
    /// account authorization.
    ///
    /// # Errors
    ///
    /// * [`TargetDenylistError::SmartAccountNotInstalled`] — policy not
    ///   installed.
    /// * [`TargetDenylistError::TooManyDeniedTargets`] — adding this target
    ///   would exceed [`MAX_DENIED_TARGETS`].
    /// * [`TargetDenylistError::TargetAlreadyDenied`] — target is already in
    ///   the denylist.
    ///
    /// # Events
    ///
    /// * topics — `["target_added", smart_account: Address]`
    /// * data — `[context_rule_id: u32, target: Address]`
    pub fn add_denied_target(
        e: &Env,
        target: Address,
        context_rule_id: u32,
        smart_account: Address,
    ) {
        smart_account.require_auth();

        let mut data = load_data(e, &smart_account, context_rule_id);

        if data.denied_targets.contains(target.clone()) {
            panic_with_error!(e, TargetDenylistError::TargetAlreadyDenied);
        }

        if data.denied_targets.len() >= MAX_DENIED_TARGETS {
            panic_with_error!(e, TargetDenylistError::TooManyDeniedTargets);
        }

        data.denied_targets.push_back(target.clone());
        save_data(e, &smart_account, context_rule_id, &data);

        TargetAdded {
            smart_account: smart_account.clone(),
            context_rule_id,
            target,
        }
        .publish(e);
    }

    /// Removes `target` from the denylist. Requires smart account
    /// authorization.
    ///
    /// # Errors
    ///
    /// * [`TargetDenylistError::SmartAccountNotInstalled`] — policy not
    ///   installed.
    /// * [`TargetDenylistError::TargetNotDenied`] — target is not in the
    ///   denylist.
    ///
    /// # Events
    ///
    /// * topics — `["target_removed", smart_account: Address]`
    /// * data — `[context_rule_id: u32, target: Address]`
    pub fn remove_denied_target(
        e: &Env,
        target: Address,
        context_rule_id: u32,
        smart_account: Address,
    ) {
        smart_account.require_auth();

        let mut data = load_data(e, &smart_account, context_rule_id);

        let pos = data.denied_targets.iter().position(|a| a == target);
        match pos {
            None => panic_with_error!(e, TargetDenylistError::TargetNotDenied),
            Some(idx) => {
                data.denied_targets.remove(idx as u32);
            }
        }

        save_data(e, &smart_account, context_rule_id, &data);

        TargetRemoved {
            smart_account: smart_account.clone(),
            context_rule_id,
            target,
        }
        .publish(e);
    }

    /// Returns `true` when `target` is in the denylist or would be blocked
    /// by the self-call guard.
    ///
    /// # Errors
    ///
    /// * [`TargetDenylistError::SmartAccountNotInstalled`] — policy not
    ///   installed.
    pub fn is_target_denied(
        e: &Env,
        target: Address,
        context_rule_id: u32,
        smart_account: Address,
    ) -> bool {
        let data = load_data(e, &smart_account, context_rule_id);
        (data.block_self_calls && target == smart_account)
            || data.denied_targets.contains(target)
    }

    /// Dry-run enforcement: returns `true` when `context` would be allowed,
    /// `false` when it would be blocked. Does not emit events or mutate state.
    ///
    /// # Errors
    ///
    /// * [`TargetDenylistError::SmartAccountNotInstalled`] — policy not
    ///   installed.
    pub fn check_policy(
        e: &Env,
        context: Context,
        context_rule_id: u32,
        smart_account: Address,
    ) -> bool {
        check(e, &context, &smart_account, context_rule_id).is_none()
    }

    /// Removes stored denylist data without requiring the policy to be
    /// installed — useful for reclaiming storage after uninstall or
    /// expiry. Requires smart account authorization. A no-op when no data
    /// exists.
    pub fn reclaim_storage(e: &Env, context_rule_id: u32, smart_account: Address) {
        smart_account.require_auth();

        let key = DenylistStorageKey::AccountContext(smart_account, context_rule_id);
        e.storage().persistent().remove(&key);
    }

    /// Returns the full stored [`DenylistData`] for a smart account and
    /// context rule.
    ///
    /// # Errors
    ///
    /// * [`TargetDenylistError::SmartAccountNotInstalled`] — policy not
    ///   installed.
    pub fn get_denylist_data(
        e: &Env,
        context_rule_id: u32,
        smart_account: Address,
    ) -> DenylistData {
        load_data(e, &smart_account, context_rule_id)
    }
}

#[cfg(test)]
mod test;
