#![cfg(test)]
extern crate std;

use soroban_sdk::{
    auth::{Context, ContractContext},
    testutils::Address as _,
    vec, Address, Env, IntoVal, Symbol, Val, Vec,
};
use stellar_accounts::smart_account::{ContextRule, ContextRuleType, Signer};

use crate::{
    TargetDenylistParams, TargetDenylistPolicy, TargetDenylistPolicyClient, MAX_DENIED_TARGETS,
};

// ── Helpers ───────────────────────────────────────────────────────────────────

fn setup_env<'a>() -> (Env, Address, TargetDenylistPolicyClient<'a>) {
    let e = Env::default();
    e.mock_all_auths();
    let smart_account = Address::generate(&e);
    let contract_id = e.register(TargetDenylistPolicy, ());
    let client = TargetDenylistPolicyClient::new(&e, &contract_id);
    (e, smart_account, client)
}

fn call_contract_rule(e: &Env) -> ContextRule {
    let signer = Address::generate(e);
    let mut signers = Vec::new(e);
    signers.push_back(Signer::Delegated(signer));
    ContextRule {
        id: 1,
        context_type: ContextRuleType::CallContract(Address::generate(e)),
        name: soroban_sdk::String::from_str(e, "session"),
        signers,
        signer_ids: Vec::new(e),
        policies: Vec::new(e),
        policy_ids: Vec::new(e),
        valid_until: None,
    }
}

fn contract_context(e: &Env, target: &Address) -> Context {
    Context::Contract(ContractContext {
        contract: target.clone(),
        fn_name: Symbol::new(e, "transfer"),
        args: Vec::new(e),
    })
}

fn install_default(
    client: &TargetDenylistPolicyClient,
    e: &Env,
    smart_account: &Address,
    denied: Vec<Address>,
    block_self: bool,
) -> ContextRule {
    let rule = call_contract_rule(e);
    client.install(
        &TargetDenylistParams { denied_targets: denied, block_self_calls: block_self },
        &rule,
        smart_account,
    );
    rule
}

// ── install ───────────────────────────────────────────────────────────────────

#[test]
fn install_and_get_denylist_data() {
    let (e, smart_account, client) = setup_env();
    let denied = vec![&e, Address::generate(&e), Address::generate(&e)];
    let rule = install_default(&client, &e, &smart_account, denied.clone(), true);

    let data = client.get_denylist_data(&rule.id, &smart_account);
    assert_eq!(data.denied_targets, denied);
    assert!(data.block_self_calls);
}

#[test]
fn install_deduplicates_addresses() {
    let (e, smart_account, client) = setup_env();
    let addr = Address::generate(&e);
    // Pass the same address twice.
    let rule = install_default(&client, &e, &smart_account, vec![&e, addr.clone(), addr.clone()], false);

    let data = client.get_denylist_data(&rule.id, &smart_account);
    assert_eq!(data.denied_targets.len(), 1);
}

#[test]
#[should_panic(expected = "Error(Contract, #2)")]
fn install_rejects_non_call_contract_rule() {
    let (e, smart_account, client) = setup_env();
    let mut rule = call_contract_rule(&e);
    rule.context_type = ContextRuleType::Default;
    client.install(
        &TargetDenylistParams { denied_targets: Vec::new(&e), block_self_calls: true },
        &rule,
        &smart_account,
    );
}

#[test]
#[should_panic(expected = "Error(Contract, #5)")]
fn install_rejects_duplicate_installation() {
    let (e, smart_account, client) = setup_env();
    let rule = install_default(&client, &e, &smart_account, Vec::new(&e), true);
    // Second install on the same rule must fail.
    client.install(
        &TargetDenylistParams { denied_targets: Vec::new(&e), block_self_calls: true },
        &rule,
        &smart_account,
    );
}

#[test]
#[should_panic(expected = "Error(Contract, #3)")]
fn install_rejects_too_many_targets() {
    let (e, smart_account, client) = setup_env();
    let mut targets = Vec::new(&e);
    for _ in 0..(MAX_DENIED_TARGETS + 1) {
        targets.push_back(Address::generate(&e));
    }
    let rule = call_contract_rule(&e);
    client.install(
        &TargetDenylistParams { denied_targets: targets, block_self_calls: false },
        &rule,
        &smart_account,
    );
}

// ── enforce: allowed ──────────────────────────────────────────────────────────

#[test]
fn enforce_allows_non_denied_target() {
    let (e, smart_account, client) = setup_env();
    let denied = vec![&e, Address::generate(&e)];
    let rule = install_default(&client, &e, &smart_account, denied, true);

    let safe_target = Address::generate(&e);
    let context = contract_context(&e, &safe_target);
    // Must not panic.
    client.enforce(&context, &rule.signers, &rule, &smart_account);
}

#[test]
fn enforce_allows_self_when_block_self_calls_false() {
    let (e, smart_account, client) = setup_env();
    let rule = install_default(&client, &e, &smart_account, Vec::new(&e), false);

    let context = contract_context(&e, &smart_account);
    // block_self_calls=false, so calling the account itself is allowed.
    client.enforce(&context, &rule.signers, &rule, &smart_account);
}

// ── enforce: blocked ──────────────────────────────────────────────────────────

#[test]
#[should_panic(expected = "Error(Contract, #4)")]
fn enforce_blocks_denied_target() {
    let (e, smart_account, client) = setup_env();
    let bad = Address::generate(&e);
    let rule = install_default(&client, &e, &smart_account, vec![&e, bad.clone()], false);

    let context = contract_context(&e, &bad);
    client.enforce(&context, &rule.signers, &rule, &smart_account);
}

#[test]
#[should_panic(expected = "Error(Contract, #4)")]
fn enforce_blocks_self_call_when_block_self_calls_true() {
    let (e, smart_account, client) = setup_env();
    let rule = install_default(&client, &e, &smart_account, Vec::new(&e), true);

    let context = contract_context(&e, &smart_account);
    client.enforce(&context, &rule.signers, &rule, &smart_account);
}

// ── add / remove ──────────────────────────────────────────────────────────────

#[test]
fn add_and_remove_denied_target() {
    let (e, smart_account, client) = setup_env();
    let rule = install_default(&client, &e, &smart_account, Vec::new(&e), false);

    let target = Address::generate(&e);
    client.add_denied_target(&target, &rule.id, &smart_account);
    assert!(client.is_target_denied(&target, &rule.id, &smart_account));

    client.remove_denied_target(&target, &rule.id, &smart_account);
    assert!(!client.is_target_denied(&target, &rule.id, &smart_account));
}

#[test]
#[should_panic(expected = "Error(Contract, #6)")]
fn add_denied_target_rejects_duplicate() {
    let (e, smart_account, client) = setup_env();
    let target = Address::generate(&e);
    let rule = install_default(&client, &e, &smart_account, vec![&e, target.clone()], false);
    // Adding it again must fail.
    client.add_denied_target(&target, &rule.id, &smart_account);
}

#[test]
#[should_panic(expected = "Error(Contract, #7)")]
fn remove_denied_target_rejects_unknown() {
    let (e, smart_account, client) = setup_env();
    let rule = install_default(&client, &e, &smart_account, Vec::new(&e), false);
    let unknown = Address::generate(&e);
    client.remove_denied_target(&unknown, &rule.id, &smart_account);
}

#[test]
#[should_panic(expected = "Error(Contract, #3)")]
fn add_denied_target_rejects_overflow() {
    let (e, smart_account, client) = setup_env();
    // Fill the list to capacity.
    let mut targets = Vec::new(&e);
    for _ in 0..MAX_DENIED_TARGETS {
        targets.push_back(Address::generate(&e));
    }
    let rule = install_default(&client, &e, &smart_account, targets, false);
    // One more should fail.
    client.add_denied_target(&Address::generate(&e), &rule.id, &smart_account);
}

// ── is_target_denied / check_policy ──────────────────────────────────────────

#[test]
fn is_target_denied_reflects_denylist() {
    let (e, smart_account, client) = setup_env();
    let denied = Address::generate(&e);
    let allowed = Address::generate(&e);
    let rule = install_default(&client, &e, &smart_account, vec![&e, denied.clone()], false);

    assert!(client.is_target_denied(&denied, &rule.id, &smart_account));
    assert!(!client.is_target_denied(&allowed, &rule.id, &smart_account));
}

#[test]
fn is_target_denied_reflects_self_call_guard() {
    let (e, smart_account, client) = setup_env();
    let rule = install_default(&client, &e, &smart_account, Vec::new(&e), true);
    assert!(client.is_target_denied(&smart_account, &rule.id, &smart_account));
}

#[test]
fn check_policy_returns_true_for_allowed_context() {
    let (e, smart_account, client) = setup_env();
    let rule = install_default(&client, &e, &smart_account, Vec::new(&e), false);
    let safe = Address::generate(&e);
    let context = contract_context(&e, &safe);
    assert!(client.check_policy(&context, &rule.id, &smart_account));
}

#[test]
fn check_policy_returns_false_for_denied_context() {
    let (e, smart_account, client) = setup_env();
    let bad = Address::generate(&e);
    let rule = install_default(&client, &e, &smart_account, vec![&e, bad.clone()], false);
    let context = contract_context(&e, &bad);
    assert!(!client.check_policy(&context, &rule.id, &smart_account));
}

// ── uninstall ─────────────────────────────────────────────────────────────────

#[test]
fn uninstall_clears_state() {
    let (e, smart_account, client) = setup_env();
    let rule = install_default(&client, &e, &smart_account, Vec::new(&e), true);
    client.uninstall(&rule, &smart_account);
    // Any subsequent call that reads storage must fail.
    let result = client.try_get_denylist_data(&rule.id, &smart_account);
    assert!(result.is_err());
}

#[test]
#[should_panic(expected = "Error(Contract, #1)")]
fn uninstall_rejects_not_installed() {
    let (e, smart_account, client) = setup_env();
    let rule = call_contract_rule(&e);
    client.uninstall(&rule, &smart_account);
}

// ── reclaim_storage ───────────────────────────────────────────────────────────

#[test]
fn reclaim_storage_removes_data() {
    let (e, smart_account, client) = setup_env();
    let rule = install_default(&client, &e, &smart_account, Vec::new(&e), true);
    // Uninstall first to simulate normal flow, then reclaim.
    client.uninstall(&rule, &smart_account);
    // reclaim_storage on already-removed key is a no-op — must not panic.
    client.reclaim_storage(&rule.id, &smart_account);
}
