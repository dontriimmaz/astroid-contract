use crate::{PolicyCombinationStrategy, PolicyContract, PolicyContractClient};
use astroid_shared::errors::Error;
use soroban_sdk::testutils::Address as _;
use soroban_sdk::{Address, BytesN, Env, String};

fn setup() -> (Env, Address, String) {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register_contract(None, PolicyContract);
    let client = PolicyContractClient::new(&env, &contract_id);
    let _ = client.initialize();

    let owner = Address::generate(&env);
    let policy_id = String::from_str(&env, "policy-auth");
    let config_hash = BytesN::from_array(&env, &[7u8; 32]);
    let _ = client.register_policy(
        &owner,
        &policy_id,
        &config_hash,
        &1_000i128,
        &None::<Address>,
        &None::<Address>,
        &0u64,
        &None::<PolicyCombinationStrategy>,
    );

    (env, contract_id, policy_id)
}

#[test]
fn unauthorized_rotate_policy_is_rejected() {
    let (env, contract_id, policy_id) = setup();
    let client = PolicyContractClient::new(&env, &contract_id);
    let intruder = Address::generate(&env);
    let new_hash = BytesN::from_array(&env, &[9u8; 32]);

    assert!(matches!(
        client.try_rotate_policy(&intruder, &policy_id, &new_hash, &500i128),
        Err(Ok(Error::Unauthorized))
    ));
}

#[test]
fn unauthorized_policy_toggles_are_rejected() {
    let (env, contract_id, policy_id) = setup();
    let client = PolicyContractClient::new(&env, &contract_id);
    let intruder = Address::generate(&env);

    assert!(matches!(
        client.try_set_enabled(&intruder, &policy_id, &false),
        Err(Ok(Error::Unauthorized))
    ));
    assert!(matches!(
        client.try_set_rule_combination_strategy(
            &intruder,
            &policy_id,
            &PolicyCombinationStrategy::Any,
        ),
        Err(Ok(Error::Unauthorized))
    ));
}

#[test]
fn unauthorized_set_transfer_window_leaves_storage_unchanged() {
    let (env, contract_id, policy_id) = setup();
    let client = PolicyContractClient::new(&env, &contract_id);
    let intruder = Address::generate(&env);

    assert!(matches!(
        client.try_set_transfer_window(&intruder, &policy_id, &1u64, &2u64, &86_400u64),
        Err(Ok(Error::Unauthorized))
    ));
    assert_eq!(client.get_transfer_window(&policy_id), (0u64, 0u64, 0u64));
}

#[test]
fn unauthorized_asset_blacklist_leaves_storage_unchanged() {
    let (env, contract_id, policy_id) = setup();
    let client = PolicyContractClient::new(&env, &contract_id);
    let intruder = Address::generate(&env);
    let asset = Address::generate(&env);

    assert!(matches!(
        client.try_add_asset_blacklist(&intruder, &policy_id, &asset),
        Err(Ok(Error::Unauthorized))
    ));
    assert!(!client.is_asset_blacklisted(&policy_id, &asset));
}

#[test]
fn unauthorized_blacklist_mutations_are_rejected() {
    let (env, contract_id, policy_id) = setup();
    let client = PolicyContractClient::new(&env, &contract_id);
    let intruder = Address::generate(&env);
    let address = Address::generate(&env);
    let merchant = Address::generate(&env);
    let category = String::from_str(&env, "food");

    assert!(matches!(
        client.try_add_blacklist(&intruder, &policy_id, &address),
        Err(Ok(Error::Unauthorized))
    ));
    assert!(matches!(
        client.try_add_merchant_blacklist(&intruder, &policy_id, &merchant),
        Err(Ok(Error::Unauthorized))
    ));
    assert!(matches!(
        client.try_add_category_blacklist(&intruder, &policy_id, &category),
        Err(Ok(Error::Unauthorized))
    ));
}
