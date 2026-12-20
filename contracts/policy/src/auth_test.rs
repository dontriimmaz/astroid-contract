//! Unit tests for the policy contract's [`crate::auth`] verification helpers.

use crate::auth::{require_admin, require_owner};
use astroid_shared::errors::Error;
use soroban_sdk::testutils::Address as _;
use soroban_sdk::{Address, Env, Vec};

#[test]
fn require_admin_accepts_authenticated_admin() {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Address::generate(&env);

    assert!(require_admin(&admin, &admin).is_ok());
}

#[test]
fn require_admin_rejects_unauthorized_caller() {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let attacker = Address::generate(&env);

    assert!(matches!(
        require_admin(&attacker, &admin),
        Err(Error::Unauthorized)
    ));
}

#[test]
#[should_panic]
fn require_admin_requires_signature() {
    let env = Env::default();
    env.mock_auths(&[]);
    let admin = Address::generate(&env);

    let _ = require_admin(&admin, &admin);
}

#[test]
fn require_owner_accepts_authorized_owner() {
    let env = Env::default();
    env.mock_all_auths();
    let owner = Address::generate(&env);
    let mut owners = Vec::new(&env);
    owners.push_back(owner.clone());

    assert!(require_owner(&owner, &owners).is_ok());
}

#[test]
fn require_owner_rejects_unauthorized_caller() {
    let env = Env::default();
    env.mock_all_auths();
    let owner = Address::generate(&env);
    let attacker = Address::generate(&env);
    let mut owners = Vec::new(&env);
    owners.push_back(owner.clone());

    assert!(matches!(
        require_owner(&attacker, &owners),
        Err(Error::Unauthorized)
    ));
}

#[test]
#[should_panic]
fn require_owner_requires_signature() {
    let env = Env::default();
    env.mock_auths(&[]);
    let owner = Address::generate(&env);
    let mut owners = Vec::new(&env);
    owners.push_back(owner.clone());

    let _ = require_owner(&owner, &owners);
}
