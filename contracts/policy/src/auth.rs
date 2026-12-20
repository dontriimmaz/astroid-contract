//! Authorization verification helpers for the policy contract's mutating
//! entrypoints.
//!
//! Every administrative mutation must prove two things before it is allowed to
//! change state:
//!
//! 1. The caller actually signed the invocation (Soroban's `require_auth`).
//! 2. The caller is an authorized principal: the configured policy admin or an
//!    organization owner recorded in the registry.
//!
//! Wrapping both checks in one reusable helper keeps the two steps from being
//! split apart in future entrypoints, so a missing `require_auth` or a missing
//! membership check can never slip through unnoticed.

use astroid_shared::errors::Error;
use soroban_sdk::{Address, Vec};

/// Require that `caller` authenticated the invocation and is the configured
/// policy `admin`.
///
/// Missing signatures fail inside [`Address::require_auth`] before the
/// membership check is reached. An authenticated caller that is not the admin
/// fails deterministically with [`Error::Unauthorized`].
pub fn require_admin(caller: &Address, admin: &Address) -> Result<(), Error> {
    caller.require_auth();
    if caller != admin {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

/// Require that `caller` authenticated the invocation and is a member of the
/// authorized `owners` set (e.g. organization owners resolved from the
/// registry).
///
/// Missing signatures fail inside [`Address::require_auth`]. An authenticated
/// caller that is not a member of `owners` fails deterministically with
/// [`Error::Unauthorized`].
pub fn require_owner(caller: &Address, owners: &Vec<Address>) -> Result<(), Error> {
    caller.require_auth();
    if !owners.iter().any(|owner| owner.eq(caller)) {
        return Err(Error::Unauthorized);
    }
    Ok(())
}
