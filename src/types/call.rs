//! ERC-7579 types.

use alloy::{
    primitives::{Address, B256, Bytes, FixedBytes, U256},
    sol,
    sol_types::SolCall,
};
use serde::{Deserialize, Serialize};

use crate::{
    error::{AuthError, RelayError},
    types::{IERC20, KeyHash},
};

use super::{
    GridAccount::{
        SpendPeriod, removeSpendLimitCall, setCanExecuteCall, setSignatureCheckerApprovalCall,
        setSpendLimitCall, upgradeProxyAccountCall,
    },
    IDelegation::{authorizeCall, revokeCall},
    Key,
};

sol! {
    /// ERC-7579 call struct.
    #[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
    struct Call {
        /// The call target.
        address to;
        /// Amount of native value to send to the target.
        uint256 value;
        /// The calldata bytes.
        bytes data;
    }
}

impl Call {
    /// Creates a self-call with the given data.
    ///
    /// The executor in ERC7821 replaces `address(0)` with `address(this)`, so we can utilize this
    /// fact to construct self-calls, which are useful for e.g. configuring delegated accounts.
    ///
    /// See <https://github.com/Vectorized/solady/blob/c9e079c0ca836dcc52777a1fa7227ef28e3537b3/src/accounts/ERC7821.sol#L237-L239>.
    pub fn self_call(data: Bytes) -> Self {
        Self { to: Address::ZERO, data, ..Default::default() }
    }

    /// Create a call to authorize a key on `eoa`.
    pub fn authorize(key: Key) -> Self {
        Self::self_call(authorizeCall { key }.abi_encode().into())
    }

    /// Create a call to revoke a key on `eoa`.
    pub fn revoke(key_hash: B256) -> Self {
        Self::self_call(revokeCall { keyHash: key_hash }.abi_encode().into())
    }

    /// Create a call to allow or disallow executing `selector` on `target` for `key_hash`.
    pub fn set_can_execute(
        key_hash: B256,
        target: Address,
        selector: FixedBytes<4>,
        can_execute: bool,
    ) -> Self {
        Self::self_call(
            setCanExecuteCall { keyHash: key_hash, target, fnSel: selector, can: can_execute }
                .abi_encode()
                .into(),
        )
    }

    /// Create a call to set the spend limit for `key_hash` on `token` for `period`.
    pub fn set_spend_limit(
        key_hash: B256,
        token: Address,
        period: SpendPeriod,
        limit: U256,
    ) -> Self {
        Self::self_call(
            setSpendLimitCall { keyHash: key_hash, token, period, limit }.abi_encode().into(),
        )
    }

    /// Create a call to remove the spend limit for `key_hash` on `token` for `period`.
    pub fn remove_spend_limit(key_hash: B256, token: Address, period: SpendPeriod) -> Self {
        Self::self_call(
            removeSpendLimitCall { keyHash: key_hash, token, period }.abi_encode().into(),
        )
    }

    /// Create a call to approve or revoke `checker` as an ERC-1271 signature checker for
    /// `key_hash`.
    pub fn set_signature_checker_approval(
        key_hash: B256,
        checker: Address,
        is_approved: bool,
    ) -> Self {
        Self::self_call(
            setSignatureCheckerApprovalCall { keyHash: key_hash, checker, isApproved: is_approved }
                .abi_encode()
                .into(),
        )
    }

    /// Create a call to upgrade the proxy account to a new implementation.
    pub fn upgrade_proxy_account(new_implementation: Address) -> Self {
        Self::self_call(
            upgradeProxyAccountCall { newImplementation: new_implementation }.abi_encode().into(),
        )
    }

    /// Whether this call is whitelisted for precalls.
    pub fn is_whitelisted_precall(
        &self,
        account: Address,
        latest_delegation: Address,
    ) -> Result<bool, RelayError> {
        // Selector needs be 4 bytes.
        if self.data.len() < 4 {
            return Ok(false);
        }

        // Target needs to be the EOA.
        if !(self.to == account || self.to == Address::ZERO) {
            return Ok(false);
        }

        // Only accept upgrades to supported delegations
        self.ensure_valid_upgrade(latest_delegation)?;

        Ok(WHITELISTED_SELECTORS.iter().any(|sel| sel == &self.data[..4]))
    }

    /// If call is a [`upgradeProxyAccountCall`], ensures it's upgrading to the latest delegation
    /// address.
    ///
    /// Otherwise, returns error.
    pub fn ensure_valid_upgrade(&self, latest_delegation: Address) -> Result<(), RelayError> {
        if self.data.len() > 4 && self.data[..4] == upgradeProxyAccountCall::SELECTOR {
            let new_delegation = upgradeProxyAccountCall::abi_decode(&self.data)?.newImplementation;

            if latest_delegation != new_delegation {
                return Err(AuthError::InvalidDelegation(new_delegation).into());
            }
        }

        Ok(())
    }

    /// ERC20 transfer call.
    pub fn transfer(erc20: Address, to: Address, amount: U256) -> Self {
        Self {
            to: erc20,
            value: U256::ZERO,
            data: IERC20::transferCall { to, amount }.abi_encode().into(),
        }
    }

    /// Create a transfer call for either native token or ERC20.
    ///
    /// If `token` is `Address::ZERO`, creates a native value transfer.
    /// Otherwise, creates an ERC20 transfer call.
    pub fn transfer_fee(token: Address, to: Address, amount: U256) -> Self {
        if token == Address::ZERO {
            Self { to, value: amount, data: Bytes::new() }
        } else {
            Self::transfer(token, to, amount)
        }
    }

    /// ERC20 transferFrom call.
    pub fn transfer_from(erc20: Address, from: Address, to: Address, amount: U256) -> Self {
        Self {
            to: erc20,
            value: U256::ZERO,
            data: IERC20::transferFromCall { from, to, amount }.abi_encode().into(),
        }
    }

    /// Returns a [`KeyHash`] if the call matches any of the precall key operations.
    pub fn decode_precall_key_hash(&self) -> Option<KeyHash> {
        if let Ok(authorizeCall { key }) = authorizeCall::abi_decode(&self.data) {
            Some(key.key_hash())
        } else if let Ok(revokeCall { keyHash }) = revokeCall::abi_decode(&self.data) {
            Some(keyHash)
        } else if let Ok(setCanExecuteCall { keyHash, .. }) =
            setCanExecuteCall::abi_decode(&self.data)
        {
            Some(keyHash)
        } else if let Ok(setSpendLimitCall { keyHash, .. }) =
            setSpendLimitCall::abi_decode(&self.data)
        {
            Some(keyHash)
        } else if let Ok(removeSpendLimitCall { keyHash, .. }) =
            removeSpendLimitCall::abi_decode(&self.data)
        {
            Some(keyHash)
        } else if let Ok(setSignatureCheckerApprovalCall { keyHash, .. }) =
            setSignatureCheckerApprovalCall::abi_decode(&self.data)
        {
            Some(keyHash)
        } else {
            None
        }
    }
}

/// All selectors allowed in precalls.
///
/// When adding new entries, make sure to update [`Call::decode_precall_key_hash`], if applicable.
///
/// Accepted selectors are strictly key-management operations:
/// - `authorize(bytes)` / `revoke(bytes32)` for delegation keys.
/// - `setCanExecute(...)` / `setSpendLimit(...)` / `removeSpendLimit(...)` for capability controls.
/// - `setSignatureCheckerApproval(...)` for ERC-1271 checker authorization.
/// - `upgradeProxyAccount(address)` for approved account upgrades.
pub(crate) const WHITELISTED_SELECTORS: [[u8; 4]; 7] = [
    authorizeCall::SELECTOR,
    revokeCall::SELECTOR,
    setCanExecuteCall::SELECTOR,
    setSpendLimitCall::SELECTOR,
    removeSpendLimitCall::SELECTOR,
    setSignatureCheckerApprovalCall::SELECTOR,
    upgradeProxyAccountCall::SELECTOR,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_checker_approval_precall() {
        let account = Address::random();
        let key_hash = B256::random();
        let checker = Address::random();
        let call = Call::set_signature_checker_approval(key_hash, checker, true);

        // Self-call via the ERC-7821 `address(0)` sentinel.
        assert_eq!(call.to, Address::ZERO);
        let decoded = setSignatureCheckerApprovalCall::abi_decode(&call.data).unwrap();
        assert_eq!(decoded.keyHash, key_hash);
        assert_eq!(decoded.checker, checker);
        assert!(decoded.isApproved);

        // Allowed in precalls, and attributed to the key it configures.
        assert!(call.is_whitelisted_precall(account, Address::random()).unwrap());
        assert_eq!(call.decode_precall_key_hash(), Some(key_hash));

        // Not allowed when targeting anything other than the account itself.
        let foreign = Call { to: Address::random(), ..call.clone() };
        assert!(!foreign.is_whitelisted_precall(account, Address::random()).unwrap());
    }
}
