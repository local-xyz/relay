//! Types for `wallet_prepareNameClaim`.

use alloy::primitives::{Address, Bytes, ChainId, U256};
use serde::{Deserialize, Serialize};

/// Parameters of `wallet_prepareNameClaim`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareNameClaimParameters {
    /// The account that will claim the name (the bundle's `from`).
    pub address: Address,
    /// The chain to claim on.
    #[serde(with = "alloy::serde::quantity")]
    pub chain_id: ChainId,
    /// The name to claim.
    pub name: String,
    /// Optional recovery address recorded with the name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<Address>,
}

/// A call of an account's bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NameClaimCall {
    /// The gateway.
    pub to: Address,
    /// `registerWithPermit` calldata.
    pub data: Bytes,
    /// Always zero.
    pub value: U256,
}

/// Response of `wallet_prepareNameClaim`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrepareNameClaimResponse {
    /// The `registerWithPermit` call to include in the account's own bundle.
    pub call: NameClaimCall,
    /// Unix seconds after which the permit is void.
    pub deadline: U256,
    /// The name, normalized.
    pub name: String,
    /// The trusted signer that issued the permit.
    pub signer: Address,
    /// Whether the relay quotes a zero fee for the bundle redeeming this permit.
    pub sponsored: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_name_claim_parameters_parse() {
        let params: PrepareNameClaimParameters = serde_json::from_str(
            r#"{"address":"0x70997970C51812dc3A010C7d01b50e0d17dc79C8","chainId":"0x7a69","name":"alice"}"#,
        )
        .unwrap();
        assert_eq!(params.chain_id, 31337);
        assert_eq!(params.name, "alice");
        assert!(params.recovery.is_none());
    }
}
