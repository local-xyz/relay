//! Grid names: the relay as a trusted signer of a `GridIdGateway`.
//!
//! While the gateway is trusted-only, a name registers only with an EIP-712
//! `Permit` from a trusted signer. `wallet_prepareNameClaim` validates a name
//! and answers with a permit and the `registerWithPermit` call the account
//! includes in its own bundle (its first one, usually). With
//! `names.sponsored`, bundles that only redeem the relay's own permits are
//! quoted a zero fee.

use crate::{config::NamesConfig, signers::DynSigner, types::Call};
use alloy::{
    primitives::{Address, Bytes, ChainId, U256},
    sol,
    sol_types::{SolCall, SolStruct, eip712_domain},
};

sol! {
    /// The gateway's EIP-712 permit: `to` may claim `name` until `deadline`.
    struct Permit {
        string name;
        address to;
        uint256 deadline;
    }

    #[sol(rpc)]
    interface IGridIdGateway {
        function registerWithPermit(
            string calldata name,
            address recovery,
            address signer,
            uint256 deadline,
            bytes calldata permit
        ) external returns (bytes32 id);
        function register(string calldata name, address recovery) external returns (bytes32 id);
        function setTrustedSigner(address signer, bool allowed) external;
        function trustedOnly() external view returns (uint256);
        function trustedSigners(address signer) external view returns (bool);
        function idRegistry() external view returns (address);
    }

    #[sol(rpc)]
    interface IGridIdRegistry {
        function setIdGateway(address idGateway) external;
        function available(string calldata name) external view returns (bool);
        function nameOf(address owner) external view returns (string memory);
    }
}

/// Whether `name` has the shape the registry accepts:
/// 1–16 characters of `a-z`, `0-9` and `-`, not starting with `-`.
pub fn is_valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 16 || bytes[0] == b'-' {
        return false;
    }
    bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// The relay's trusted-signer service for a `GridIdGateway`.
#[derive(Debug)]
pub struct NamesService {
    /// The gateway the signer is trusted by. The same address on every chain.
    pub gateway: Address,
    /// Whether registration bundles the relay permitted are quoted a zero fee.
    pub sponsored: bool,
    signer: DynSigner,
}

impl NamesService {
    /// Creates the service from config and the secret signer key (a raw key or a KMS ARN).
    pub async fn new(config: &NamesConfig, key: &str) -> eyre::Result<Self> {
        let signer = DynSigner::from_raw(key).await?;
        Ok(Self { gateway: config.gateway, sponsored: config.sponsored, signer })
    }

    /// The trusted signer's address, as `registerWithPermit`'s `signer` argument.
    pub fn signer_address(&self) -> Address {
        self.signer.address()
    }

    /// Signs the gateway's `Permit` letting `to` claim `name` until `deadline`.
    pub async fn sign_permit(
        &self,
        chain_id: ChainId,
        name: &str,
        to: Address,
        deadline: U256,
    ) -> eyre::Result<Bytes> {
        let domain = eip712_domain! {
            name: "GridIdGateway",
            version: "1",
            chain_id: chain_id,
            verifying_contract: self.gateway,
        };
        let message = Permit { name: name.into(), to, deadline };
        let digest = message.eip712_signing_hash(&domain);
        let signature = self.signer.sign_hash(&digest).await?;
        Ok(signature.as_bytes().into())
    }

    /// The `registerWithPermit` call redeeming `permit`, as `(to, calldata)`.
    pub fn register_with_permit_call(
        &self,
        name: &str,
        recovery: Address,
        deadline: U256,
        permit: Bytes,
    ) -> (Address, Bytes) {
        let call = IGridIdGateway::registerWithPermitCall {
            name: name.into(),
            recovery,
            signer: self.signer_address(),
            deadline,
            permit,
        };
        (self.gateway, call.abi_encode().into())
    }

    /// Whether the relay should sponsor this call bundle.
    ///
    /// Sponsorship applies only when every call is either:
    /// - a zero-value self call (`to == eoa` or ERC-7821 sentinel `to == Address::ZERO`), or
    /// - a zero-value `registerWithPermit` call to the configured gateway, where
    ///   the decoded `signer` equals this relay's trusted signer.
    ///
    /// At least one matching `registerWithPermit` call must be present.
    pub fn sponsors(&self, eoa: Address, calls: &[Call]) -> bool {
        if !self.sponsored {
            return false;
        }

        let signer = self.signer_address();
        let mut has_name_claim = false;

        for call in calls {
            // Clause (a): permit key-management self-calls only.
            if call.value.is_zero() && (call.to == Address::ZERO || call.to == eoa) {
                continue;
            }

            // Clause (b): permit redemption must target the configured gateway.
            if call.value.is_zero() && call.to == self.gateway {
                if call.data.len() < 4
                    || call.data[..4] != IGridIdGateway::registerWithPermitCall::SELECTOR
                {
                    return false;
                }

                let Ok(decoded) = IGridIdGateway::registerWithPermitCall::abi_decode(&call.data)
                else {
                    return false;
                };
                if decoded.signer != signer {
                    return false;
                }

                has_name_claim = true;
                continue;
            }

            return false;
        }

        has_name_claim
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Call;
    use alloy::{
        primitives::{U256, address},
        sol_types::SolCall,
    };

    #[test]
    fn name_validity() {
        assert!(is_valid_name("alice"));
        assert!(is_valid_name("a-1"));
        assert!(!is_valid_name(""));
        assert!(!is_valid_name("-alice"));
        assert!(!is_valid_name("Alice"));
        assert!(!is_valid_name("seventeen-chars-xx"));
    }

    #[tokio::test]
    async fn permit_recovers_to_signer_and_call_encodes() {
        // Anvil test account 18 — the dev stack's trusted signer. Public test key.
        let key = "0xde9be858da4a475276426320d5e9262ecfc3ba460bfac56360bfa6c4c28b4ee0";
        let config = crate::config::NamesConfig {
            gateway: address!("29a79095352a718B3D7Fe84E1F14E9F34A35598e"),
            sponsored: true,
        };
        let service = NamesService::new(&config, key).await.unwrap();
        assert_eq!(service.signer_address(), address!("dD2FD4581271e230360230F9337D5c0430Bf44C0"));

        let to = address!("70997970C51812dc3A010C7d01b50e0d17dc79C8");
        let deadline = U256::from(1_800_000_000u64);
        let permit = service.sign_permit(31337, "alice", to, deadline).await.unwrap();

        // Independently rebuild the digest and recover.
        let domain = alloy::sol_types::eip712_domain! {
            name: "GridIdGateway",
            version: "1",
            chain_id: 31337,
            verifying_contract: config.gateway,
        };
        let message = Permit { name: "alice".into(), to, deadline };
        use alloy::sol_types::SolStruct;
        let digest = message.eip712_signing_hash(&domain);
        let sig = alloy::signers::Signature::try_from(permit.as_ref()).unwrap();
        assert_eq!(sig.recover_address_from_prehash(&digest).unwrap(), service.signer_address());

        // The prebuilt call targets the gateway with the registerWithPermit selector.
        let (target, data) =
            service.register_with_permit_call("alice", Address::ZERO, deadline, permit);
        assert_eq!(target, config.gateway);
        assert_eq!(&data[..4], &IGridIdGateway::registerWithPermitCall::SELECTOR);
    }

    #[tokio::test]
    async fn sponsorship_policy() {
        let key = "0xde9be858da4a475276426320d5e9262ecfc3ba460bfac56360bfa6c4c28b4ee0";
        let gateway = address!("29a79095352a718B3D7Fe84E1F14E9F34A35598e");
        let service =
            NamesService::new(&crate::config::NamesConfig { gateway, sponsored: true }, key)
                .await
                .unwrap();

        let eoa = address!("70997970C51812dc3A010C7d01b50e0d17dc79C8");
        let deadline = U256::from(1_800_000_000u64);
        let permit = service.sign_permit(31337, "alice", eoa, deadline).await.unwrap();
        let (to, data) =
            service.register_with_permit_call("alice", Address::ZERO, deadline, permit);
        let claim = Call { to, value: U256::ZERO, data };
        let self_call = Call { to: eoa, value: U256::ZERO, data: Bytes::new() };
        let sentinel_self_call = Call { to: Address::ZERO, value: U256::ZERO, data: Bytes::new() };
        let other_call = Call { to: Address::random(), value: U256::ZERO, data: Bytes::new() };

        assert!(service.sponsors(eoa, std::slice::from_ref(&claim)));
        assert!(service.sponsors(eoa, &[self_call.clone(), claim.clone()]));
        assert!(service.sponsors(eoa, &[sentinel_self_call.clone(), claim.clone()]));
        assert!(!service.sponsors(eoa, &[self_call]));
        assert!(!service.sponsors(eoa, &[claim.clone(), other_call]));

        let forged = IGridIdGateway::registerWithPermitCall {
            name: "alice".into(),
            recovery: Address::ZERO,
            signer: Address::random(),
            deadline,
            permit: Bytes::new(),
        };
        let forged_call = Call { to, value: U256::ZERO, data: forged.abi_encode().into() };
        assert!(!service.sponsors(eoa, &[forged_call]));

        let mut wrong_selector = claim.data.to_vec();
        wrong_selector[0] ^= 0x01;
        let wrong_selector = Bytes::from(wrong_selector);
        assert!(IGridIdGateway::registerWithPermitCall::abi_decode(&wrong_selector).is_err());
        let wrong_selector_call = Call { to, value: U256::ZERO, data: wrong_selector };
        assert!(!service.sponsors(eoa, &[wrong_selector_call]));

        let value_self_call = Call { to: eoa, value: U256::from(1), data: Bytes::new() };
        assert!(!service.sponsors(eoa, &[claim.clone(), value_self_call]));

        let sentinel_value_self_call =
            Call { to: Address::ZERO, value: U256::from(1), data: Bytes::new() };
        assert!(!service.sponsors(eoa, &[claim.clone(), sentinel_value_self_call]));

        let unsponsored_service =
            NamesService::new(&crate::config::NamesConfig { gateway, sponsored: false }, key)
                .await
                .unwrap();
        let permit = unsponsored_service.sign_permit(31337, "alice", eoa, deadline).await.unwrap();
        let (to, data) =
            unsponsored_service.register_with_permit_call("alice", Address::ZERO, deadline, permit);
        let claim = Call { to, value: U256::ZERO, data };
        assert!(!unsponsored_service.sponsors(eoa, &[claim]));
    }
}
