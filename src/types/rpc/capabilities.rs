use crate::{
    config::QuoteConfig,
    types::{
        AssetDescriptor, AssetUid, VersionedContracts,
        rpc::{EMAIL_READ_VERIFIER, PermissionType},
    },
};
use alloy::primitives::{Address, ChainId, U256, map::HashMap};
use serde::{Deserialize, Serialize};

/// The Relay capabilities.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayCapabilities(
    #[serde(with = "alloy::serde::quantity::hashmap")] pub HashMap<ChainId, ChainCapabilities>,
);

impl RelayCapabilities {
    /// Returns a reference to a specific chain capabilities.
    ///
    /// # Panics
    /// It will panic if chain does not exist.
    pub fn chain(&self, chain_id: ChainId) -> &ChainCapabilities {
        self.0.get(&chain_id).as_ref().unwrap()
    }
}

/// Chain capabilities.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainCapabilities {
    /// The contracts of the relay.
    pub contracts: VersionedContracts,
    /// The fee configuration of the chain.
    pub fees: ChainFees,
    /// The key permission system supported on the chain.
    pub permissions: ChainPermissions,
    /// Email read authorization supported by this relay.
    pub email: EmailCapabilities,
    /// Grid names support. Absent: the relay serves no names on this chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub names: Option<NamesCapabilities>,
}

/// Email read authorization advertised for a chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmailCapabilities {
    /// Grant a session key a `sign` permission for this verifier to read email.
    pub read_verifier: Address,
}

impl Default for EmailCapabilities {
    fn default() -> Self {
        Self { read_verifier: EMAIL_READ_VERIFIER }
    }
}

/// Grid names support advertised for a chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NamesCapabilities {
    /// The `GridIdGateway` the relay is a trusted signer of.
    pub gateway: Address,
    /// The `GridIdRegistry` the gateway creates names in.
    pub registry: Address,
    /// Whether the relay attempts to sponsor registration bundles it permitted.
    ///
    /// Sponsorship is best-effort and may be unavailable once the optional
    /// daily sponsorship budget is exhausted.
    pub sponsored: bool,
    /// Whether the gateway only accepts trusted-signer permits. `false`:
    /// registration is open and accounts call `register(name, recovery)`
    /// directly, no permit needed.
    pub trusted_only: bool,
}

/// Key permission capabilities of a chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainPermissions {
    /// The permission types accepted in `authorizeKeys` and reported by `wallet_getKeys`.
    ///
    /// Clients should feature-detect against this list instead of assuming a permission type is
    /// supported; an unknown type is rejected by `wallet_prepareCalls`.
    pub types: Vec<PermissionType>,
}

impl ChainPermissions {
    /// Permissions supported by the current account implementation.
    pub fn current() -> Self {
        Self { types: PermissionType::all() }
    }
}

/// Chain fee settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainFees {
    /// The fee recipient address.
    pub recipient: Address,
    /// Quote related configuration.
    pub quote_config: QuoteConfig,
    /// Tokens the fees can be paid in.
    pub tokens: Vec<ChainFeeToken>,
}

/// A wrapper around [`AssetUid`] and [`AssetDescriptor`] for [`ChainFees`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainFeeToken {
    /// The asset unique ID.
    pub uid: AssetUid,
    /// The asset.
    #[serde(flatten)]
    pub asset: AssetDescriptor,
    /// The symbol of the asset if we could resolve it, otherwise `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    /// Rate of 1 whole token against the native chain token, expressed in the native token's
    /// smallest indivisible unit.
    ///
    /// # Examples
    /// - USDC decimals: 6
    /// - ETH decimals: 18
    ///
    /// 1. **USDC on Ethereum**
    ///    - 1 USDC = 0.000628 ETH ⇒   `native_rate = 0.000628 * 10^18 = 628_000_000_000_000 Wei`
    /// 2. **Stablecoin chain where USDC _is_ the native token**
    ///    - 1 USDC = 1 USDC ⇒   `native_rate = 1 * 10^6 = 1_000_000`
    #[serde(alias = "native_rate")]
    pub native_rate: Option<U256>,
}

impl ChainFeeToken {
    /// Create a new `ChainFeeToken`.
    pub fn new(
        uid: AssetUid,
        asset: AssetDescriptor,
        symbol: Option<String>,
        native_rate: Option<U256>,
    ) -> Self {
        Self { uid, asset, symbol, native_rate }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::VersionedContract;
    use alloy::primitives::address;

    #[test]
    fn names_capabilities_serde_roundtrip_and_absence() {
        let names = NamesCapabilities {
            gateway: address!("29a79095352a718B3D7Fe84E1F14E9F34A35598e"),
            registry: address!("c6B8FBF96CF7bbE45576417EC2163AcecFA88ECC"),
            sponsored: true,
            trusted_only: true,
        };
        let json = serde_json::to_string(&names).unwrap();
        assert_eq!(
            json,
            r#"{"gateway":"0x29a79095352a718b3d7fe84e1f14e9f34a35598e","registry":"0xc6b8fbf96cf7bbe45576417ec2163acecfa88ecc","sponsored":true,"trustedOnly":true}"#
        );
        let back: NamesCapabilities = serde_json::from_str(&json).unwrap();
        assert_eq!(back, names);

        // `names` is entirely absent (not null) from a chain's capabilities when not configured.
        let contract = |a: u8| VersionedContract::no_version(Address::from([a; 20]));
        let mut chain = ChainCapabilities {
            contracts: VersionedContracts {
                orchestrator: contract(1),
                delegation_implementation: contract(2),
                legacy_orchestrators: vec![],
                legacy_delegations: vec![],
                delegation_proxy: contract(3),
                simulator: contract(4),
                funder: contract(5),
                escrow: contract(6),
            },
            fees: ChainFees {
                recipient: Address::ZERO,
                quote_config: QuoteConfig::default(),
                tokens: vec![],
            },
            permissions: ChainPermissions::current(),
            email: Default::default(),
            names: None,
        };
        let value = serde_json::to_value(&chain).unwrap();
        assert!(!value.as_object().unwrap().contains_key("names"));
        assert_eq!(serde_json::from_value::<ChainCapabilities>(value).unwrap().names, None);

        chain.names = Some(names.clone());
        let value = serde_json::to_value(&chain).unwrap();
        assert_eq!(
            value["names"],
            serde_json::json!({
                "gateway": "0x29a79095352a718b3d7fe84e1f14e9f34a35598e",
                "registry": "0xc6b8fbf96cf7bbe45576417ec2163acecfa88ecc",
                "sponsored": true,
                "trustedOnly": true,
            })
        );
        assert_eq!(serde_json::from_value::<ChainCapabilities>(value).unwrap().names, Some(names));
    }

    #[test]
    fn chain_fee_token_serde_roundtrip() {
        let json = r#"{
            "uid": "usdc",
            "address": "0x0101010101010101010101010101010101010101",
            "decimals": 6,
            "feeToken": true,
            "symbol": "USDC",
            "nativeRate": "0x23b4a5a70d000"
        }"#;

        let token: ChainFeeToken = serde_json::from_str(json).unwrap();
        assert_eq!(token.uid.as_str(), "usdc");
        assert_eq!(token.asset.address, Address::from([1; 20]));
        assert_eq!(token.asset.decimals, 6);
        assert!(token.asset.fee_token);
        assert_eq!(token.symbol, Some("USDC".to_string()));
        assert_eq!(token.native_rate, Some(U256::from(628140484382720u64)));

        // Roundtrip
        let serialized = serde_json::to_string(&token).unwrap();
        let deserialized: ChainFeeToken = serde_json::from_str(&serialized).unwrap();
        assert_eq!(token.uid.as_str(), deserialized.uid.as_str());
        assert_eq!(token.native_rate, deserialized.native_rate);
    }
}
