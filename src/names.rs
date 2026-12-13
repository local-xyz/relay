//! Grid names: the relay as a trusted signer of a `GridIdGateway`.
//!
//! While the gateway is trusted-only, a name registers only with an EIP-712
//! `Permit` from a trusted signer. `wallet_prepareNameClaim` validates a name
//! and answers with a permit and the `registerWithPermit` call the account
//! includes in its own bundle (its first one, usually). With
//! `names.sponsored`, bundles that only redeem the relay's own permits are
//! quoted a zero fee.

use crate::{
    config::NamesConfig,
    signers::DynSigner,
    types::{Call, WHITELISTED_SELECTORS},
};
use alloy::{
    primitives::{Address, Bytes, ChainId, U256},
    sol,
    sol_types::{SolCall, SolStruct, eip712_domain},
};
use dashmap::DashMap;
use eyre::WrapErr;
use std::{collections::HashSet, sync::Mutex};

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

/// Upper bound for user-provided calls in a sponsored name-claim bundle.
const MAX_SPONSORED_CALLS: usize = 16;
/// Upper bound for aggregate user-provided calldata in a sponsored bundle.
const MAX_SPONSORED_CALLDATA_BYTES: usize = 8_192;
/// Fixed-window length for the per-address permit rate limit.
const PERMIT_RATE_WINDOW_SECS: u64 = 3_600;
/// Window length for the daily sponsorship budget.
const SPONSOR_BUDGET_WINDOW_SECS: u64 = 86_400;

/// Seconds since the Unix epoch.
pub fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Counters for permit issuance and sponsorship.
struct NamesMetrics {
    permits_issued: metrics::Counter,
    permits_refused: metrics::Counter,
    sponsored_bundles: metrics::Counter,
    sponsored_gas: metrics::Counter,
}

impl NamesMetrics {
    fn new() -> Self {
        Self {
            permits_issued: metrics::counter!("names.permits_issued"),
            permits_refused: metrics::counter!("names.permits_refused"),
            sponsored_bundles: metrics::counter!("names.sponsored_bundles"),
            sponsored_gas: metrics::counter!("names.sponsored_gas"),
        }
    }
}

impl std::fmt::Debug for NamesMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NamesMetrics")
    }
}

/// The relay's trusted-signer service for a `GridIdGateway`.
#[derive(Debug)]
pub struct NamesService {
    /// The gateway the signer is trusted by. The same address on every chain.
    pub gateway: Address,
    /// Whether registration bundles the relay permitted are quoted a zero fee.
    pub sponsored: bool,
    signer: DynSigner,
    /// Names the relay never issues permits for.
    reserved: HashSet<String>,
    /// Per-address hourly permit budget; `None` is unlimited.
    max_permits_per_hour: Option<u32>,
    /// `(window, permits issued in it)` per address.
    permit_windows: DashMap<Address, (u64, u32)>,
    /// Daily sponsorship budget; `None` is unlimited.
    max_sponsored_per_day: Option<u32>,
    /// `(day, bundles sponsored in it)`.
    sponsor_window: Mutex<(u64, u32)>,
    /// The gateway's registry per chain, cached after the first successful read.
    registries: DashMap<ChainId, Address>,
    metrics: NamesMetrics,
}

impl NamesService {
    /// Creates the service from config and the secret signer key (a raw key or a KMS ARN).
    pub async fn new(config: &NamesConfig, key: &str) -> eyre::Result<Self> {
        let signer = DynSigner::from_raw(key)
            .await
            .wrap_err("invalid RELAY_NAMES_KEY (expected a raw private key or KMS identifier)")?;
        let reserved: HashSet<String> = config.reserved.iter().cloned().collect();
        for entry in &reserved {
            if !is_valid_name(entry) {
                tracing::warn!(entry = %entry, "reserved name entry can never match valid names");
            }
        }
        Ok(Self {
            gateway: config.gateway,
            sponsored: config.sponsored,
            signer,
            reserved,
            max_permits_per_hour: config.max_permits_per_hour,
            permit_windows: DashMap::new(),
            max_sponsored_per_day: config.max_sponsored_per_day,
            sponsor_window: Mutex::new((0, 0)),
            registries: DashMap::new(),
            metrics: NamesMetrics::new(),
        })
    }

    /// The trusted signer's address, as `registerWithPermit`'s `signer` argument.
    pub fn signer_address(&self) -> Address {
        self.signer.address()
    }

    /// The gateway's `idRegistry()` on `chain_id`, cached after the first
    /// successful read. Failures (gateway undeployed, RPC down) are never
    /// cached, so a chain can gain names without a restart.
    pub async fn registry<P: alloy::providers::Provider>(
        &self,
        chain_id: ChainId,
        provider: &P,
    ) -> Result<Address, alloy::contract::Error> {
        if let Some(registry) = self.registries.get(&chain_id) {
            return Ok(*registry);
        }
        let registry = IGridIdGateway::new(self.gateway, provider).idRegistry().call().await?;
        self.registries.insert(chain_id, registry);
        Ok(registry)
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

    /// Whether the relay never issues a permit for `name`.
    pub fn is_reserved(&self, name: &str) -> bool {
        self.reserved.contains(name)
    }

    /// Counts a permit request from `address` at `now` (unix seconds) against
    /// its hourly budget; `false` refuses the request.
    pub fn check_permit_rate(&self, address: Address, now: u64) -> bool {
        let Some(limit) = self.max_permits_per_hour else { return true };
        let window = now / PERMIT_RATE_WINDOW_SECS;
        let mut entry = self.permit_windows.entry(address).or_insert((window, 0));
        if entry.0 != window {
            *entry = (window, 0);
        }
        if entry.1 >= limit {
            return false;
        }
        entry.1 += 1;
        true
    }

    /// Consumes one unit of the day's sponsorship budget at `now` (unix
    /// seconds); `false` means the budget is exhausted and the bundle is
    /// quoted normally.
    pub fn try_consume_sponsorship(&self, now: u64) -> bool {
        let Some(limit) = self.max_sponsored_per_day else { return true };
        let day = now / SPONSOR_BUDGET_WINDOW_SECS;
        let mut window = self.sponsor_window.lock().expect("sponsor window lock");
        if window.0 != day {
            *window = (day, 0);
        }
        if window.1 >= limit {
            return false;
        }
        window.1 += 1;
        true
    }

    /// Records an issued permit.
    pub fn record_permit_issued(&self) {
        self.metrics.permits_issued.increment(1);
    }

    /// Records a permit refused by policy (reserved, rate limited).
    pub fn record_permit_refused(&self) {
        self.metrics.permits_refused.increment(1);
    }

    /// Records a sponsored (zero-quoted) bundle and its intent gas.
    pub fn record_sponsored(&self, gas: u64) {
        self.metrics.sponsored_bundles.increment(1);
        self.metrics.sponsored_gas.increment(gas);
    }

    /// Whether the relay should sponsor this call bundle.
    ///
    /// Sponsorship applies only when every call is either:
    /// - a zero-value key-management self call (`to == eoa` or ERC-7821 sentinel `to ==
    ///   Address::ZERO`) with a selector in [`WHITELISTED_SELECTORS`], or
    /// - a zero-value `registerWithPermit` call to the configured gateway, where the decoded
    ///   `signer` equals this relay's trusted signer, `name` is valid, and `permit` is exactly 65
    ///   bytes.
    ///
    /// Additionally, sponsored bundles are capped at [`MAX_SPONSORED_CALLS`] calls and
    /// [`MAX_SPONSORED_CALLDATA_BYTES`] total calldata bytes. At least one matching
    /// `registerWithPermit` call must be present.
    pub fn sponsors(&self, eoa: Address, calls: &[Call]) -> bool {
        if !self.sponsored {
            return false;
        }
        if calls.len() > MAX_SPONSORED_CALLS {
            return false;
        }

        let signer = self.signer_address();
        let mut has_name_claim = false;
        let mut total_calldata_bytes = 0usize;

        for call in calls {
            let Some(next_total) = total_calldata_bytes.checked_add(call.data.len()) else {
                return false;
            };
            total_calldata_bytes = next_total;
            if total_calldata_bytes > MAX_SPONSORED_CALLDATA_BYTES {
                return false;
            }

            // Clause (a): permit key-management self-calls only.
            if call.value.is_zero() && (call.to == Address::ZERO || call.to == eoa) {
                if call.data.len() < 4 {
                    return false;
                }
                if !WHITELISTED_SELECTORS.iter().any(|selector| selector == &call.data[..4]) {
                    return false;
                }
                continue;
            }

            // Clause (b): permit redemption must target the configured gateway.
            if call.value.is_zero() && call.to == self.gateway {
                if call.data.len() < 4
                    || call.data[..4] != IGridIdGateway::registerWithPermitCall::SELECTOR
                {
                    return false;
                }

                let Ok(decoded) =
                    IGridIdGateway::registerWithPermitCall::abi_decode_validate(&call.data)
                else {
                    return false;
                };
                if decoded.abi_encode().as_slice() != call.data.as_ref() {
                    return false;
                }
                if decoded.signer != signer
                    || !is_valid_name(&decoded.name)
                    || decoded.permit.len() != 65
                {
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
        assert!(is_valid_name("a"), "one char is the minimum");
        assert!(is_valid_name("0"), "digits alone are fine");
        assert!(is_valid_name("alice-"), "a trailing dash is allowed");
        assert!(is_valid_name("sixteen-chars-ok"), "sixteen chars is the maximum");
        assert!(!is_valid_name("seventeen-chars-x"), "seventeen chars is over");
        assert!(!is_valid_name(""));
        assert!(!is_valid_name("-alice"));
        assert!(!is_valid_name("Alice"));
        assert!(!is_valid_name("al ice"));
        assert!(!is_valid_name("al.ice"));
        assert!(!is_valid_name("seventeen-chars-xx"));
    }

    #[test]
    fn register_with_permit_selector_is_pinned() {
        assert_eq!(
            IGridIdGateway::registerWithPermitCall::SELECTOR,
            alloy::primitives::hex!("b03b87ae"),
            "registerWithPermit selector drifted; the SDK and sponsorship policy pin 0xb03b87ae"
        );
    }

    #[tokio::test]
    async fn permit_recovers_to_signer_and_call_encodes() {
        // Anvil test account 18 — the dev stack's trusted signer. Public test key.
        let key = "0xde9be858da4a475276426320d5e9262ecfc3ba460bfac56360bfa6c4c28b4ee0";
        let config = crate::config::NamesConfig {
            sponsored: true,
            ..crate::config::NamesConfig::new(address!("29a79095352a718B3D7Fe84E1F14E9F34A35598e"))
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
    async fn registry_is_cached_per_chain() {
        let key = "0xde9be858da4a475276426320d5e9262ecfc3ba460bfac56360bfa6c4c28b4ee0";
        let gateway = address!("29a79095352a718B3D7Fe84E1F14E9F34A35598e");
        let service =
            NamesService::new(&crate::config::NamesConfig::new(gateway), key).await.unwrap();
        let registry = address!("c6b8FBf96cF7bbe45576417ec2163AceCfa88EcC");
        service.registries.insert(31337, registry);

        // A cache hit never calls the provider: an unroutable endpoint is fine.
        let provider = alloy::providers::ProviderBuilder::new()
            .connect_http("http://127.0.0.1:1".parse().unwrap());
        assert_eq!(service.registry(31337, &provider).await.unwrap(), registry);
    }

    #[tokio::test]
    async fn sponsorship_policy() {
        let key = "0xde9be858da4a475276426320d5e9262ecfc3ba460bfac56360bfa6c4c28b4ee0";
        let gateway = address!("29a79095352a718B3D7Fe84E1F14E9F34A35598e");
        let service = NamesService::new(
            &crate::config::NamesConfig {
                sponsored: true,
                ..crate::config::NamesConfig::new(gateway)
            },
            key,
        )
        .await
        .unwrap();

        let eoa = address!("70997970C51812dc3A010C7d01b50e0d17dc79C8");
        let deadline = U256::from(1_800_000_000u64);
        let permit = service.sign_permit(31337, "alice", eoa, deadline).await.unwrap();
        let (to, data) =
            service.register_with_permit_call("alice", Address::ZERO, deadline, permit);
        let claim = Call { to, value: U256::ZERO, data };
        let whitelisted_self_call = Call::upgrade_proxy_account(Address::random());
        let eoa_whitelisted_self_call = Call { to: eoa, ..whitelisted_self_call.clone() };
        let empty_self_call = Call { to: eoa, value: U256::ZERO, data: Bytes::new() };
        let unknown_selector = Bytes::from(vec![0xde, 0xad, 0xbe, 0xef]);
        let unknown_self_call = Call { to: eoa, value: U256::ZERO, data: unknown_selector.clone() };
        let unknown_sentinel_self_call =
            Call { to: Address::ZERO, value: U256::ZERO, data: unknown_selector };
        let other_call = Call { to: Address::random(), value: U256::ZERO, data: Bytes::new() };

        assert!(service.sponsors(eoa, std::slice::from_ref(&claim)));
        assert!(service.sponsors(eoa, &[whitelisted_self_call.clone(), claim.clone()]));
        assert!(service.sponsors(eoa, &[eoa_whitelisted_self_call, claim.clone()]));
        assert!(!service.sponsors(eoa, std::slice::from_ref(&whitelisted_self_call)));
        assert!(!service.sponsors(eoa, &[]));
        assert!(!service.sponsors(eoa, &[empty_self_call, claim.clone()]));
        assert!(!service.sponsors(eoa, &[unknown_self_call, claim.clone()]));
        assert!(!service.sponsors(eoa, &[unknown_sentinel_self_call, claim.clone()]));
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

        let mut trailing_junk = claim.data.to_vec();
        trailing_junk.extend_from_slice(&[0xaa]);
        let trailing_junk_call = Call { to, value: U256::ZERO, data: trailing_junk.into() };
        assert!(!service.sponsors(eoa, &[trailing_junk_call]));

        let decoded = IGridIdGateway::registerWithPermitCall::abi_decode(&claim.data).unwrap();
        let short_permit_call = Call {
            to,
            value: U256::ZERO,
            data: IGridIdGateway::registerWithPermitCall {
                permit: Bytes::from(vec![0u8; 64]),
                ..decoded.clone()
            }
            .abi_encode()
            .into(),
        };
        assert!(!service.sponsors(eoa, &[short_permit_call]));

        let invalid_name_call = Call {
            to,
            value: U256::ZERO,
            data: IGridIdGateway::registerWithPermitCall { name: "Alice".into(), ..decoded }
                .abi_encode()
                .into(),
        };
        assert!(!service.sponsors(eoa, &[invalid_name_call]));

        let mut too_many_calls = vec![whitelisted_self_call.clone(); 16];
        too_many_calls.push(claim.clone());
        assert!(!service.sponsors(eoa, &too_many_calls));

        let mut exact_call_count = vec![whitelisted_self_call.clone(); 15];
        exact_call_count.push(claim.clone());
        assert!(service.sponsors(eoa, &exact_call_count));

        let exact_data_budget = MAX_SPONSORED_CALLDATA_BYTES
            .checked_sub(claim.data.len())
            .expect("claim calldata should fit under sponsorship limit");
        assert!(exact_data_budget >= 4, "self-call selector must fit inside exact budget");
        let mut exact_sized_self_call_data = vec![0u8; exact_data_budget];
        exact_sized_self_call_data[..4].copy_from_slice(&whitelisted_self_call.data[..4]);
        let exact_sized_self_call = Call::self_call(exact_sized_self_call_data.into());
        assert!(service.sponsors(eoa, &[exact_sized_self_call, claim.clone()]));

        let mut oversized_self_call_data = vec![0u8; 8_193];
        oversized_self_call_data[..4].copy_from_slice(&whitelisted_self_call.data[..4]);
        let oversized_self_call = Call::self_call(oversized_self_call_data.into());
        assert!(!service.sponsors(eoa, &[oversized_self_call, claim.clone()]));

        let value_self_call = Call { to: eoa, value: U256::from(1), data: Bytes::new() };
        assert!(!service.sponsors(eoa, &[claim.clone(), value_self_call]));

        let sentinel_value_self_call =
            Call { to: Address::ZERO, value: U256::from(1), data: Bytes::new() };
        assert!(!service.sponsors(eoa, &[claim.clone(), sentinel_value_self_call]));

        let unsponsored_service = NamesService::new(
            &crate::config::NamesConfig {
                sponsored: false,
                ..crate::config::NamesConfig::new(gateway)
            },
            key,
        )
        .await
        .unwrap();
        let permit = unsponsored_service.sign_permit(31337, "alice", eoa, deadline).await.unwrap();
        let (to, data) =
            unsponsored_service.register_with_permit_call("alice", Address::ZERO, deadline, permit);
        let claim = Call { to, value: U256::ZERO, data };
        assert!(!unsponsored_service.sponsors(eoa, &[claim]));
    }

    #[tokio::test]
    async fn permit_rate_limiting_is_per_address_and_per_window() {
        let key = "0xde9be858da4a475276426320d5e9262ecfc3ba460bfac56360bfa6c4c28b4ee0";
        let gateway = address!("29a79095352a718B3D7Fe84E1F14E9F34A35598e");
        let config = crate::config::NamesConfig {
            max_permits_per_hour: Some(2),
            ..crate::config::NamesConfig::new(gateway)
        };
        let service = NamesService::new(&config, key).await.unwrap();
        let addr = address!("70997970C51812dc3A010C7d01b50e0d17dc79C8");
        let other = address!("3C44CdDdB6a900fa2b585dd299e03d12FA4293BC");
        let t0 = 1_800_000_000u64; // aligned: 1_800_000_000 / 3_600 = 500_000

        assert!(service.check_permit_rate(addr, t0));
        assert!(service.check_permit_rate(addr, t0 + 1));
        assert!(!service.check_permit_rate(addr, t0 + 2), "third permit in the hour is refused");
        assert!(service.check_permit_rate(other, t0 + 2), "another address is unaffected");
        assert!(service.check_permit_rate(addr, t0 + 3_600), "the next window resets the budget");

        // No limit configured: always allowed.
        let unlimited =
            NamesService::new(&crate::config::NamesConfig::new(gateway), key).await.unwrap();
        for i in 0..100 {
            assert!(unlimited.check_permit_rate(addr, t0 + i));
        }
    }

    #[tokio::test]
    async fn sponsorship_budget_is_daily() {
        let key = "0xde9be858da4a475276426320d5e9262ecfc3ba460bfac56360bfa6c4c28b4ee0";
        let gateway = address!("29a79095352a718B3D7Fe84E1F14E9F34A35598e");
        let config = crate::config::NamesConfig {
            sponsored: true,
            max_sponsored_per_day: Some(2),
            ..crate::config::NamesConfig::new(gateway)
        };
        let service = NamesService::new(&config, key).await.unwrap();
        let t0 = 1_800_000_000u64;

        assert!(service.try_consume_sponsorship(t0));
        assert!(service.try_consume_sponsorship(t0 + 1));
        assert!(!service.try_consume_sponsorship(t0 + 2), "daily budget exhausted");
        assert!(service.try_consume_sponsorship(t0 + 86_400), "the next day resets the budget");

        let unlimited = NamesService::new(
            &crate::config::NamesConfig {
                sponsored: true,
                ..crate::config::NamesConfig::new(gateway)
            },
            key,
        )
        .await
        .unwrap();
        for i in 0..100 {
            assert!(unlimited.try_consume_sponsorship(t0 + i));
        }
    }

    #[tokio::test]
    async fn reserved_names_are_recognized() {
        let key = "0xde9be858da4a475276426320d5e9262ecfc3ba460bfac56360bfa6c4c28b4ee0";
        let gateway = address!("29a79095352a718B3D7Fe84E1F14E9F34A35598e");
        let config = crate::config::NamesConfig {
            reserved: ["admin".to_string()].into_iter().collect(),
            ..crate::config::NamesConfig::new(gateway)
        };
        let service = NamesService::new(&config, key).await.unwrap();
        assert!(service.is_reserved("admin"));
        assert!(!service.is_reserved("alice"));
    }

    #[tokio::test]
    async fn invalid_reserved_entries_do_not_match_valid_names() {
        let key = "0xde9be858da4a475276426320d5e9262ecfc3ba460bfac56360bfa6c4c28b4ee0";
        let gateway = address!("29a79095352a718B3D7Fe84E1F14E9F34A35598e");
        let config = crate::config::NamesConfig {
            reserved: ["Admin".to_string()].into_iter().collect(),
            ..crate::config::NamesConfig::new(gateway)
        };
        let service = NamesService::new(&config, key).await.unwrap();
        assert!(!service.is_reserved("admin"));
        assert!(service.is_reserved("Admin"));
    }

    #[tokio::test]
    async fn invalid_key_error_names_the_env_var() {
        let gateway = address!("29a79095352a718B3D7Fe84E1F14E9F34A35598e");
        let err = NamesService::new(&crate::config::NamesConfig::new(gateway), "not-a-key")
            .await
            .expect_err("a garbage key must not construct a service");
        assert!(format!("{err:#}").contains("RELAY_NAMES_KEY"), "got: {err:#}");
    }
}
