use crate::e2e::{
    AuthKind, await_calls_status,
    environment::{Environment, mint_erc20s},
    eoa::MockAccount,
};
use alloy::{
    primitives::{Address, B256, U64},
    providers::Provider,
    sol_types::SolCall,
};
use relay::{
    names::{IGridIdGateway, IGridIdRegistry},
    rpc::RelayApiClient,
    signers::{DynSigner, Eip712PayLoadSigner},
    types::{
        Call, IERC20, KeyType, KeyWith712Signer,
        rpc::{
            Meta, PrepareCallsCapabilities, PrepareCallsParameters, PrepareNameClaimParameters,
            PrepareUpgradeAccountParameters, SendPreparedCallsParameters,
            UpgradeAccountCapabilities, UpgradeAccountParameters, UpgradeAccountSignatures,
        },
    },
};

#[tokio::test(flavor = "multi_thread")]
async fn names_capability_permit_and_sponsored_claim() -> eyre::Result<()> {
    let env = Environment::setup().await?;

    let capabilities =
        env.relay_endpoint.get_capabilities(Some(vec![U64::from(env.chain_id())])).await?;
    let names = capabilities
        .chain(env.chain_id())
        .names
        .clone()
        .expect("names capability should be advertised");
    assert!(names.sponsored, "names capability should advertise sponsorship");
    assert!(names.trusted_only, "the test gateway is trusted-only");

    let account_signer = DynSigner::from_signing_key(&B256::random().to_string()).await?;
    let account_key = KeyWith712Signer::mock_admin_with_key(KeyType::Secp256k1, B256::random())?
        .expect("mock admin key should exist");

    // Prepare and store the account's delegated bootstrap data without funding this account.
    let upgrade_response = env
        .relay_endpoint
        .prepare_upgrade_account(PrepareUpgradeAccountParameters {
            address: account_signer.address(),
            delegation: env.delegation,
            chain_id: None,
            capabilities: UpgradeAccountCapabilities {
                authorize_keys: vec![account_key.to_authorized()],
            },
        })
        .await?;

    let exec_sig = account_signer.sign_hash(&upgrade_response.digests.exec).await?;
    let nonce = env.provider().get_transaction_count(account_signer.address()).await?;
    let auth = AuthKind::modified_signer(account_signer.clone()).sign(&env, nonce).await?;

    env.relay_endpoint
        .upgrade_account(UpgradeAccountParameters {
            context: upgrade_response.context,
            signatures: UpgradeAccountSignatures { auth: auth.signature()?, exec: exec_sig },
        })
        .await?;

    let claim = env
        .relay_endpoint
        .prepare_name_claim(PrepareNameClaimParameters {
            address: account_signer.address(),
            chain_id: env.chain_id(),
            name: "alice".to_string(),
            recovery: None,
        })
        .await?;
    assert_eq!(claim.call.to, names.gateway);
    assert!(claim.sponsored, "claim should be marked sponsored");
    assert!(claim.call.data.len() >= 4);
    assert_eq!(&claim.call.data[..4], &IGridIdGateway::registerWithPermitCall::SELECTOR);

    let native_balance = env.provider().get_balance(account_signer.address()).await?;
    assert!(native_balance.is_zero(), "fresh account should start with zero native balance");
    let fee_token_balance = IERC20::new(env.fee_token, env.provider())
        .balanceOf(account_signer.address())
        .call()
        .await?;
    assert!(fee_token_balance.is_zero(), "fresh account should start with zero fee-token balance");

    let claim_call =
        Call { to: claim.call.to, data: claim.call.data.clone(), value: claim.call.value };
    let response = env
        .relay_endpoint
        .prepare_calls(PrepareCallsParameters {
            from: Some(account_signer.address()),
            calls: vec![claim_call],
            chain_id: env.chain_id(),
            capabilities: PrepareCallsCapabilities {
                authorize_keys: vec![],
                revoke_keys: vec![],
                meta: Meta { fee_payer: None, fee_token: Some(env.fee_token), nonce: None },
                pre_calls: vec![],
                pre_call: false,
                required_funds: vec![],
            },
            state_overrides: Default::default(),
            balance_overrides: Default::default(),
            key: Some(account_key.to_call_key()),
        })
        .await?;

    let quote = &response.context.quote().as_ref().expect("quote should be present").ty().quotes[0];
    assert_eq!(quote.intent.payer(), Address::ZERO);
    assert!(
        quote.intent.total_payment_max_amount().is_zero(),
        "sponsored quote should have zero max payment"
    );
    assert!(quote.fee_token_deficit.is_zero(), "sponsored quote should have zero fee deficit");
    assert_eq!(
        quote.intent.encoded_pre_calls().len(),
        1,
        "first bundle should include the delegation precall"
    );

    let fee_payer = MockAccount::new(&env).await?;
    mint_erc20s(&[env.fee_token], &[fee_payer.address], env.provider()).await?;
    let fee_payer_response = env
        .relay_endpoint
        .prepare_calls(PrepareCallsParameters {
            from: Some(account_signer.address()),
            calls: vec![Call {
                to: claim.call.to,
                data: claim.call.data.clone(),
                value: claim.call.value,
            }],
            chain_id: env.chain_id(),
            capabilities: PrepareCallsCapabilities {
                authorize_keys: vec![],
                revoke_keys: vec![],
                meta: Meta {
                    fee_payer: Some(fee_payer.address),
                    fee_token: Some(env.fee_token),
                    nonce: None,
                },
                pre_calls: vec![],
                pre_call: false,
                required_funds: vec![],
            },
            state_overrides: Default::default(),
            balance_overrides: Default::default(),
            key: Some(account_key.to_call_key()),
        })
        .await?;

    let fee_payer_quote = &fee_payer_response
        .context
        .quote()
        .as_ref()
        .expect("fee payer quote should be present")
        .ty()
        .quotes[0];
    assert_eq!(fee_payer_quote.intent.payer(), fee_payer.address);
    assert!(
        !fee_payer_quote.intent.total_payment_max_amount().is_zero(),
        "explicit fee payer should keep non-zero max payment"
    );

    let bundle_id = env
        .relay_endpoint
        .send_prepared_calls(SendPreparedCallsParameters {
            capabilities: Default::default(),
            context: response.context,
            key: Some(account_key.to_call_key()),
            signature: account_key.sign_payload_hash(response.digest).await?,
        })
        .await?
        .id;
    let status = await_calls_status(&env, bundle_id).await?;
    assert!(
        status.status.is_confirmed(),
        "bundle should execute successfully: {:?}",
        status.status
    );

    let registry = IGridIdRegistry::new(names.registry, env.provider());
    assert_eq!(registry.nameOf(account_signer.address()).call().await?, "alice");

    let duplicate_claim_err = env
        .relay_endpoint
        .prepare_name_claim(PrepareNameClaimParameters {
            address: Address::random(),
            chain_id: env.chain_id(),
            name: "alice".to_string(),
            recovery: None,
        })
        .await
        .expect_err("duplicate name claim should fail");
    assert!(
        duplicate_claim_err.to_string().contains("taken"),
        "unexpected duplicate-claim error: {duplicate_claim_err}"
    );

    // Pin check order: name availability is checked before owner name presence.
    let own_duplicate_claim_err = env
        .relay_endpoint
        .prepare_name_claim(PrepareNameClaimParameters {
            address: account_signer.address(),
            chain_id: env.chain_id(),
            name: "alice".to_string(),
            recovery: None,
        })
        .await
        .expect_err("the registered account re-claiming the same name should fail as taken");
    let own_duplicate_claim_err_text = own_duplicate_claim_err.to_string();
    let own_duplicate_claim_err_text_lc = own_duplicate_claim_err_text.to_lowercase();
    assert!(
        own_duplicate_claim_err_text_lc.contains("taken"),
        "unexpected own-duplicate error: {own_duplicate_claim_err}"
    );
    assert!(
        !own_duplicate_claim_err_text_lc.contains("already has a name"),
        "own-duplicate should fail as taken, not has-name: {own_duplicate_claim_err}"
    );

    // One name per address: the registered account is never permitted a second.
    let has_name_err = env
        .relay_endpoint
        .prepare_name_claim(PrepareNameClaimParameters {
            address: account_signer.address(),
            chain_id: env.chain_id(),
            name: "alice2".to_string(),
            recovery: None,
        })
        .await
        .expect_err("an address with a name should not be permitted another");
    assert!(
        has_name_err.to_string().contains("already has a name"),
        "unexpected has-name error: {has_name_err}"
    );

    // Reserved names are refused ("admin" is reserved in the test environment).
    let reserved_err = env
        .relay_endpoint
        .prepare_name_claim(PrepareNameClaimParameters {
            address: Address::random(),
            chain_id: env.chain_id(),
            name: "admin".to_string(),
            recovery: None,
        })
        .await
        .expect_err("reserved names should be refused");
    assert!(
        reserved_err.to_string().contains("reserved"),
        "unexpected reserved-name error: {reserved_err}"
    );

    Ok(())
}
