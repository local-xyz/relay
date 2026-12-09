//! Authenticated email reads through the public JSON-RPC boundary.
use crate::e2e::{
    AuthKind, ExpectedOutcome, TxContext,
    cases::{upgrade_account_eagerly, upgrade_account_lazily},
    environment::Environment,
};
use alloy::{
    primitives::{Address, B256, Bytes, U256, keccak256},
    providers::{Provider, ext::AnvilApi},
    signers::k256::sha2::{Digest, Sha256},
    sol_types::SolValue,
};
use jsonrpsee::{core::client::ClientT, rpc_params};
use relay::{
    rpc::RelayApiClient,
    signers::{DynSigner, Eip712PayLoadSigner},
    storage::StorageApi,
    types::{
        Account, Call, CallPermission, KeyType, KeyWith712Signer, SignedCalls,
        rpc::{
            Permission, PrepareUpgradeAccountParameters, SignPermission,
            UpgradeAccountCapabilities, UpgradeAccountParameters, UpgradeAccountSignatures,
        },
    },
};
use serde_json::{Value, json};

fn request(address: Address, chain_id: u64, expires_at: u64) -> Value {
    json!({"address": address, "chainId": format!("0x{chain_id:x}"), "expiresAt": expires_at, "signature": "0x"})
}

async fn sign(
    env: &Environment,
    key: &KeyWith712Signer,
    mut request: Value,
) -> eyre::Result<Value> {
    let address: Address = serde_json::from_value(request["address"].clone())?;
    let chain_id =
        u64::from_str_radix(request["chainId"].as_str().unwrap().trim_start_matches("0x"), 16)?;
    let digest = keccak256(
        (
            keccak256("account_getEmail"),
            address,
            U256::from(chain_id),
            request["expiresAt"].as_u64().unwrap(),
        )
            .abi_encode(),
    );
    let account = Account::new(address, env.provider());
    request["signature"] =
        serde_json::to_value(key.sign_payload_hash(account.digest_erc1271(digest)).await?)?;
    Ok(request)
}

async fn lookup(env: &Environment, request: Value) -> Result<Value, jsonrpsee::core::ClientError> {
    env.relay_endpoint.request("account_getEmail", rpc_params![request]).await
}

#[tokio::test(flavor = "multi_thread")]
async fn email_lookup_authenticates_and_reports_verification() -> eyre::Result<()> {
    let env = Environment::setup().await?;
    let key = KeyWith712Signer::random_admin(KeyType::Secp256k1)?.unwrap();
    upgrade_account_lazily(&env, &[key.to_authorized()], AuthKind::Auth).await?;
    let expires = chrono::Utc::now().timestamp() as u64 + 120;
    let signed = sign(&env, &key, request(env.eoa.address(), env.chain_id(), expires)).await?;
    assert_eq!(lookup(&env, signed.clone()).await?, Value::Null);

    env.relay_handle
        .storage
        .add_unverified_email(env.eoa.address(), "owner@example.com", "token")
        .await?;
    assert_eq!(
        lookup(&env, signed.clone()).await?,
        json!({"email":"owner@example.com", "verified":false, "verifiedAt":null})
    );
    env.relay_handle.storage.verify_email(env.eoa.address(), "owner@example.com", "token").await?;
    let verified = lookup(&env, signed.clone()).await?;
    assert_eq!(verified["email"], "owner@example.com");
    assert_eq!(verified["verified"], true);
    assert!(verified["verifiedAt"].as_u64().unwrap() > 0);
    assert_eq!(verified.as_object().unwrap().len(), 3);

    env.relay_handle
        .storage
        .add_unverified_email(env.eoa.address(), "pending@example.com", "next")
        .await?;
    assert_eq!(lookup(&env, signed.clone()).await?, verified);
    upgrade_account_eagerly(&env, &[key.to_authorized()], &key, AuthKind::Auth).await?;
    assert_eq!(lookup(&env, signed.clone()).await?, verified);

    let stranger = KeyWith712Signer::random_admin(KeyType::Secp256k1)?.unwrap();
    let wrong_key =
        sign(&env, &stranger, request(env.eoa.address(), env.chain_id(), expires)).await?;
    assert!(lookup(&env, wrong_key).await.is_err());
    let mut tampered = signed.clone();
    tampered["expiresAt"] = json!(expires + 1);
    assert!(lookup(&env, tampered).await.is_err());
    let mut tampered = signed.clone();
    tampered["address"] = json!(Address::random());
    assert!(lookup(&env, tampered).await.is_err());
    let mut tampered = signed.clone();
    tampered["chainId"] = json!("0xffffffffffffffff");
    assert!(lookup(&env, tampered).await.is_err());
    let mut unsigned = signed;
    unsigned["signature"] = json!(Bytes::new());
    assert!(lookup(&env, unsigned).await.is_err());
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn email_lookup_rejects_expired_and_unbounded_requests() -> eyre::Result<()> {
    let env = Environment::setup().await?;
    let key = KeyWith712Signer::random_admin(KeyType::Secp256k1)?.unwrap();
    upgrade_account_lazily(&env, &[key.to_authorized()], AuthKind::Auth).await?;
    let now = chrono::Utc::now().timestamp() as u64;
    for expires in [0, now - 1, now, now + 3600, u64::MAX] {
        let signed = sign(&env, &key, request(env.eoa.address(), env.chain_id(), expires)).await?;
        let error = lookup(&env, signed).await.unwrap_err();
        match error {
            jsonrpsee::core::ClientError::Call(error) => {
                assert_eq!(error.code(), -32602);
                assert!(error.message().contains("expiry"));
            }
            error => panic!("unexpected error: {error}"),
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn email_lookup_supports_passkey_admins() -> eyre::Result<()> {
    for kind in [KeyType::P256, KeyType::WebAuthnP256] {
        let env = Environment::setup().await?;
        let key = KeyWith712Signer::random_admin(kind)?.unwrap();
        upgrade_account_lazily(&env, &[key.to_authorized()], AuthKind::Auth).await?;
        let signed = sign(
            &env,
            &key,
            request(env.eoa.address(), env.chain_id(), chrono::Utc::now().timestamp() as u64 + 120),
        )
        .await?;
        assert_eq!(lookup(&env, signed).await?, Value::Null);
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn email_lookup_rejects_session_and_revoked_admin_keys() -> eyre::Result<()> {
    let env = Environment::setup().await?;
    let admin = KeyWith712Signer::random_admin(KeyType::Secp256k1)?.unwrap();
    let backup = KeyWith712Signer::random_admin(KeyType::Secp256k1)?.unwrap();
    let session = KeyWith712Signer::random_session(KeyType::Secp256k1)?.unwrap();
    upgrade_account_lazily(
        &env,
        &[admin.to_authorized(), backup.to_authorized(), session.to_authorized()],
        AuthKind::Auth,
    )
    .await?;
    env.relay_handle
        .storage
        .add_unverified_email(env.eoa.address(), "private@example.com", "token")
        .await?;
    let params =
        request(env.eoa.address(), env.chain_id(), chrono::Utc::now().timestamp() as u64 + 120);
    assert!(lookup(&env, sign(&env, &session, params.clone()).await?).await.is_err());
    upgrade_account_eagerly(
        &env,
        &[admin.to_authorized(), backup.to_authorized(), session.to_authorized()],
        &admin,
        AuthKind::Auth,
    )
    .await?;
    assert!(lookup(&env, sign(&env, &session, params.clone()).await?).await.is_err());
    let signed = sign(&env, &admin, params).await?;
    assert_eq!(lookup(&env, signed.clone()).await?["email"], "private@example.com");
    crate::e2e::TxContext {
        revoke_keys: vec![&admin],
        key: Some(&backup),
        expected: crate::e2e::ExpectedOutcome::Pass,
        ..Default::default()
    }
    .process(1, &env)
    .await?;
    assert!(lookup(&env, signed).await.is_err());
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn email_lookup_binds_supported_chain_and_method() -> eyre::Result<()> {
    let mut env = Environment::setup_multi_chain(2).await?;
    let key = KeyWith712Signer::random_admin(KeyType::Secp256k1)?.unwrap();
    upgrade_account_lazily(&env, &[key.to_authorized()], AuthKind::Auth).await?;
    let params =
        request(env.eoa.address(), env.chain_id(), chrono::Utc::now().timestamp() as u64 + 120);
    let signed = sign(&env, &key, params.clone()).await?;
    assert_eq!(lookup(&env, signed.clone()).await?, Value::Null);
    let mut tampered = signed;
    tampered["chainId"] = json!(format!("0x{:x}", env.chain_id_for(1)));
    assert!(lookup(&env, tampered).await.is_err());
    // Prove the same admin really is authorized on the second configured chain.
    let mut second = params.clone();
    second["chainId"] = json!(format!("0x{:x}", env.chain_id_for(1)));
    assert_eq!(lookup(&env, sign(&env, &key, second).await?).await?, Value::Null);
    // The same admin is authorized for another real account on this relay.
    let original = sign(&env, &key, params.clone()).await?;
    env.eoa = relay::signers::DynSigner::from_signing_key(&B256::random().to_string()).await?;
    upgrade_account_lazily(&env, &[key.to_authorized()], AuthKind::Auth).await?;
    let mut other = original;
    other["address"] = json!(env.eoa.address());
    assert!(lookup(&env, other.clone()).await.is_err());
    assert_eq!(lookup(&env, sign(&env, &key, other).await?).await?, Value::Null);
    let mut wrong_method =
        request(env.eoa.address(), env.chain_id(), params["expiresAt"].as_u64().unwrap());
    let digest = keccak256(
        (
            keccak256("account_setEmail"),
            env.eoa.address(),
            U256::from(env.chain_id()),
            wrong_method["expiresAt"].as_u64().unwrap(),
        )
            .abi_encode(),
    );
    wrong_method["signature"] = serde_json::to_value(
        key.sign_payload_hash(
            Account::new(env.eoa.address(), env.provider()).digest_erc1271(digest),
        )
        .await?,
    )?;
    assert!(lookup(&env, wrong_method).await.is_err());
    Ok(())
}

// Derived independently from the public permission namespace.
fn email_verifier() -> Address {
    Address::from_slice(&keccak256("grid.relay.account_getEmail.v1")[12..])
}

async fn sign_session(env: &Environment, key: &KeyWith712Signer) -> eyre::Result<Value> {
    let mut signed = sign(
        env,
        key,
        request(env.eoa.address(), env.chain_id(), chrono::Utc::now().timestamp() as u64 + 120),
    )
    .await?;
    signed["keyHash"] = json!(key.key_hash());
    Ok(signed)
}

#[tokio::test(flavor = "multi_thread")]
async fn email_lookup_accepts_explicit_session_permission() -> eyre::Result<()> {
    let env = Environment::setup().await?;
    let admin = KeyWith712Signer::random_admin(KeyType::Secp256k1)?.unwrap();
    let session = KeyWith712Signer::random_session(KeyType::P256)?
        .unwrap()
        .with_permissions(vec![Permission::Sign(SignPermission { verifier: email_verifier() })]);
    let keys = [admin.to_authorized(), session.to_authorized()];
    upgrade_account_lazily(&env, &keys, AuthKind::Auth).await?;
    env.relay_handle
        .storage
        .add_unverified_email(env.eoa.address(), "session@example.com", "token")
        .await?;
    let signed = sign_session(&env, &session).await?;
    assert_eq!(
        lookup(&env, signed.clone()).await?,
        json!({"email":"session@example.com", "verified":false, "verifiedAt":null})
    );
    env.relay_handle
        .storage
        .verify_email(env.eoa.address(), "session@example.com", "token")
        .await?;
    assert_eq!(lookup(&env, signed.clone()).await?["verified"], true);
    upgrade_account_eagerly(&env, &keys, &admin, AuthKind::Auth).await?;
    assert_eq!(lookup(&env, signed.clone()).await?["email"], "session@example.com");
    let caps: Value = env.relay_endpoint.request("wallet_getCapabilities", rpc_params![]).await?;
    assert_eq!(
        caps[format!("0x{:x}", env.chain_id())]["email"]["readVerifier"],
        json!(email_verifier())
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn email_lookup_isolates_session_permissions_and_signatures() -> eyre::Result<()> {
    let env = Environment::setup().await?;
    let admin = KeyWith712Signer::random_admin(KeyType::Secp256k1)?.unwrap();
    let allowed = KeyWith712Signer::random_session(KeyType::Secp256k1)?
        .unwrap()
        .with_permissions(vec![Permission::Sign(SignPermission { verifier: email_verifier() })]);
    let plain = KeyWith712Signer::random_session(KeyType::Secp256k1)?.unwrap();
    let other = KeyWith712Signer::random_session(KeyType::Secp256k1)?
        .unwrap()
        .with_permissions(vec![Permission::Sign(SignPermission { verifier: Address::random() })]);
    let trade =
        KeyWith712Signer::random_session(KeyType::Secp256k1)?.unwrap().with_permissions(vec![
            Permission::Call(CallPermission { to: env.erc20, selector: Default::default() }),
        ]);
    let keys = [
        admin.to_authorized(),
        allowed.to_authorized(),
        plain.to_authorized(),
        other.to_authorized(),
        trade.to_authorized(),
    ];
    upgrade_account_lazily(&env, &keys, AuthKind::Auth).await?;
    for deployed in [false, true] {
        if deployed {
            upgrade_account_eagerly(&env, &keys, &admin, AuthKind::Auth).await?;
        }
        assert_eq!(lookup(&env, sign_session(&env, &allowed).await?).await?, Value::Null);
        for key in [&plain, &other, &trade] {
            let mut signed = sign_session(&env, key).await?;
            assert!(lookup(&env, signed.clone()).await.is_err());
            signed["keyHash"] = json!(allowed.key_hash());
            assert!(lookup(&env, signed).await.is_err());
        }
        let signed = sign_session(&env, &allowed).await?;
        for (field, value) in [
            ("expiresAt", json!(signed["expiresAt"].as_u64().unwrap() + 1)),
            ("signature", json!("0x")),
            ("prehash", json!(true)),
        ] {
            let mut tampered = signed.clone();
            tampered[field] = value;
            assert!(lookup(&env, tampered).await.is_err());
        }
        // The general-purpose signature verifier stays admin-only.
        let digest = B256::random();
        let signature = allowed
            .sign_payload_hash(
                Account::new(env.eoa.address(), env.provider()).digest_erc1271(digest),
            )
            .await?;
        let result: Value = env.relay_endpoint.request("wallet_verifySignature", rpc_params![json!({"address": env.eoa.address(), "chainId": format!("0x{:x}",env.chain_id()), "digest":digest, "signature": signature})]).await?;
        assert_eq!(result["valid"], false);
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn email_lookup_enforces_checker_and_key_revocation() -> eyre::Result<()> {
    let env = Environment::setup().await?;
    let admin = KeyWith712Signer::random_admin(KeyType::Secp256k1)?.unwrap();
    let session = KeyWith712Signer::random_session(KeyType::Secp256k1)?
        .unwrap()
        .with_permissions(vec![Permission::Sign(SignPermission { verifier: email_verifier() })]);
    upgrade_account_eagerly(
        &env,
        &[admin.to_authorized(), session.to_authorized()],
        &admin,
        AuthKind::Auth,
    )
    .await?;
    let signed = sign_session(&env, &session).await?;
    assert_eq!(lookup(&env, signed.clone()).await?, Value::Null);
    for (index, approved) in [(1, false), (2, true)] {
        TxContext {
            calls: vec![Call::set_signature_checker_approval(
                session.key_hash(),
                email_verifier(),
                approved,
            )],
            key: Some(&admin),
            expected: ExpectedOutcome::Pass,
            ..Default::default()
        }
        .process(index, &env)
        .await?;
        assert_eq!(lookup(&env, signed.clone()).await.is_ok(), approved);
    }
    TxContext {
        revoke_keys: vec![&session],
        key: Some(&admin),
        expected: ExpectedOutcome::Pass,
        ..Default::default()
    }
    .process(3, &env)
    .await?;
    assert!(lookup(&env, signed).await.is_err());
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn email_lookup_enforces_session_key_expiry() -> eyre::Result<()> {
    let env = Environment::setup().await?;
    let admin = KeyWith712Signer::random_admin(KeyType::Secp256k1)?.unwrap();
    let expiry = chrono::Utc::now().timestamp() as u64 + 60;
    let session = KeyWith712Signer::secp256k1_from_signer(
        DynSigner::from_signing_key(&B256::random().to_string()).await?,
        alloy::primitives::aliases::U40::from(expiry),
        false,
    )
    .with_permissions(vec![Permission::Sign(SignPermission { verifier: email_verifier() })]);
    upgrade_account_eagerly(
        &env,
        &[admin.to_authorized(), session.to_authorized()],
        &admin,
        AuthKind::Auth,
    )
    .await?;
    let signed = sign_session(&env, &session).await?;
    assert_eq!(lookup(&env, signed.clone()).await?, Value::Null);
    env.provider().anvil_set_next_block_timestamp(expiry + 1).await?;
    env.provider().evm_mine(None).await?;
    assert!(lookup(&env, signed).await.is_err());
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn email_lookup_supports_p256_prehash() -> eyre::Result<()> {
    let env = Environment::setup().await?;
    let admin = KeyWith712Signer::random_admin(KeyType::P256)?.unwrap();
    let session = KeyWith712Signer::random_session(KeyType::P256)?
        .unwrap()
        .with_permissions(vec![Permission::Sign(SignPermission { verifier: email_verifier() })]);
    let keys = [admin.to_authorized(), session.to_authorized()];
    upgrade_account_lazily(&env, &keys, AuthKind::Auth).await?;
    for deployed in [false, true] {
        if deployed {
            upgrade_account_eagerly(&env, &keys, &admin, AuthKind::Auth).await?;
        }
        for key in [&admin, &session] {
            let expires = chrono::Utc::now().timestamp() as u64 + 120;
            let digest = keccak256(
                (
                    keccak256("account_getEmail"),
                    env.eoa.address(),
                    U256::from(env.chain_id()),
                    expires,
                )
                    .abi_encode(),
            );
            let wrapped = Account::new(env.eoa.address(), env.provider()).digest_erc1271(digest);
            let signature =
                key.sign_payload_hash(B256::from_slice(&Sha256::digest(wrapped))).await?;
            let mut params = request(env.eoa.address(), env.chain_id(), expires);
            params["signature"] = json!(signature);
            params["keyHash"] = json!(key.key_hash());
            params["prehash"] = json!(true);
            assert_eq!(lookup(&env, params.clone()).await?, Value::Null);
            params["prehash"] = json!(false);
            assert!(lookup(&env, params).await.is_err());
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn email_lookup_requires_pending_grant_to_be_activated() -> eyre::Result<()> {
    let env = Environment::setup().await?;
    let admin = KeyWith712Signer::random_admin(KeyType::Secp256k1)?.unwrap();
    let session = KeyWith712Signer::random_session(KeyType::Secp256k1)?
        .unwrap()
        .with_permissions(vec![Permission::Sign(SignPermission { verifier: email_verifier() })]);
    upgrade_account_eagerly(&env, &[admin.to_authorized()], &admin, AuthKind::Auth).await?;
    TxContext {
        authorization_keys: vec![&session],
        pre_call: true,
        key: Some(&admin),
        ..Default::default()
    }
    .process(1, &env)
    .await?;
    let keys = env.get_eoa_authorized_keys().await?;
    assert!(keys.iter().any(|key| key.hash == session.key_hash()));
    let signed = sign_session(&env, &session).await?;
    assert!(lookup(&env, signed.clone()).await.is_err());
    TxContext {
        authorization_keys: vec![&session],
        key: Some(&admin),
        expected: ExpectedOutcome::Pass,
        ..Default::default()
    }
    .process(2, &env)
    .await?;
    assert_eq!(lookup(&env, signed).await?, Value::Null);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn email_lookup_rejects_noncanonical_stored_initialization() -> eyre::Result<()> {
    for revoke_key in [false, true] {
        let env = Environment::setup().await?;
        let admin = KeyWith712Signer::random_admin(KeyType::Secp256k1)?.unwrap();
        let session =
            KeyWith712Signer::random_session(KeyType::Secp256k1)?.unwrap().with_permissions(vec![
                Permission::Sign(SignPermission { verifier: email_verifier() }),
            ]);
        let mut prepared = env
            .relay_endpoint
            .prepare_upgrade_account(PrepareUpgradeAccountParameters {
                address: env.eoa.address(),
                delegation: env.delegation,
                chain_id: None,
                capabilities: UpgradeAccountCapabilities {
                    authorize_keys: vec![admin.to_authorized(), session.to_authorized()],
                },
            })
            .await?;
        let mut calls = prepared.context.pre_call.calls()?;
        calls.push(if revoke_key {
            Call::revoke(session.key_hash())
        } else {
            Call::set_signature_checker_approval(session.key_hash(), email_verifier(), false)
        });
        prepared.context.pre_call.executionData = calls.abi_encode().into();
        let orchestrator =
            relay::types::VersionedContract::new(env.orchestrator, env.provider()).await?;
        let (digest, _) =
            prepared.context.pre_call.compute_eip712_data(&orchestrator, env.chain_id())?;
        let authorization = AuthKind::Auth
            .sign(&env, env.provider().get_transaction_count(env.eoa.address()).await?)
            .await?;
        env.relay_endpoint
            .upgrade_account(UpgradeAccountParameters {
                context: prepared.context,
                signatures: UpgradeAccountSignatures {
                    auth: authorization.signature()?,
                    exec: env.eoa.sign_hash(&digest).await?,
                },
            })
            .await?;
        let error = lookup(&env, sign_session(&env, &session).await?).await.unwrap_err();
        match error {
            jsonrpsee::core::ClientError::Call(error) => {
                assert_eq!(error.code(), -32602);
                assert_eq!(error.message(), "invalid email request signature");
            }
            error => panic!("unexpected error: {error}"),
        }
    }
    Ok(())
}
