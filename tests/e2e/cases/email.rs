//! Authenticated email reads through the public JSON-RPC boundary.
use crate::e2e::{
    AuthKind,
    cases::{upgrade_account_eagerly, upgrade_account_lazily},
    environment::Environment,
};
use alloy::{
    primitives::{Address, B256, Bytes, U256, keccak256},
    sol_types::SolValue,
};
use jsonrpsee::{core::client::ClientT, rpc_params};
use relay::{
    signers::Eip712PayLoadSigner,
    storage::StorageApi,
    types::{Account, KeyType, KeyWith712Signer},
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
