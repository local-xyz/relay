//! The `account_` namespace.

use alloy::{
    primitives::{keccak256, map::HashSet},
    sol_types::SolValue,
};
use async_trait::async_trait;
use chrono::Utc;
use jsonrpsee::{core::RpcResult, proc_macros::rpc};
use rand::{Rng, distr::Alphanumeric};
use resend_rs::{Resend, types::CreateEmailBaseOptions};
use url::Url;

use crate::{
    config::PhoneConfig,
    error::{EmailError, OnrampError, PhoneError, RelayError, StorageError},
    rpc::{Relay, RelayApiServer},
    storage::{RelayStorage, StorageApi},
    twilio::TwilioClient,
    types::{
        Account, Signature, SignedCalls,
        rpc::{
            EMAIL_READ_VERIFIER, GetEmailParameters, GetEmailResponse,
            GetOnrampContactInfoParameters, GetOnrampContactInfoResponse, OnrampStatusParameters,
            OnrampStatusResponse, Permission, ResendVerifyPhoneParameters, SetEmailParameters,
            SetPhoneParameters, SignPermission, VerifyEmailParameters, VerifyPhoneParameters,
            VerifySignatureParameters,
        },
    },
};

/// Ithaca `account_` RPC namespace.
#[rpc(server, client, namespace = "account")]
pub trait AccountApi {
    /// Read the account's preferred email using a short-lived signed request.
    /// Requires an admin key or an explicit sign permission for EMAIL_READ_VERIFIER.
    /// Returns null when no email is stored.
    #[method(name = "getEmail")]
    async fn get_email(&self, params: GetEmailParameters) -> RpcResult<Option<GetEmailResponse>>;

    /// Set the email address for an account.
    ///
    /// The email starts out unverified, and can later be verified with [`verify_email`].
    ///
    /// If the account already has an email address, it will be replaced with the new one once it is
    /// verified.
    ///
    /// If the email already exists in the database and is verified, this returns an error.
    ///
    /// If the email already exists in the database, but is not verified, a new token is generated
    /// and a new verification email is sent.
    #[method(name = "setEmail")]
    async fn set_email(&self, params: SetEmailParameters) -> RpcResult<()>;

    /// Verify the email address for an account using a signed verification code.
    ///
    /// The verification code is signed to ensure the account owner wanted the email to be added to
    /// the account.
    #[method(name = "verifyEmail")]
    async fn verify_email(&self, params: VerifyEmailParameters) -> RpcResult<()>;

    /// Set the phone number for an account.
    ///
    /// The phone starts out unverified, and can later be verified with [`verify_phone`].
    ///
    /// This initiates phone verification by sending an SMS with a verification code via Twilio
    /// Verify service.
    ///
    /// If the phone already exists in the database and is verified, this returns an error.
    ///
    /// If the phone already exists in the database but is not verified, a new verification is
    /// initiated and a new SMS is sent.
    ///
    /// VoIP numbers are automatically rejected to prevent abuse.
    #[method(name = "setPhone")]
    async fn set_phone(&self, params: SetPhoneParameters) -> RpcResult<()>;

    /// Verify the phone number for an account using the verification code.
    ///
    /// The verification code is the 6-digit code sent via SMS to the phone number.
    ///
    /// Unlike email verification, no signature is required as the possession of the SMS code
    /// proves ownership of the phone number.
    ///
    /// Returns an error if:
    /// - The verification code is invalid or expired
    /// - Too many failed attempts have been made (limit configured in PhoneConfig)
    /// - The phone number is not pending verification
    #[method(name = "verifyPhone")]
    async fn verify_phone(&self, params: VerifyPhoneParameters) -> RpcResult<()>;

    /// Resend the verification code to a phone number.
    ///
    /// Can be called when the user didn't receive the code or it expired. This will send a new
    /// SMS with a new verification code.
    ///
    /// Returns an error if the phone is already verified.
    ///
    /// The previous verification session is invalidated and a new one is created.
    #[method(name = "resendVerifyPhone")]
    async fn resend_verify_phone(&self, params: ResendVerifyPhoneParameters) -> RpcResult<()>;

    /// Get onramp verification status for an account.
    ///
    /// Returns Unix timestamps (seconds) for when email and phone were verified.
    /// Returns null for unverified contact methods.
    ///
    /// This method does not return actual email or phone values to prevent enumeration attacks.
    #[method(name = "onrampStatus")]
    async fn onramp_status(
        &self,
        params: OnrampStatusParameters,
    ) -> RpcResult<OnrampStatusResponse>;

    /// Get verified contact information for onramp.
    /// Requires authentication via secret.
    #[method(name = "getOnrampContactInfo")]
    async fn get_onramp_contact_info(
        &self,
        params: GetOnrampContactInfoParameters,
    ) -> RpcResult<GetOnrampContactInfoResponse>;
}

/// Ithaca `account_` RPC module.
#[derive(Debug)]
pub struct AccountRpc {
    relay: Relay,
    client: Resend,
    sender: String,
    storage: RelayStorage,
    porto_base_url: String,
    twilio_client: Option<TwilioClient>,
    phone_config: Option<PhoneConfig>,
    onramp_worker_secret: String,
}

impl AccountRpc {
    /// Create a new account RPC module.
    pub fn new(
        relay: Relay,
        client: Resend,
        sender: String,
        storage: RelayStorage,
        porto_base_url: String,
        onramp_worker_secret: String,
    ) -> Self {
        Self {
            relay,
            client,
            sender,
            storage,
            porto_base_url,
            twilio_client: None,
            phone_config: None,
            onramp_worker_secret,
        }
    }

    /// Create a new account RPC module with phone verification support.
    #[expect(clippy::too_many_arguments, reason = "Explicit account RPC dependencies and settings")]
    pub fn with_phone(
        relay: Relay,
        client: Resend,
        sender: String,
        storage: RelayStorage,
        porto_base_url: String,
        twilio_client: TwilioClient,
        phone_config: PhoneConfig,
        onramp_worker_secret: String,
    ) -> Self {
        Self {
            relay,
            client,
            sender,
            storage,
            porto_base_url,
            twilio_client: Some(twilio_client),
            phone_config: Some(phone_config),
            onramp_worker_secret,
        }
    }

    /// Authenticate email reads without widening wallet_verifySignature's admin-only policy.
    async fn verify_email_request(&self, params: &GetEmailParameters) -> RpcResult<bool> {
        let Some(key_hash) = params.key_hash else {
            if params.prehash {
                return Ok(false);
            }
            return Ok(self
                .relay
                .verify_signature(VerifySignatureParameters {
                    address: params.address,
                    digest: params.signing_digest(),
                    signature: params.signature.clone(),
                    chain_id: params.chain_id,
                })
                .await?
                .valid);
        };
        let mut account = Account::new(params.address, self.relay.provider(params.chain_id)?);
        let signature = Signature {
            innerSignature: params.signature.clone(),
            keyHash: key_hash,
            prehash: params.prehash,
        }
        .abi_encode_packed()
        .into();
        let digest = params.signing_digest();
        if account.is_delegated().await.map_err(RelayError::from)? {
            // Only current on-chain approvals count. Pending precalls cannot self-authorize.
            return Ok(account
                .validate_signature_for_checker(digest, signature, EMAIL_READ_VERIFIER)
                .await?);
        }
        let Some(stored) = self.storage.read_account(&params.address).await? else {
            return Err(StorageError::AccountDoesNotExist(params.address).into());
        };
        // The key extractor is not a state interpreter: it ignores later revocations and
        // call targets. Only trust canonical grant-only initialization with unique keys.
        // Custom initialization must be activated on-chain before using this keyed path.
        let keys = stored.authorized_keys()?;
        let mut seen = HashSet::<alloy::primitives::B256>::default();
        let mut canonical_calls = Vec::new();
        for key in &keys {
            if !seen.insert(key.hash) {
                return Ok(false);
            }
            let (authorize, permissions) = key.authorize_key.clone().into_calls()?;
            canonical_calls.push(authorize);
            canonical_calls.extend(permissions);
        }
        if stored.pre_call.calls().map_err(RelayError::from)? != canonical_calls {
            return Ok(false);
        }
        // Initialization overrides contain keys, not checker approvals. Check the permission
        // in the relay's authenticated initialization before validating the signature.
        let authorized = keys.iter().any(|key| {
            key.hash == key_hash
                && (key.authorize_key.key.isSuperAdmin
                    || key.authorize_key.permissions.contains(&Permission::Sign(SignPermission {
                        verifier: EMAIL_READ_VERIFIER,
                    })))
        });
        if !authorized {
            return Ok(false);
        }
        account = account.with_overrides(stored.state_overrides()?);
        Ok(account.validate_signature(account.digest_erc1271(digest), signature).await?
            == Some(key_hash))
    }

    /// Ensures there is a twilio client configured, otherwise returns an error.
    pub fn ensure_twilio_client(&self) -> Result<&TwilioClient, PhoneError> {
        self.twilio_client.as_ref().ok_or_else(|| {
            PhoneError::InternalError(eyre::eyre!("Phone verification not configured"))
        })
    }
}

#[async_trait]
impl AccountApiServer for AccountRpc {
    async fn get_email(&self, params: GetEmailParameters) -> RpcResult<Option<GetEmailResponse>> {
        let now = Utc::now().timestamp() as u64;
        if params.expires_at <= now || params.expires_at - now > 300 {
            return Err(EmailError::InvalidRequestExpiry.into());
        }

        if !self.verify_email_request(&params).await? {
            return Err(EmailError::InvalidRequestSignature.into());
        }

        // Never read contact information before authenticating the requesting account.
        let contact = self.storage.get_onramp_contact_info(params.address).await?;
        Ok(contact.email.map(|email| GetEmailResponse {
            email,
            verified: contact.email_verified_at.is_some(),
            verified_at: contact.email_verified_at,
        }))
    }

    async fn set_email(
        &self,
        SetEmailParameters { email, wallet_address }: SetEmailParameters,
    ) -> RpcResult<()> {
        if self.storage.verified_email_exists(&email).await? {
            return Err(EmailError::EmailAlreadyVerified.into());
        }

        let token = generate_token(8);

        let mail =
            verification_email(&self.sender, &self.porto_base_url, &email, wallet_address, &token);

        self.client.emails.send(mail).await.map_err(|err| EmailError::InternalError(err.into()))?;

        // generate token
        self.storage.add_unverified_email(wallet_address, &email, &token).await?;

        Ok(())
    }

    async fn verify_email(
        &self,
        VerifyEmailParameters { chain_id, email, wallet_address, token, signature }: VerifyEmailParameters,
    ) -> RpcResult<()> {
        // check the signature
        if !self
            .relay
            .verify_signature(VerifySignatureParameters {
                address: wallet_address,
                digest: keccak256(format!("{email}{token}")),
                signature,
                chain_id,
            })
            .await
            .map_err(|err| EmailError::InternalError(err.into()))?
            .valid
        {
            return Err(EmailError::InvalidSignature.into());
        }

        // check the token
        if !self.storage.verify_email(wallet_address, &email, &token).await? {
            // couldnt verify error
            return Err(EmailError::InvalidToken.into());
        }

        Ok(())
    }

    async fn set_phone(
        &self,
        SetPhoneParameters { phone, wallet_address }: SetPhoneParameters,
    ) -> RpcResult<()> {
        let client = self.ensure_twilio_client()?;

        if let Some(verified_at) =
            self.storage.get_phone_verified_at(&phone, wallet_address).await?
        {
            // Allow re-verification if verified more than 60 days ago
            if (Utc::now() - verified_at).num_days() < 60 {
                return Err(PhoneError::PhoneAlreadyVerified.into());
            }
        }

        // Check line type to prevent VoIP numbers
        if !client.is_phone_allowed(&phone).await.map_err(PhoneError::InternalError)? {
            return Err(PhoneError::InvalidPhoneNumber.into());
        }

        // Start verification with Twilio Verify API v2
        let verification =
            client.start_verification(&phone).await.map_err(PhoneError::InternalError)?;

        // Store verification SID in database
        self.storage.add_unverified_phone(wallet_address, &phone, &verification.sid).await?;

        Ok(())
    }

    async fn verify_phone(
        &self,
        VerifyPhoneParameters { phone, code, wallet_address }: VerifyPhoneParameters,
    ) -> RpcResult<()> {
        let client = self.ensure_twilio_client()?;

        let phone_config = self
            .phone_config
            .as_ref()
            .ok_or_else(|| PhoneError::InternalError(eyre::eyre!("Phone configuration missing")))?;

        // Check attempts
        let attempts = self.storage.get_phone_verification_attempts(wallet_address, &phone).await?;
        if attempts >= phone_config.max_attempts {
            return Err(PhoneError::TooManyAttempts.into());
        }

        // Check verification with Twilio
        let check =
            client.check_verification(&phone, &code).await.map_err(PhoneError::InternalError)?;

        if !check.status.is_approved() {
            // Increment attempts on failed verification
            self.storage.increment_phone_verification_attempts(wallet_address, &phone).await?;
            return Err(PhoneError::InvalidCode.into());
        }

        // Mark as verified in our database
        self.storage.mark_phone_verified(wallet_address, &phone).await?;

        Ok(())
    }

    async fn resend_verify_phone(
        &self,
        ResendVerifyPhoneParameters { phone, wallet_address }: ResendVerifyPhoneParameters,
    ) -> RpcResult<()> {
        let client = self.ensure_twilio_client()?;

        // Check if phone is already verified for this account
        if self.storage.get_phone_verified_at(&phone, wallet_address).await?.is_some() {
            return Err(PhoneError::PhoneAlreadyVerified.into());
        }

        // Start a new verification with Twilio
        let verification =
            client.start_verification(&phone).await.map_err(PhoneError::InternalError)?;

        // Update verification SID in database
        self.storage
            .update_phone_verification_sid(wallet_address, &phone, &verification.sid)
            .await?;

        Ok(())
    }

    async fn onramp_status(
        &self,
        params: OnrampStatusParameters,
    ) -> RpcResult<OnrampStatusResponse> {
        let status = self.storage.get_onramp_verification_status(params.address).await?;

        Ok(OnrampStatusResponse { email: status.email, phone: status.phone })
    }

    async fn get_onramp_contact_info(
        &self,
        params: GetOnrampContactInfoParameters,
    ) -> RpcResult<GetOnrampContactInfoResponse> {
        if params.secret != self.onramp_worker_secret {
            return Err(OnrampError::InvalidSecret.into());
        }

        let contact_info = self.storage.get_onramp_contact_info(params.address).await?;

        Ok(GetOnrampContactInfoResponse {
            email: contact_info.email,
            email_verified_at: contact_info.email_verified_at,
            phone: contact_info.phone,
            phone_verified_at: contact_info.phone_verified_at,
        })
    }
}

/// Generate a random alphanumeric token.
fn generate_token(length: usize) -> String {
    rand::rng().sample_iter(&Alphanumeric).take(length).map(char::from).collect()
}

fn verification_email(
    sender: &str,
    porto_base_url: &str,
    email: &str,
    wallet_address: alloy::primitives::Address,
    token: &str,
) -> CreateEmailBaseOptions {
    let mut url = Url::parse(&format!("https://{}/email/verify", porto_base_url)).unwrap();
    url.query_pairs_mut().append_pair("address", wallet_address.to_string().as_str());
    url.query_pairs_mut().append_pair("email", email);
    url.query_pairs_mut().append_pair("token", token);

    CreateEmailBaseOptions::new(sender, &[email.to_string()], "Verify email address for Porto")
        .with_text(&format!(
            "Click the following link to verify your email address:\n\n\
            {url}\n\n\
            If you did not create a Porto account, you can safely ignore this."
        ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn configured_email_sender_and_verification_link() {
        let mail = super::verification_email(
            "LocalProtocol <no-reply@mail.localprotocol.xyz>",
            "anvil.localhost:5174",
            "person@example.com",
            alloy::primitives::Address::ZERO,
            "test-token",
        );
        let value = serde_json::to_value(mail).unwrap();
        assert_eq!(value["from"], "LocalProtocol <no-reply@mail.localprotocol.xyz>");
        assert_eq!(value["to"][0], "person@example.com");
        assert_eq!(value["subject"], "Verify email address for Porto");
        let text = value["text"].as_str().unwrap();
        assert!(text.contains("https://anvil.localhost:5174/email/verify?"));
        assert!(text.contains("token=test-token"));
        assert!(
            text.contains("If you did not create a Porto account, you can safely ignore this.")
        );
    }
}
