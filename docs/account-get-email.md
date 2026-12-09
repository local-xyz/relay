# Read an account's email

`account_getEmail` lets a returning user read the relay's stored email using an account admin key. It does not require or expose `ONRAMP_WORKER_SECRET`. The existing `account_getOnrampContactInfo` server-only API is unchanged.

The account RPC module must be enabled through the existing Resend/onramp configuration. The SDK does not yet expose a `getEmail` action; use a custom RPC request until Grid adopts the method.

## Request and response

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "account_getEmail",
  "params": [{
    "address": "0x...",
    "chainId": "0x7a69",
    "expiresAt": 1796832120,
    "signature": "0x..."
  }]
}
```

`chainId` is a hex quantity. `expiresAt` is a JSON number containing Unix seconds, strictly later than the relay's current time and at most 300 seconds in the future. A 120-second lifetime gives room for clock skew and the passkey prompt.

The result is either `null` (no stored email) or:

```json
{"email":"person@example.com","verified":true,"verifiedAt":1796832000}
```

A pending email returns `verified: false` and `verifiedAt: null`. An existing verified email takes precedence over a pending replacement. Pending email text is not proof of email ownership: `account_setEmail` can be called before verification. No phone data or verification token is returned. Signature validation happens even when there is no email.

## Signing with Grid

The inner digest is:

```text
keccak256(abi.encode(
  keccak256("account_getEmail"),
  address,
  uint256(chainId),
  uint64(expiresAt)
))
```

Sign the account's usual ERC-1271 wrapper around that digest. The wrapper is EIP-712 `ERC1271Sign(bytes32 digest)` with domain `{ verifyingContract: address }` only. Send the **raw key signature**, without appended key metadata or an ERC-8010 envelope. Do not use `personal_sign`, which adds a different prefix.

Inside the Grid monorepo, the existing `@grid/account/viem` Account and Key modules can produce the signature:

```ts
import { Account } from '@grid/account/viem'
import { encodeAbiParameters, keccak256, toHex } from 'viem'

// account is the connected Porto account; key is one of its signing admin keys.
const expiresAt = Math.floor(Date.now() / 1000) + 120
const digest = keccak256(encodeAbiParameters(
  [{ type: 'bytes32' }, { type: 'address' }, { type: 'uint256' }, { type: 'uint64' }],
  [keccak256(toHex('account_getEmail')), account.address, BigInt(chainId), BigInt(expiresAt)],
))
const signature = await Account.sign(account, {
  key,
  payload: digest,
  replaySafe: true,
  wrap: false,
  // Supply the same webAuthn/storage options as the existing signing flow.
})
const response = await fetch(relayUrl, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    jsonrpc: '2.0', id: 1, method: 'account_getEmail',
    params: [{ address: account.address, chainId: toHex(chainId), expiresAt, signature }],
  }),
})
const body = await response.json()
if (body.error) throw new Error(body.error.message)
const email: { email: string; verified: boolean; verifiedAt: number | null } | null = body.result
```

The current account verifier supports secp256k1, raw P256 and WebAuthn P256 admin keys, including accounts held in relay storage before delegation. It checks current account authorization; revoked keys cannot read email. Browser WebCrypto `CryptoKey`-backed P256 admins are not supported by this raw-signature verifier because their additional prehash metadata is not carried; use a WebAuthn passkey or another supported admin signer. Ordinary session keys, including keys granted contract-specific `sign` permissions, do not gain access to email. Grid should request an admin signature and cache the result only for the connected account/chain; clear it when the account disconnects or changes. Supporting session reads would require a separately scoped contact-read permission.

Requests can be reused until expiry; this is intentionally a short-lived read authorization. Use HTTPS for hosted relays and avoid logging request signatures or email results. The signature binds the method, account, chain and expiry, but not a particular relay hostname. Relays sharing account/chain state must be treated as the same authorization audience.

Invalid signatures or expiry return JSON-RPC `-32602`; unsupported chains and unknown accounts follow existing relay verifier errors. No schema migration is needed.
