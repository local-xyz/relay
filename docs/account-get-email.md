# Read an account's email

`account_getEmail` lets a returning user read the relay's stored email using an account admin key or an explicitly authorized session key. Session reads are supported from **v0.1.6**. It does not require or expose `ONRAMP_WORKER_SECRET`. The existing `account_getOnrampContactInfo` server-only API is unchanged.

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
    "signature": "0x...",
    "keyHash": "0x...",
    "prehash": false
  }]
}
```

`chainId` is a hex quantity. `expiresAt` is a JSON number containing Unix seconds, strictly later than the relay's current time and at most 300 seconds in the future. A 120-second lifetime gives room for clock skew and the passkey prompt.

`keyHash` identifies the signing key. It is required for sessions and WebCrypto P256. `prehash` is the signature's SHA-256 flag (true for WebCrypto P256), defaulting to false. Omitting both fields preserves v0.1.5 raw admin-signature verification.

## Authorizing a session

Discover `wallet_getCapabilities[chainId].email.readVerifier`, currently `0xda66a3b45eddac1da54b859dcc6cc1124429e73a`. Grant that verifier through the existing `sign` permission when authorizing the session key:

```json
{"type":"sign","verifier":"0xda66a3b45eddac1da54b859dcc6cc1124429e73a"}
```

This is the relay wire format for an entry in `authorizeKeys[].permissions`. The Grid SDK represents it in the key's `permissions.sign` list (entries shaped `{ verifier }`). The user must authorize that permission; holding a trading session key alone does not grant email access.

The verifier is a fixed permission identity (the last 20 bytes of `keccak256("grid.relay.account_getEmail.v1")`), **not a deployed contract**. The relay calls the account's ERC-1271 validator with this identity as the simulated caller. The account enforces admin status or the explicit checker approval and key expiry. This grant does not broaden `wallet_verifySignature` or authorize reads of other contact data.

For a deployed account, the grant must be active on the requested chain. A grant merely queued in a signed precall and reported by `wallet_getKeys` is insufficient until it lands on-chain. Revoking the key or its checker approval immediately blocks new lookups against the updated chain state. For an undelegated account, the relay checks the permission in its authenticated stored initialization, then validates the key signature and expiry using initialization overrides. Stored initialization must use the standard grant-only calls produced by `wallet_prepareUpgradeAccount`, with unique key hashes. Custom initializations must be activated on-chain first, so historical grants cannot override later withdrawals. An approved session can sign each read locally without another admin/passkey prompt.

## Response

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
import { encodeAbiParameters, keccak256, size, slice, toHex } from 'viem'

// key is an admin or a session with the active email sign permission.
const expiresAt = Math.floor(Date.now() / 1000) + 120
const digest = keccak256(encodeAbiParameters(
  [{ type: 'bytes32' }, { type: 'address' }, { type: 'uint256' }, { type: 'uint64' }],
  [keccak256(toHex('account_getEmail')), account.address, BigInt(chainId), BigInt(expiresAt)],
))
const wrapped = await Account.sign(account, {
  key,
  payload: digest,
  replaySafe: true,
  wrap: true,
  // Supply the same webAuthn/storage options as the existing signing flow.
})
// Grid wraps signatures as raw bytes || keyHash (32 bytes) || prehash (1 byte).
// Extract the actual signing metadata instead of guessing from the key type.
const length = size(wrapped)
const signature = slice(wrapped, 0, length - 33)
const keyHash = slice(wrapped, length - 33, length - 1)
const prehash = slice(wrapped, length - 1) === '0x01'
const response = await fetch(relayUrl, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    jsonrpc: '2.0', id: 1, method: 'account_getEmail',
    params: [{ address: account.address, chainId: toHex(chainId), expiresAt, signature, keyHash, prehash }],
  }),
})
const body = await response.json()
if (body.error) throw new Error(body.error.message)
const email: { email: string; verified: boolean; verifiedAt: number | null } | null = body.result
```

The keyed path supports secp256k1, raw P256, WebAuthn P256, and browser WebCrypto P256 signatures. Cache email only for the connected account/chain and clear it when the account disconnects or changes. Keep unverified email clearly distinguished from verified ownership.

Requests can be reused until expiry; this is intentionally a short-lived read authorization. Use HTTPS for hosted relays and avoid logging request signatures or email results. The signature binds the method, account, chain and expiry, but not a particular relay hostname. Relays sharing account/chain state must be treated as the same authorization audience.

Invalid signatures or expiry return JSON-RPC `-32602`; unsupported chains, unknown accounts, and contract reverts (including missing/revoked keys) follow existing relay verifier errors. No schema migration is needed.
