# Protocol

Version `SPG1`. This is enough to write a client in another language. Check it
against [`secure/testdata/vector.json`](../secure/testdata/vector.json).

## Keys

Each party has an Ed25519 key pair for signing and an X25519 key pair for
encryption, handled as one key.

| Encoding | Content, in unpadded base64url after the prefix |
|---|---|
| `spg_pub_...` | Ed25519 public key (32 bytes), X25519 public key (32 bytes) |
| `spg_sec_...` | Ed25519 seed (32 bytes), X25519 private key (32 bytes) |

The key ID is `key_` and the first 16 bytes, in hex, of
`SHA-256("SPG1-KEY" || Ed25519 public key || X25519 public key)`.

Public keys must be exchanged over a channel both sides trust.

## Messages

An encrypted message has the content type `application/vnd.spg.encrypted` and
these headers, each exactly once:

| Header | Content |
|---|---|
| `Spg-Sender-Key` | Key ID of the sender |
| `Spg-Recipient-Key` | Key ID of the recipient |
| `Spg-Timestamp` | Unix time in seconds |
| `Spg-Nonce` | Random, at least 128 bits, 22 to 128 characters, never reused |
| `Spg-Signature` | Ed25519 signature in standard base64 |

**Context.** Eight fields joined by a line feed, without one at the end. No field
may be empty or contain a line break.

```
SPG1
<kind>
<target>
<detail>
<sender key ID>
<recipient key ID>
<timestamp>
<nonce>
```

| Kind | Target | Detail |
|---|---|---|
| `request` | HTTP method | Path and query as sent |
| `response` | HTTP status code | Nonce of the request |
| `webhook` | HTTP method | Path and query as sent |

**Body.** HPKE (RFC 9180) in base mode with DHKEM(X25519, HKDF-SHA256),
HKDF-SHA256 and AES-256-GCM. `info` is the context and `aad` is empty. The body is
the 32-byte encapsulated key followed by the ciphertext.

**Signature.** Ed25519 over the context, a line feed, and the lowercase hex
SHA-256 of the body.

## Receiving

Do these in order, and stop at the first failure:

1. Find the sender's public key by its ID. It must be active.
2. Check that the timestamp is within 60 seconds of the current time.
3. Verify the signature, using the method and URI (or status) actually received.
4. Record the nonce, and refuse the message if it was used before. For a webhook,
   recording the `event_id` serves the same purpose.
5. Decrypt.

If a proxy rewrites the path, verification fails. It must pass the path on as is.

## Endpoints

All are `POST` with a JSON body inside the encryption.

| Path | Request | Reply |
|---|---|---|
| `/v1/ping` | `{}` | `partner_id`, `time` |
| `/v1/messages` | `message_id`, `type`, `data` | A receipt: 201 if new, 200 if repeated |
| `/v1/messages/status` | `message_id` | A receipt |

`message_id` and `type` are 1 to 64 letters, digits, `_`, `.` or `-`. `data` is any
JSON value. To repeat a message, send the same `data` with its fields in the same
order. A request can be up to 64 KiB.

A receipt has `message_id`, `type`, `status` (`received`, `processed` or `failed`)
and `received_at`. Once the message is handled it also has `processed_at`, and
`result` or `error`.

Errors are `{"error":{"code","message"}}`. Once the sender is proven they are
encrypted and signed: `replayed`, `undecryptable`, `invalid_request`, `not_found`,
`id_conflict` and `internal`. Before that they are plain JSON, and **must not be
trusted**: treat the outcome as unknown, and send the message again with the same
`message_id`.

## Webhooks

The gateway sends `{"event_id","type","data":<receipt>}` to the partner's URL,
encrypted to its newest key. The type is `message.processed` or `message.failed`. Any 2xx status accepts it. Otherwise
it is sent up to 10 times, with growing pauses and the same `event_id`.

## Key rotation

**Partner:** create a key pair, make the webhook receiver accept both keys, and
have the operator run `gateway key-add`. Switch to the new key, then have the
operator run `gateway key-revoke` on the old one.

**Gateway:** append the new secret to `SERVER_KEYS` and give partners the new
public key. Requests to either key work, and each reply is signed with the key its
request was addressed to. When every partner trusts the new key for webhooks, move
it to the front. Remove the old one when it is no longer used.
