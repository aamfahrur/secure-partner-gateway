# Secure Partner Gateway

[![CI](https://github.com/aamfahrur/secure-partner-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/aamfahrur/secure-partner-gateway/actions/workflows/ci.yml)

Secure communication between two servers over a network neither of them trusts,
in Go and PostgreSQL. Every message is encrypted and signed, in both directions,
on top of TLS. Nobody in between can read it, change it, send it again or
pretend to be one of the servers.

![Animation: Server A sends Server B a protected message through the internet. An attacker who changes it, sends it again or pretends to be Server A is rejected](docs/simulation.gif)

```mermaid
flowchart LR
    A[Server A + SDK] <-->|encrypted, signed| N((Internet, proxy, CDN))
    N <-->|encrypted, signed| B[Server B: gateway]
    B --> D[(PostgreSQL: public keys, nonces, messages)]
```

Server B is a gateway that other servers, its partners, send messages to. It
stores each message once, processes it, and sends the result back as a webhook.
What the messages contain is up to you: the included handler just echoes them.

| Part | Where |
|---|---|
| Encryption, signatures and keys, usable on their own | [`secure`](secure) |
| SDK for the sending server, and its webhook receiver | [`client`](client) |
| The gateway | [`internal`](internal), [`cmd/gateway`](cmd/gateway) |
| Protocol for other languages, with a test vector | [docs/PROTOCOL.md](docs/PROTOCOL.md) |

## See it under attack

Requires Docker.

```sh
git clone https://github.com/aamfahrur/secure-partner-gateway.git
cd secure-partner-gateway
docker compose run --rm --build demo
```

The demo runs both servers, takes control of the network between them, and attacks:

```
Server A sends:    {"message_id":"note-1","type":"note","data":{"text":"The meeting is at nine"}}
The network sees:  cbd43686830d5bb4845d2fa73c9bfd22cb6a1ecb47b3209b7810f44fbe515c789662431b9cf3f605... (126 bytes)

ok    The honest message                           accepted; messages stored: 1
ok    Change one bit on the way                    rejected; messages stored: 1
ok    Redirect it to another endpoint              rejected; messages stored: 1
ok    Pretend to be Server A                       rejected; messages stored: 1
ok    Send a recording of it 10 times              10 rejected; messages stored: 1
ok    Server A retries one message 100 times       100 answered, stored once; messages stored: 2
ok    Server B sends the result as a webhook       note-1 is processed; messages stored: 2
ok    Send Server A a forged webhook               rejected; messages stored: 2
```

## Run it yourself

Requires Docker and Go. Run this in a POSIX shell (Git Bash on Windows).

```sh
# 1. Server B's key pair. The secret goes into .env, which git ignores.
go run ./cmd/gateway keygen > gateway.out
echo "SERVER_KEYS=$(awk '/Secret/{print $2}' gateway.out)" > .env
docker compose up -d --build --wait db gateway

# 2. Server A's key pair. Only the public half is given to Server B.
go run ./cmd/gateway keygen > partner.out
docker compose exec -T gateway //gateway partner-add "Server A" "$(awk '/Public/{print $2}' partner.out)"

# 3. Act as Server A.
export PARTNER_KEY=$(awk '/Secret/{print $2}' partner.out)
export GATEWAY_KEY=$(awk '/Public/{print $2}' gateway.out)
go run ./cmd/partner ping
go run ./cmd/partner send m-1 greeting '{"text":"hello"}'
go run ./cmd/partner status m-1
```

To receive webhooks, register the partner with a URL and run
`go run ./cmd/partner listen :9000`. Plain HTTP and private addresses are only
accepted with `ALLOW_INSECURE_WEBHOOKS=true`.

In Go, the same with the SDK:

```go
c, err := client.New("https://b.example", myKey, serverBKey, nil)
receipt, err := c.Send(ctx, "m-1", "greeting", map[string]string{"text": "hello"})
```

To do real work, replace `gateway.Echo` in [cmd/gateway/main.go](cmd/gateway/main.go)
with your own `gateway.Handler`.

## Design

**Why encrypt when there is TLS?** TLS ends at the first proxy or CDN, which then
sees and can change everything. Here only the two parties can read a message, and
nothing on the way can change it unnoticed.

**No home-made cryptography.** Bodies are encrypted with HPKE (RFC 9180: X25519,
HKDF-SHA256, AES-256-GCM) and signed with Ed25519, all from Go's standard library.
What the project adds is how they are combined, described in
[docs/PROTOCOL.md](docs/PROTOCOL.md) with a test vector for other languages.

**Signatures instead of a shared secret.** With HMAC both sides hold the same
secret, so neither can prove who made a message, and a leaked database lets an
attacker sign as every partner. The gateway stores only public keys.

**A message is only valid where it was meant to go.** The signature covers the
method, URI, sender, recipient, time, nonce and body. A reply also covers its
status and the request's nonce, so an old reply cannot answer a new request.

**The type system enforces the order of checks.** `Verify` returns the only value
that has an `Open` method, so code that decrypts unverified input does not compile.

**Two layers against duplicates.** The nonce stops someone else from repeating a
message. The `message_id` makes the sender's own retry safe: the retry has a new
nonce, gets the original receipt back, and the message is processed once. The same
ID with other content is refused.

**An unsigned reply is never believed.** Anyone on the network can fake an error.
The SDK reports it as an unknown outcome, so the sender retries with the same ID
and does not assume that the message failed.

**Results and webhooks cannot diverge.** A message's result and the event about it
are committed together. Delivery is at least once, with backoff, and the event ID
stays the same on every attempt so the receiver can ignore repeats.

**Webhooks cannot reach the internal network.** The address is checked when the
connection is made, not when the name is looked up, so DNS rebinding does not
help. Redirects are not followed.

**Keys can be rotated without downtime.** A partner can have two active keys, and
the gateway accepts every key in `SERVER_KEYS`. See
[key rotation](docs/PROTOCOL.md#key-rotation).

## Limitations

- An attacker who steals a party's private key can act as that party until the
  key is revoked. Someone who steals a recipient's key can also read messages to
  it that were recorded earlier inside TLS. Production keys belong in a KMS or HSM.
- Messages and results are stored decrypted in the database. Encrypt the disk, or
  the data in your handler, if that matters.
- The protocol combines standard primitives, but nobody has audited it.
- There is no rate limit or IP allowlist. Put those in the proxy in front.
- Metadata stays visible: endpoint, status, message size, time and key IDs.

## Development

```sh
docker compose up -d --wait db
export TEST_DATABASE_URL=postgres://gateway:gateway@127.0.0.1:5435/gateway
go test ./...
go test ./secure -fuzz FuzzFromHTTP -fuzztime 30s
```

| Variable | Meaning |
|---|---|
| `DATABASE_URL` | PostgreSQL connection string |
| `SERVER_KEYS` | The gateway's secret keys, separated by commas. The first signs webhooks |
| `ADDR` | Listen address, `:8080` by default |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | Serve TLS 1.3 directly. Without them, use a TLS proxy |
| `ALLOW_INSECURE_WEBHOOKS` | `true` allows HTTP and private webhook addresses, for development |
