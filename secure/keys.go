// Package secure implements the message protocol between a partner and the
// gateway: every message is encrypted to its recipient with HPKE (RFC 9180) and
// signed by its sender with Ed25519. See docs/PROTOCOL.md.
//
// It only combines primitives from the Go standard library.
package secure

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
)

const (
	publicPrefix  = "spg_pub_"
	privatePrefix = "spg_sec_"
	keySize       = 32 // both halves of both kinds of key
)

func kem() hpke.KEM { return hpke.DHKEM(ecdh.X25519()) }

// PublicKey is what one party gives to the other: an Ed25519 key that verifies
// its signatures and an X25519 key that encrypts messages to it.
type PublicKey struct {
	id      string
	verify  ed25519.PublicKey
	encrypt hpke.PublicKey
}

// PrivateKey is one party's own key pair. It never leaves that party.
type PrivateKey struct {
	sign    ed25519.PrivateKey
	decrypt hpke.PrivateKey
	public  *PublicKey
}

// GenerateKey creates a new random key pair.
func GenerateKey() (*PrivateKey, error) {
	_, sign, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	decrypt, err := kem().GenerateKey()
	if err != nil {
		return nil, err
	}
	return newPrivateKey(sign, decrypt)
}

func newPrivateKey(sign ed25519.PrivateKey, decrypt hpke.PrivateKey) (*PrivateKey, error) {
	public, err := newPublicKey(sign.Public().(ed25519.PublicKey), decrypt.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	return &PrivateKey{sign: sign, decrypt: decrypt, public: public}, nil
}

func newPublicKey(verify, encrypt []byte) (*PublicKey, error) {
	enc, err := kem().NewPublicKey(encrypt)
	if err != nil {
		return nil, fmt.Errorf("encryption key: %w", err)
	}
	// The ID is a fingerprint, so an ID can only ever mean one key.
	sum := sha256.Sum256(append(append([]byte("SPG1-KEY"), verify...), encrypt...))
	return &PublicKey{
		id:      "key_" + hex.EncodeToString(sum[:16]),
		verify:  ed25519.PublicKey(verify),
		encrypt: enc,
	}, nil
}

// ID returns the key's fingerprint.
func (k *PublicKey) ID() string { return k.id }

// String encodes the key for sharing. ParsePublicKey reverses it.
func (k *PublicKey) String() string {
	return publicPrefix + base64.RawURLEncoding.EncodeToString(append(append([]byte{}, k.verify...), k.encrypt.Bytes()...))
}

// Public returns the half of the key pair that may be shared.
func (k *PrivateKey) Public() *PublicKey { return k.public }

// Secret encodes the private key for storage in a secret manager.
// ParsePrivateKey reverses it.
func (k *PrivateKey) Secret() (string, error) {
	decrypt, err := k.decrypt.Bytes()
	if err != nil {
		return "", err
	}
	return privatePrefix + base64.RawURLEncoding.EncodeToString(append(k.sign.Seed(), decrypt...)), nil
}

// String and the methods below keep a private key out of logs and errors.
func (k *PrivateKey) String() string       { return "PrivateKey(" + k.public.id + ")" }
func (k *PrivateKey) GoString() string     { return k.String() }
func (k *PrivateKey) LogValue() slog.Value { return slog.StringValue(k.String()) }

// ParsePublicKey reads a key written by PublicKey.String.
func ParsePublicKey(s string) (*PublicKey, error) {
	raw, err := parseKey(s, publicPrefix)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	return newPublicKey(raw[:keySize], raw[keySize:])
}

// ParsePrivateKey reads a key written by PrivateKey.Secret.
func ParsePrivateKey(s string) (*PrivateKey, error) {
	raw, err := parseKey(s, privatePrefix)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	decrypt, err := kem().NewPrivateKey(raw[keySize:])
	if err != nil {
		return nil, errors.New("parse private key: invalid decryption key")
	}
	return newPrivateKey(ed25519.NewKeyFromSeed(raw[:keySize]), decrypt)
}

// parseKey does not quote its input in errors, because it may be a secret.
func parseKey(s, prefix string) ([]byte, error) {
	encoded, ok := strings.CutPrefix(strings.TrimSpace(s), prefix)
	if !ok {
		return nil, fmt.Errorf("missing %q prefix", prefix)
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(raw) != 2*keySize {
		return nil, errors.New("wrong length or encoding")
	}
	return raw, nil
}
