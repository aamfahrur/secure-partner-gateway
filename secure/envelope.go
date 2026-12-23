package secure

import (
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
)

// MaxSkew is how far a message's timestamp may be from the receiver's clock.
const MaxSkew = 60 * time.Second

var (
	// ErrMalformed means the message is not a well-formed envelope.
	ErrMalformed = errors.New("malformed envelope")
	// ErrWrongKey means the message was made with, or for, another key.
	ErrWrongKey = errors.New("envelope names another key")
	// ErrStale means the timestamp is outside MaxSkew.
	ErrStale = errors.New("timestamp is too far from the current time")
	// ErrSignature means the message was changed or was not made by the sender.
	ErrSignature = errors.New("invalid signature")
	// ErrDecrypt means the body was not encrypted for this key and purpose.
	ErrDecrypt = errors.New("cannot decrypt body")
)

// Binding says what a message is for. Both sides derive it from what they see,
// so a message cannot be moved to another endpoint or passed off as a reply to
// another request.
type Binding struct{ kind, target, detail string }

// Request binds a message to an HTTP method and request URI.
func Request(method, uri string) Binding { return Binding{"request", method, uri} }

// Response binds a message to an HTTP status and the nonce of its request.
func Response(status int, requestNonce string) Binding {
	return Binding{"response", strconv.Itoa(status), requestNonce}
}

// Webhook binds a message from the gateway to a method and URI at the partner.
func Webhook(method, uri string) Binding { return Binding{"webhook", method, uri} }

// Envelope is an encrypted and signed message.
type Envelope struct {
	SenderKey    string
	RecipientKey string
	Timestamp    int64
	Nonce        string
	Signature    []byte
	Body         []byte // HPKE encapsulated key followed by the ciphertext
}

// Seal encrypts plaintext to a recipient and signs the result.
func Seal(from *PrivateKey, to *PublicKey, b Binding, plaintext []byte, now time.Time) (*Envelope, error) {
	e := &Envelope{
		SenderKey:    from.public.id,
		RecipientKey: to.id,
		Timestamp:    now.Unix(),
		Nonce:        rand.Text(), // 130 random bits
	}
	context, err := e.context(b)
	if err != nil {
		return nil, err
	}
	// The context includes the sender. Without it, someone could strip the
	// signature and sign the same ciphertext as if it were their own message.
	e.Body, err = hpke.Seal(to.encrypt, hpke.HKDFSHA256(), hpke.AES256GCM(), context, plaintext)
	if err != nil {
		return nil, err
	}
	e.Signature = ed25519.Sign(from.sign, signingInput(context, e.Body))
	return e, nil
}

// Verified is an envelope whose signature and age have been checked. It is the
// only way to decrypt, so unauthenticated input never reaches decryption.
type Verified struct {
	envelope *Envelope
	context  []byte
}

// Verify checks that the sender made this message, for this purpose, recently.
// It does not detect replays: the caller must reject a nonce it has seen.
func (e *Envelope) Verify(from *PublicKey, b Binding, now time.Time) (*Verified, error) {
	if e.SenderKey != from.id {
		return nil, ErrWrongKey
	}
	// Compared as integers: subtracting times could overflow.
	skew := int64(MaxSkew / time.Second)
	if e.Timestamp < now.Unix()-skew || e.Timestamp > now.Unix()+skew {
		return nil, ErrStale
	}
	context, err := e.context(b)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(from.verify, signingInput(context, e.Body), e.Signature) {
		return nil, ErrSignature
	}
	return &Verified{e, context}, nil
}

// Open decrypts the body.
func (v *Verified) Open(to *PrivateKey) ([]byte, error) {
	if v.envelope.RecipientKey != to.public.id {
		return nil, ErrWrongKey
	}
	plaintext, err := hpke.Open(to.decrypt, hpke.HKDFSHA256(), hpke.AES256GCM(), v.context, v.envelope.Body)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plaintext, nil
}

// context is everything about the message except its body, one field per line.
func (e *Envelope) context(b Binding) ([]byte, error) {
	fields := []string{
		"SPG1", b.kind, b.target, b.detail,
		e.SenderKey, e.RecipientKey, strconv.FormatInt(e.Timestamp, 10), e.Nonce,
	}
	for _, f := range fields {
		// A line break inside a field would make two messages look the same.
		if f == "" || strings.ContainsAny(f, "\r\n") {
			return nil, ErrMalformed
		}
	}
	return []byte(strings.Join(fields, "\n")), nil
}

func signingInput(context, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte(string(context) + "\n" + hex.EncodeToString(sum[:]))
}
