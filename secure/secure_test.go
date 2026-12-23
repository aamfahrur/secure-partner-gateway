package secure

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

var (
	now     = time.Unix(1_800_000_000, 0)
	binding = Request("POST", "/v1/messages")
	secret  = []byte(`{"message":"hello, server B"}`)
)

func newKey(t *testing.T) *PrivateKey {
	t.Helper()
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func seal(t *testing.T, from *PrivateKey, to *PublicKey) *Envelope {
	t.Helper()
	e, err := Seal(from, to, binding, secret, now)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func open(e *Envelope, from *PublicKey, to *PrivateKey, b Binding, at time.Time) ([]byte, error) {
	v, err := e.Verify(from, b, at)
	if err != nil {
		return nil, err
	}
	return v.Open(to)
}

func TestRoundTrip(t *testing.T) {
	partner, server := newKey(t), newKey(t)
	for _, plaintext := range [][]byte{secret, {}, bytes.Repeat([]byte("x"), 1<<16)} {
		sent, err := Seal(partner, server.Public(), binding, plaintext, now)
		if err != nil {
			t.Fatal(err)
		}
		h := http.Header{}
		sent.SetHeaders(h)
		got, err := FromHTTP(h, sent.Body)
		if err != nil {
			t.Fatal(err)
		}
		opened, err := open(got, partner.Public(), server, binding, now)
		if err != nil || !bytes.Equal(opened, plaintext) {
			t.Fatalf("got %d bytes, %v; want %d bytes", len(opened), err, len(plaintext))
		}
	}
}

func TestSealHidesContentAndNeverRepeats(t *testing.T) {
	partner, server := newKey(t), newKey(t)
	a, b := seal(t, partner, server.Public()), seal(t, partner, server.Public())
	if bytes.Contains(a.Body, []byte("hello")) {
		t.Error("plaintext is visible in the body")
	}
	if bytes.Equal(a.Body, b.Body) || a.Nonce == b.Nonce {
		t.Error("sealing the same message twice gave the same result")
	}
}

func TestAttacks(t *testing.T) {
	partner, server, attacker := newKey(t), newKey(t), newKey(t)
	tests := []struct {
		name   string
		attack func(*Envelope)
		b      Binding
		at     time.Time
		want   error
	}{
		{name: "change one bit of the body", attack: func(e *Envelope) { e.Body[len(e.Body)-1] ^= 1 }, want: ErrSignature},
		{name: "truncate the body", attack: func(e *Envelope) { e.Body = e.Body[:10] }, want: ErrSignature},
		{name: "refresh the timestamp", attack: func(e *Envelope) { e.Timestamp++ }, want: ErrSignature},
		{name: "refresh the nonce", attack: func(e *Envelope) { e.Nonce += "A" }, want: ErrSignature},
		{name: "readdress the message", attack: func(e *Envelope) { e.RecipientKey = attacker.Public().ID() }, want: ErrSignature},
		{name: "remove the signature", attack: func(e *Envelope) { e.Signature = nil }, want: ErrSignature},
		{name: "claim another sender", attack: func(e *Envelope) { e.SenderKey = attacker.Public().ID() }, want: ErrWrongKey},
		{name: "move to another endpoint", b: Request("POST", "/v1/ping"), want: ErrSignature},
		{name: "add a query string", b: Request("POST", "/v1/messages?x=1"), want: ErrSignature},
		{name: "change the method", b: Request("PUT", "/v1/messages"), want: ErrSignature},
		{name: "reflect as a webhook", b: Webhook("POST", "/v1/messages"), want: ErrSignature},
		{name: "hold it back", at: now.Add(MaxSkew + time.Second), want: ErrStale},
		{name: "send from the future", at: now.Add(-MaxSkew - time.Second), want: ErrStale},
		{name: "overflow the timestamp", attack: func(e *Envelope) { e.Timestamp = -1 << 63 }, want: ErrStale},
		{name: "forge with another key", attack: func(e *Envelope) {
			c, _ := e.context(binding)
			e.Signature = ed25519.Sign(attacker.sign, signingInput(c, e.Body))
		}, want: ErrSignature},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := seal(t, partner, server.Public())
			if tt.attack != nil {
				tt.attack(e)
			}
			if tt.b == (Binding{}) {
				tt.b = binding
			}
			if tt.at.IsZero() {
				tt.at = now
			}
			if _, err := open(e, partner.Public(), server, tt.b, tt.at); !errors.Is(err, tt.want) {
				t.Errorf("got %v, want %v", err, tt.want)
			}
		})
	}
}

// An attacker who is also a partner takes someone's ciphertext, cannot read it,
// and submits it under their own valid signature to learn from the reply.
func TestStolenCiphertextCannotBeResigned(t *testing.T) {
	partner, server, attacker := newKey(t), newKey(t), newKey(t)
	e := seal(t, partner, server.Public())
	e.SenderKey = attacker.Public().ID()
	c, err := e.context(binding)
	if err != nil {
		t.Fatal(err)
	}
	e.Signature = ed25519.Sign(attacker.sign, signingInput(c, e.Body))
	if _, err := open(e, attacker.Public(), server, binding, now); !errors.Is(err, ErrDecrypt) {
		t.Errorf("got %v, want %v", err, ErrDecrypt)
	}
}

func TestResponseIsBoundToRequestAndStatus(t *testing.T) {
	partner, server := newKey(t), newKey(t)
	e, err := Seal(server, partner.Public(), Response(200, "nonce-1"), secret, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range []Binding{Response(200, "nonce-2"), Response(500, "nonce-1")} {
		if _, err := open(e, server.Public(), partner, b, now); !errors.Is(err, ErrSignature) {
			t.Errorf("%v: got %v, want %v", b, err, ErrSignature)
		}
	}
}

func TestFieldsCannotContainLineBreaks(t *testing.T) {
	partner, server := newKey(t), newKey(t)
	if _, err := Seal(partner, server.Public(), Request("POST", "/a\nb"), nil, now); !errors.Is(err, ErrMalformed) {
		t.Errorf("got %v, want %v", err, ErrMalformed)
	}
}

func TestFromHTTPRejectsBadHeaders(t *testing.T) {
	partner, server := newKey(t), newKey(t)
	for name, change := range map[string]func(http.Header){
		"missing signature":  func(h http.Header) { h.Del(headerSignature) },
		"repeated nonce":     func(h http.Header) { h.Add(headerNonce, "other") },
		"short nonce":        func(h http.Header) { h.Set(headerNonce, "1") },
		"huge nonce":         func(h http.Header) { h.Set(headerNonce, strings.Repeat("a", 129)) },
		"text timestamp":     func(h http.Header) { h.Set(headerTimestamp, "now") },
		"signature encoding": func(h http.Header) { h.Set(headerSignature, "%") },
	} {
		h := http.Header{}
		seal(t, partner, server.Public()).SetHeaders(h)
		change(h)
		if _, err := FromHTTP(h, nil); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: got %v, want %v", name, err, ErrMalformed)
		}
	}
}

func TestKeyEncoding(t *testing.T) {
	k := newKey(t)
	s, err := k.Secret()
	if err != nil {
		t.Fatal(err)
	}
	k2, err := ParsePrivateKey(s)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParsePublicKey(k.Public().String())
	if err != nil {
		t.Fatal(err)
	}
	if k2.Public().ID() != k.Public().ID() || p.ID() != k.Public().ID() {
		t.Error("the key changed when it was encoded")
	}
	if out := fmt.Sprintf("%v %+v %#v %s", k, k, k, k); strings.Contains(out, s) || strings.Contains(out, "sign:") {
		t.Errorf("printing a private key reveals it: %s", out)
	}
	for _, bad := range []string{"", s[:20], k.Public().String(), privatePrefix + "!!"} {
		if _, err := ParsePrivateKey(bad); err == nil {
			t.Errorf("parsed %q", bad)
		}
	}
}

var update = flag.Bool("update", false, "rewrite the test vector")

// The vector lets implementations in other languages check themselves, and
// catches accidental changes to the wire format here.
func TestVector(t *testing.T) {
	const file = "testdata/vector.json"
	type vector struct {
		Note            string            `json:"note"`
		SenderSecret    string            `json:"sender_secret"`
		RecipientSecret string            `json:"recipient_secret"`
		Method          string            `json:"method"`
		URI             string            `json:"uri"`
		Headers         map[string]string `json:"headers"`
		SigningInput    string            `json:"signing_input"`
		Body            string            `json:"body_base64"`
		Plaintext       string            `json:"plaintext"`
	}
	if *update {
		from, to := newKey(t), newKey(t)
		e := seal(t, from, to.Public())
		h := http.Header{}
		e.SetHeaders(h)
		v := vector{Note: "Public test keys. Never use them.", Method: "POST", URI: "/v1/messages", Headers: map[string]string{},
			Body: base64.StdEncoding.EncodeToString(e.Body), Plaintext: string(secret)}
		v.SenderSecret, _ = from.Secret()
		v.RecipientSecret, _ = to.Secret()
		for k := range h {
			v.Headers[k] = h.Get(k)
		}
		c, _ := e.context(binding)
		v.SigningInput = string(signingInput(c, e.Body))
		out, _ := json.MarshalIndent(v, "", "  ")
		if err := os.WriteFile(file, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	from, err := ParsePrivateKey(v.SenderSecret)
	if err != nil {
		t.Fatal(err)
	}
	to, err := ParsePrivateKey(v.RecipientSecret)
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	for k, val := range v.Headers {
		h.Set(k, val)
	}
	body, err := base64.StdEncoding.DecodeString(v.Body)
	if err != nil {
		t.Fatal(err)
	}
	e, err := FromHTTP(h, body)
	if err != nil {
		t.Fatal(err)
	}
	b := Request(v.Method, v.URI)
	if c, _ := e.context(b); string(signingInput(c, body)) != v.SigningInput {
		t.Error("the signing input changed")
	}
	got, err := open(e, from.Public(), to, b, time.Unix(e.Timestamp, 0))
	if err != nil || string(got) != v.Plaintext {
		t.Errorf("got %q, %v; want %q", got, err, v.Plaintext)
	}
}

func FuzzFromHTTP(f *testing.F) {
	f.Add("key_a", "key_b", "1800000000", "AAAAAAAAAAAAAAAAAAAAAAAAAA", "AAAA", []byte("body"))
	server, err := GenerateKey()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, sender, recipient, ts, nonce, sig string, body []byte) {
		h := http.Header{headerSender: {sender}, headerRecipient: {recipient}, headerTimestamp: {ts}, headerNonce: {nonce}, headerSignature: {sig}}
		e, err := FromHTTP(h, body)
		if err != nil {
			return
		}
		e.SenderKey = server.Public().ID()
		if _, err := e.Verify(server.Public(), binding, now); err == nil {
			t.Error("a forged message was accepted")
		}
	})
}
