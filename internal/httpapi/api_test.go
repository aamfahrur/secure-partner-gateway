package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/aamfahrur/secure-partner-gateway/client"
	"github.com/aamfahrur/secure-partner-gateway/internal/gateway"
	"github.com/aamfahrur/secure-partner-gateway/internal/httpapi"
	"github.com/aamfahrur/secure-partner-gateway/internal/testdb"
	"github.com/aamfahrur/secure-partner-gateway/internal/webhook"
	"github.com/aamfahrur/secure-partner-gateway/secure"
)

var ctx = context.Background()

// mitm sits between client and gateway. It can change both directions.
type mitm struct {
	request  func(*http.Request, []byte) []byte
	response func(*http.Response, []byte) []byte
	seen     []byte // everything that passed by, as a proxy would log it
}

func (m *mitm) RoundTrip(r *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(r.Body)
	m.seen = fmt.Append(m.seen, r.URL, r.Header, string(body))
	if m.request != nil {
		body = m.request(r, body)
	}
	r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ = io.ReadAll(resp.Body)
	m.seen = fmt.Append(m.seen, resp.Header, string(body))
	if m.response != nil {
		body = m.response(resp, body)
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}

type fixture struct {
	store     *gateway.Store
	db        *pgxpool.Pool
	url       string
	server    *secure.PrivateKey
	partner   *secure.PrivateKey
	partnerID string
	wire      *mitm
	client    *client.Client
	logs      *lockedBuffer
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func must[T any](v T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func setup(t *testing.T, webhookURL string) *fixture {
	t.Helper()
	store, db := testdb.New(t)
	f := &fixture{store: store, db: db, wire: &mitm{}, logs: &lockedBuffer{},
		server: must(secure.GenerateKey())(t), partner: must(secure.GenerateKey())(t)}
	f.partnerID = must(store.AddPartner(ctx, "Test", f.partner.Public(), webhookURL))(t)
	srv := httptest.NewServer(httpapi.New(store, httpapi.NewKeyring(f.server), slog.New(slog.NewJSONHandler(f.logs, nil))))
	t.Cleanup(srv.Close)
	f.url = srv.URL
	f.client = must(client.New(srv.URL, f.partner, f.server.Public(), &http.Client{Transport: f.wire}))(t)
	return f
}

func (f *fixture) wantStored(t *testing.T, want int) {
	t.Helper()
	var got int
	if err := f.db.QueryRow(ctx, `SELECT count(*) FROM messages`).Scan(&got); err != nil || got != want {
		t.Errorf("%d messages are stored, %v; want %d", got, err, want)
	}
}

var hello = map[string]string{"text": "a private greeting"}

func (f *fixture) send() (client.Receipt, error) { return f.client.Send(ctx, "m-1", "greeting", hello) }

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var e *client.APIError
	if !errors.As(err, &e) || e.Code != code {
		t.Errorf("got %v, want a signed %q error", err, code)
	}
}

func TestMessageFlow(t *testing.T) {
	f := setup(t, "")
	if id, err := f.client.Ping(ctx); err != nil || id != f.partnerID {
		t.Errorf("ping got %q, %v", id, err)
	}
	for range 2 { // the second is a retry
		if r, err := f.send(); err != nil || r.Status != "received" {
			t.Fatalf("got %+v, %v", r, err)
		}
	}
	f.wantStored(t, 1)
	if _, err := f.store.ProcessNext(ctx, gateway.Echo); err != nil {
		t.Fatal(err)
	}
	r, err := f.client.Status(ctx, "m-1")
	if err != nil || r.Status != "processed" || string(r.Result) != `{"echo":{"text":"a private greeting"}}` {
		t.Errorf("got %+v with result %s, %v", r, r.Result, err)
	}
	for _, private := range []string{"a private greeting", "greeting", "m-1", "processed", f.partnerID} {
		if bytes.Contains(f.wire.seen, []byte(private)) {
			t.Errorf("%q is visible to a proxy", private)
		}
	}
}

func TestSignedErrors(t *testing.T) {
	f := setup(t, "")
	_, err := f.client.Status(ctx, "missing")
	wantCode(t, err, "not_found")
	for _, id := range []string{"", "'; DROP TABLE messages", strings.Repeat("a", 65)} {
		_, err = f.client.Send(ctx, id, "greeting", hello)
		wantCode(t, err, "invalid_request")
	}
	_, err = f.client.Send(ctx, "bad-text", "greeting", json.RawMessage("\"\xff\""))
	if err == nil {
		t.Error("accepted text that is not UTF-8")
	}
	if _, err := f.send(); err != nil {
		t.Fatal(err)
	}
	_, err = f.client.Send(ctx, "m-1", "greeting", "something else")
	wantCode(t, err, "id_conflict")
	f.wantStored(t, 1)
}

func TestRequestTampering(t *testing.T) {
	f := setup(t, "")
	for name, attack := range map[string]func(*http.Request, []byte) []byte{
		"body":      func(_ *http.Request, b []byte) []byte { b[len(b)-1] ^= 1; return b },
		"endpoint":  func(r *http.Request, b []byte) []byte { r.URL.Path = "/v1/ping"; return b },
		"query":     func(r *http.Request, b []byte) []byte { r.URL.RawQuery = "x=1"; return b },
		"signature": func(r *http.Request, b []byte) []byte { r.Header.Del("Spg-Signature"); return b },
		"nonce":     func(r *http.Request, b []byte) []byte { r.Header.Set("Spg-Nonce", strings.Repeat("A", 26)); return b },
	} {
		f.wire.request = attack
		if _, err := f.send(); !errors.Is(err, client.ErrUntrustedReply) {
			t.Errorf("%s: got %v, want a rejection", name, err)
		}
	}
	f.wantStored(t, 0)
	var nonces int
	if err := f.db.QueryRow(ctx, `SELECT count(*) FROM used_nonces`).Scan(&nonces); err != nil || nonces != 0 {
		t.Errorf("unauthenticated requests stored %d nonces, %v", nonces, err)
	}
}

func TestReplayedRequestIsRejected(t *testing.T) {
	f := setup(t, "")
	var header http.Header
	var body []byte
	f.wire.request = func(r *http.Request, b []byte) []byte {
		header, body = r.Header.Clone(), bytes.Clone(b)
		return b
	}
	if _, err := f.send(); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		req := must(http.NewRequest("POST", f.url+"/v1/messages", bytes.NewReader(body)))(t)
		req.Header = header
		resp := must(http.DefaultClient.Do(req))(t)
		resp.Body.Close()
		if resp.StatusCode != http.StatusConflict {
			t.Errorf("replay got %s, want 409", resp.Status)
		}
	}
	f.wantStored(t, 1)
}

func TestResponseTampering(t *testing.T) {
	f := setup(t, "")
	var oldHeader http.Header
	var oldBody []byte
	f.wire.response = func(r *http.Response, b []byte) []byte {
		oldHeader, oldBody = r.Header.Clone(), bytes.Clone(b)
		return b
	}
	if _, err := f.client.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	for name, attack := range map[string]func(*http.Response, []byte) []byte{
		"answer with an older reply": func(r *http.Response, _ []byte) []byte { r.Header = oldHeader; return bytes.Clone(oldBody) },
		"change the status":          func(r *http.Response, b []byte) []byte { r.StatusCode = 500; return b },
		"change the body":            func(_ *http.Response, b []byte) []byte { b[40] ^= 1; return b },
		"fake a failure": func(r *http.Response, _ []byte) []byte {
			r.StatusCode, r.Header = 404, http.Header{"Content-Type": {"application/json"}}
			return []byte(`{"error":{"code":"not_found"}}`)
		},
	} {
		f.wire.response = attack
		if _, err := f.client.Ping(ctx); !errors.Is(err, client.ErrUntrustedReply) {
			t.Errorf("%s: got %v, want %v", name, err, client.ErrUntrustedReply)
		}
	}
}

func TestRevokedAndUnknownKeys(t *testing.T) {
	f := setup(t, "")
	stranger := must(client.New(f.url, must(secure.GenerateKey())(t), f.server.Public(), nil))(t)
	_, unknown := stranger.Ping(ctx)
	if err := f.store.RevokeKey(ctx, f.partner.Public().ID()); err != nil {
		t.Fatal(err)
	}
	_, revoked := f.client.Ping(ctx)
	if unknown == nil || revoked == nil || unknown.Error() != revoked.Error() {
		t.Errorf("want the same rejection, got %v and %v", unknown, revoked)
	}
}

func TestLogsHoldNoSecrets(t *testing.T) {
	f := setup(t, "")
	var signature string
	f.wire.request = func(r *http.Request, b []byte) []byte {
		signature = r.Header.Get("Spg-Signature")
		b[0] ^= 1
		return b
	}
	f.send()
	f.logs.mu.Lock()
	defer f.logs.mu.Unlock()
	logs := f.logs.b.String()
	if !strings.Contains(logs, "request rejected") {
		t.Error("the rejection was not logged")
	}
	if strings.Contains(logs, signature) || strings.Contains(logs, hello["text"]) {
		t.Errorf("logs contain request secrets: %s", logs)
	}
}

func TestWebhookRetriesWithTheSameEventID(t *testing.T) {
	var f *fixture
	var ids []string
	var got client.Event
	var h http.Handler
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	defer receiver.Close()
	f = setup(t, receiver.URL+"/hook?shop=1")
	h = client.WebhookHandler(f.server.Public(), func(_ context.Context, e client.Event) error {
		ids, got = append(ids, e.ID), e
		if len(ids) == 1 {
			return errors.New("busy")
		}
		return nil
	}, f.partner)

	if _, err := f.send(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.ProcessNext(ctx, gateway.Echo); err != nil {
		t.Fatal(err)
	}
	sender := webhook.NewSender(f.store, f.server, true, slog.New(slog.DiscardHandler))
	for range 2 {
		if sent, err := sender.SendNext(ctx); err != nil || !sent {
			t.Fatalf("sent=%v, %v", sent, err)
		}
		if _, err := f.db.Exec(ctx, `UPDATE webhook_outbox SET next_attempt_at = now()`); err != nil {
			t.Fatal(err)
		}
	}
	if sent, err := sender.SendNext(ctx); err != nil || sent {
		t.Errorf("a delivered event was sent again: %v", err)
	}
	if len(ids) != 2 || ids[0] != ids[1] {
		t.Errorf("event IDs are %v, want the same one twice", ids)
	}
	if got.Type != "message.processed" || got.Data.ID != "m-1" {
		t.Errorf("got %+v", got)
	}

	resp := must(http.Post(receiver.URL+"/hook?shop=1", "application/json", strings.NewReader(`{"event_id":"fake"}`)))(t)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || len(ids) != 2 {
		t.Errorf("a forged webhook got %s", resp.Status)
	}
}
