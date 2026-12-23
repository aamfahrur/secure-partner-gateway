package gateway_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/aamfahrur/secure-partner-gateway/internal/gateway"
	"github.com/aamfahrur/secure-partner-gateway/internal/testdb"
	"github.com/aamfahrur/secure-partner-gateway/secure"
)

var ctx = context.Background()

func newKey(t *testing.T) *secure.PublicKey {
	t.Helper()
	k, err := secure.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.Public()
}

func newPartner(t *testing.T, s *gateway.Store) string {
	t.Helper()
	id, err := s.AddPartner(ctx, "Test", newKey(t), "https://partner.example/hook")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func message(id string) gateway.Message {
	return gateway.Message{ID: id, Type: "greeting", Data: json.RawMessage(`{"text":"hello"}`)}
}

func count(t *testing.T, db *pgxpool.Pool, table string) (n int) {
	t.Helper()
	if err := db.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestSameMessageInParallelIsStoredOnce(t *testing.T) {
	s, db := testdb.New(t)
	p := newPartner(t, s)
	var created atomic.Int32
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			r, isNew, err := s.Receive(ctx, p, message("same"))
			if err != nil || r.Status != "received" {
				t.Errorf("got %+v, %v", r, err)
			}
			if isNew {
				created.Add(1)
			}
		})
	}
	wg.Wait()
	if created.Load() != 1 || count(t, db, "messages") != 1 {
		t.Errorf("created %d times and stored %d, want 1", created.Load(), count(t, db, "messages"))
	}
}

func TestMessageIDs(t *testing.T) {
	s, _ := testdb.New(t)
	p, other := newPartner(t, s), newPartner(t, s)
	if _, _, err := s.Receive(ctx, p, message("a")); err != nil {
		t.Fatal(err)
	}
	spaced := message("a")
	spaced.Data = json.RawMessage(`{ "text": "hello" }`)
	if _, isNew, err := s.Receive(ctx, p, spaced); err != nil || isNew {
		t.Errorf("the same message with other spacing: new=%v, %v", isNew, err)
	}
	data, kind := message("a"), message("a")
	data.Data, kind.Type = json.RawMessage(`{"text":"bye"}`), "farewell"
	for _, m := range []gateway.Message{data, kind} {
		if _, _, err := s.Receive(ctx, p, m); !errors.Is(err, gateway.ErrIDConflict) {
			t.Errorf("got %v, want %v", err, gateway.ErrIDConflict)
		}
	}
	if _, err := s.FindReceipt(ctx, other, "a"); !errors.Is(err, gateway.ErrNotFound) {
		t.Errorf("another partner can see the message: %v", err)
	}
	if _, isNew, err := s.Receive(ctx, other, message("a")); err != nil || !isNew {
		t.Errorf("partners share message IDs: %v", err)
	}
}

func TestEachMessageIsProcessedOnce(t *testing.T) {
	s, db := testdb.New(t)
	p := newPartner(t, s)
	for i := range 30 {
		m := message(fmt.Sprint("m-", i))
		if i == 0 {
			m.Type = "broken"
		}
		if _, _, err := s.Receive(ctx, p, m); err != nil {
			t.Fatal(err)
		}
	}
	var handled atomic.Int32
	handle := func(ctx context.Context, partnerID string, m gateway.Message) (any, error) {
		handled.Add(1)
		if m.Type == "broken" {
			return nil, errors.New("cannot do that")
		}
		return gateway.Echo(ctx, partnerID, m)
	}
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			for {
				if found, err := s.ProcessNext(ctx, handle); err != nil {
					t.Error(err)
					return
				} else if !found {
					return
				}
			}
		})
	}
	wg.Wait()
	if handled.Load() != 30 || count(t, db, "webhook_outbox") != 30 {
		t.Errorf("handled %d and queued %d webhooks, want 30", handled.Load(), count(t, db, "webhook_outbox"))
	}
	if r, err := s.FindReceipt(ctx, p, "m-0"); err != nil || r.Status != "failed" || r.Error != "cannot do that" {
		t.Errorf("got %+v, %v", r, err)
	}
	if r, err := s.FindReceipt(ctx, p, "m-1"); err != nil || r.Status != "processed" || string(r.Result) != `{"echo":{"text":"hello"}}` {
		t.Errorf("got %+v with result %s, %v", r, r.Result, err)
	}
}

func TestShutdownLeavesTheMessageWaiting(t *testing.T) {
	s, db := testdb.New(t)
	p := newPartner(t, s)
	if _, _, err := s.Receive(ctx, p, message("a")); err != nil {
		t.Fatal(err)
	}
	stopping, stop := context.WithCancel(ctx)
	_, err := s.ProcessNext(stopping, func(context.Context, string, gateway.Message) (any, error) {
		stop()
		return nil, stopping.Err()
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want %v", err, context.Canceled)
	}
	if r, err := s.FindReceipt(ctx, p, "a"); err != nil || r.Status != "received" || count(t, db, "webhook_outbox") != 0 {
		t.Errorf("got %+v, %v; want it still waiting", r, err)
	}
}

func TestNonceWorksOnce(t *testing.T) {
	s, _ := testdb.New(t)
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			switch err := s.UseNonce(ctx, "key", "nonce"); {
			case err == nil:
				accepted.Add(1)
			case !errors.Is(err, gateway.ErrReplayed):
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if accepted.Load() != 1 {
		t.Errorf("accepted %d times, want 1", accepted.Load())
	}
	if n, err := s.PurgeNonces(ctx); err != nil || n != 0 {
		t.Errorf("purged %d live nonces, %v", n, err)
	}
}

func TestKeyRotation(t *testing.T) {
	s, _ := testdb.New(t)
	first, second, third := newKey(t), newKey(t), newKey(t)
	p, err := s.AddPartner(ctx, "Rotating", first, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddKey(ctx, p, second); err != nil {
		t.Fatal(err)
	}
	for _, k := range []*secure.PublicKey{first, second} { // both work during the change
		if got, _, err := s.PartnerByKey(ctx, k.ID()); err != nil || got != p {
			t.Errorf("got %q, %v", got, err)
		}
	}
	if err := s.AddKey(ctx, p, third); !errors.Is(err, gateway.ErrTooManyKeys) {
		t.Errorf("got %v, want %v", err, gateway.ErrTooManyKeys)
	}
	if err := s.RevokeKey(ctx, first.ID()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.PartnerByKey(ctx, first.ID()); !errors.Is(err, gateway.ErrNotFound) {
		t.Errorf("a revoked key still works: %v", err)
	}
	if err := s.AddKey(ctx, p, first); err == nil {
		t.Error("a revoked key was registered again")
	}
}
