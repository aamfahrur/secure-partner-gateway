// Command demo runs two servers, attacks the traffic between them, and shows
// what happens. It uses its own schema in the database and drops it.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/aamfahrur/secure-partner-gateway/client"
	"github.com/aamfahrur/secure-partner-gateway/internal/gateway"
	"github.com/aamfahrur/secure-partner-gateway/internal/httpapi"
	"github.com/aamfahrur/secure-partner-gateway/internal/webhook"
	"github.com/aamfahrur/secure-partner-gateway/secure"
)

func main() {
	if err := run(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, "\ndemo:", err)
		os.Exit(1)
	}
}

// attacker controls the network between the two servers.
type attacker struct {
	request func(*http.Request, []byte) []byte
	header  http.Header // of the last request
	body    []byte
}

func (a *attacker) RoundTrip(r *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	a.header, a.body = r.Header.Clone(), bytes.Clone(body)
	if a.request != nil {
		body = a.request(r, body)
	}
	r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	return http.DefaultTransport.RoundTrip(r)
}

func run(ctx context.Context) error {
	cfg, err := pgxpool.ParseConfig(os.Getenv("DATABASE_URL"))
	if err != nil {
		return err
	}
	schema := "demo_" + strings.ToLower(rand.Text())
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	db, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		return err
	}
	defer db.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
	store := gateway.New(db)
	if err := store.Migrate(ctx); err != nil {
		return err
	}

	serverKey, err := secure.GenerateKey()
	if err != nil {
		return err
	}
	partnerKey, err := secure.GenerateKey()
	if err != nil {
		return err
	}
	quiet := slog.New(slog.DiscardHandler)
	api := httptest.NewServer(httpapi.New(store, httpapi.NewKeyring(serverKey), quiet))
	defer api.Close()
	var event client.Event
	receiver := httptest.NewServer(client.WebhookHandler(serverKey.Public(),
		func(_ context.Context, e client.Event) error { event = e; return nil }, partnerKey))
	defer receiver.Close()

	_, err = store.AddPartner(ctx, "Server A", partnerKey.Public(), receiver.URL+"/hook")
	if err != nil {
		return err
	}
	network := &attacker{}
	partner, err := client.New(api.URL, partnerKey, serverKey.Public(), &http.Client{Transport: network})
	if err != nil {
		return err
	}

	const text = "The meeting is at nine"
	send := func(c *client.Client, id string) error {
		_, err := c.Send(ctx, id, "note", map[string]string{"text": text})
		return err
	}
	// expect prints a result and fails the demo if a defence did not hold.
	expect := func(attack, result string, held bool, stored int) error {
		var got int
		if err := db.QueryRow(ctx, `SELECT count(*) FROM messages`).Scan(&got); err != nil {
			return err
		}
		verdict := "ok  "
		if !held || got != stored {
			verdict = "FAIL"
		}
		fmt.Printf("%s  %-44s %s; messages stored: %d\n", verdict, attack, result, got)
		if verdict == "FAIL" {
			return fmt.Errorf("%s: a defence did not hold", attack)
		}
		return nil
	}
	rejected := func(err error) bool {
		network.request = nil
		return errors.Is(err, client.ErrUntrustedReply)
	}

	fmt.Print("Server A sends Server B a message. An attacker controls the network.\n\n")
	fmt.Printf("Server A sends:    {"+`"message_id":"note-1","type":"note","data":{"text":%q}`+"}\n", text)
	if err := send(partner, "note-1"); err != nil {
		return err
	}
	header, body := network.header, network.body
	fmt.Printf("The network sees:  %x... (%d bytes)\n\n", body[:40], len(body))
	if err := expect("The honest message", "accepted", !bytes.Contains(body, []byte("meeting")), 1); err != nil {
		return err
	}

	network.request = func(_ *http.Request, b []byte) []byte { b[len(b)-1] ^= 1; return b }
	if err := expect("Change one bit on the way", "rejected", rejected(send(partner, "note-2")), 1); err != nil {
		return err
	}
	network.request = func(r *http.Request, b []byte) []byte { r.URL.Path = "/v1/messages/status"; return b }
	if err := expect("Redirect it to another endpoint", "rejected", rejected(send(partner, "note-3")), 1); err != nil {
		return err
	}

	// The attacker has their own key, but names Server A as the sender.
	attackerKey, err := secure.GenerateKey()
	if err != nil {
		return err
	}
	impostor, err := client.New(api.URL, attackerKey, serverKey.Public(), &http.Client{Transport: network})
	if err != nil {
		return err
	}
	network.request = func(r *http.Request, b []byte) []byte {
		r.Header.Set("Spg-Sender-Key", partnerKey.Public().ID())
		return b
	}
	if err := expect("Pretend to be Server A", "rejected", rejected(send(impostor, "note-4")), 1); err != nil {
		return err
	}

	replays := 0
	for range 10 {
		req, err := http.NewRequest(http.MethodPost, api.URL+"/v1/messages", bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header = header
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusConflict {
			replays++
		}
	}
	if err := expect("Send a recording of it 10 times", fmt.Sprintf("%d rejected", replays), replays == 10, 1); err != nil {
		return err
	}

	// The recorder above is not safe for parallel use, so this client skips it.
	direct, err := client.New(api.URL, partnerKey, serverKey.Public(), nil)
	if err != nil {
		return err
	}
	var answered atomic.Int32
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			if send(direct, "note-5") == nil {
				answered.Add(1)
			}
		})
	}
	wg.Wait()
	if err := expect("Server A retries one message 100 times", fmt.Sprintf("%d answered, stored once", answered.Load()),
		answered.Load() == 100, 2); err != nil {
		return err
	}

	if _, err := store.ProcessNext(ctx, gateway.Echo); err != nil {
		return err
	}
	if _, err := webhook.NewSender(store, serverKey, true, quiet).SendNext(ctx); err != nil {
		return err
	}
	if err := expect("Server B sends the result as a webhook", event.Data.ID+" is "+event.Data.Status,
		event.Data.ID == "note-1" && event.Data.Status == "processed", 2); err != nil {
		return err
	}
	resp, err := http.Post(receiver.URL+"/hook", "application/json", strings.NewReader(`{"event_id":"fake"}`))
	if err != nil {
		return err
	}
	resp.Body.Close()
	return expect("Send Server A a forged webhook", "rejected", resp.StatusCode == http.StatusUnauthorized, 2)
}
