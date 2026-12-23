// Command gateway runs the partner gateway and manages its partners.
package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/aamfahrur/secure-partner-gateway/internal/gateway"
	"github.com/aamfahrur/secure-partner-gateway/internal/httpapi"
	"github.com/aamfahrur/secure-partner-gateway/internal/webhook"
	"github.com/aamfahrur/secure-partner-gateway/secure"
)

const usage = `usage: gateway [command]

  serve                               run the gateway (the default)
  keygen                              print a new key pair
  partner-add NAME PUBLIC_KEY [URL]   register a partner and its webhook URL
  key-add PARTNER_ID PUBLIC_KEY       add a second key, to rotate
  key-revoke KEY_ID                   stop accepting a key

serve needs DATABASE_URL and SERVER_KEYS. The other commands except keygen need
DATABASE_URL`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "gateway:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	command := "serve"
	if len(args) > 0 {
		command, args = args[0], args[1:]
	}
	if command == "keygen" {
		return keygen()
	}
	limits, ok := map[string][2]int{"serve": {0, 0}, "partner-add": {2, 3}, "key-add": {2, 2}, "key-revoke": {1, 1}}[command]
	if !ok || len(args) < limits[0] || len(args) > limits[1] {
		return errors.New(usage)
	}

	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		return errors.New("DATABASE_URL is required")
	}
	db, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()
	store := gateway.New(db)
	if err := store.Migrate(ctx); err != nil {
		return err
	}
	insecure := os.Getenv("ALLOW_INSECURE_WEBHOOKS") == "true"

	switch command {
	case "partner-add":
		key, err := secure.ParsePublicKey(args[1])
		if err != nil {
			return err
		}
		var url string
		if len(args) == 3 {
			url = args[2]
			if err := webhook.CheckURL(url, insecure); err != nil {
				return err
			}
		}
		id, err := store.AddPartner(ctx, args[0], key, url)
		if err != nil {
			return err
		}
		fmt.Println(id)
		return nil
	case "key-add":
		key, err := secure.ParsePublicKey(args[1])
		if err != nil {
			return err
		}
		return store.AddKey(ctx, args[0], key)
	case "key-revoke":
		return store.RevokeKey(ctx, args[0])
	default:
		return serve(ctx, store, insecure)
	}
}

func keygen() error {
	key, err := secure.GenerateKey()
	if err != nil {
		return err
	}
	secret, err := key.Secret()
	if err != nil {
		return err
	}
	fmt.Printf("ID:      %s\nPublic:  %s\nSecret:  %s\n", key.Public().ID(), key.Public(), secret)
	return nil
}

func serve(ctx context.Context, store *gateway.Store, insecure bool) error {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	var keys []*secure.PrivateKey
	for s := range strings.SplitSeq(os.Getenv("SERVER_KEYS"), ",") {
		key, err := secure.ParsePrivateKey(s)
		if err != nil {
			return fmt.Errorf("SERVER_KEYS (create one with keygen): %w", err)
		}
		log.Info("accepting requests for key", "id", key.Public().ID(), "public_key", key.Public().String())
		keys = append(keys, key)
	}

	srv := &http.Server{
		Addr:              cmp.Or(os.Getenv("ADDR"), ":8080"),
		Handler:           httpapi.New(store, httpapi.NewKeyring(keys...), log),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    16 << 10,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13},
	}
	certFile, keyFile := os.Getenv("TLS_CERT_FILE"), os.Getenv("TLS_KEY_FILE")
	if (certFile == "") != (keyFile == "") {
		return errors.New("set both TLS_CERT_FILE and TLS_KEY_FILE, or neither")
	}
	if insecure {
		log.Warn("webhooks may use plain HTTP and private addresses; do not use this in production")
	}

	// Webhooks are signed with the first key.
	sender := webhook.NewSender(store, keys[0], insecure, log)
	workers, stopWorkers := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() { stopWorkers(); wg.Wait() }()
	wg.Go(func() {
		poll(workers, log, "process messages", time.Second, func(ctx context.Context) (bool, error) {
			return store.ProcessNext(ctx, gateway.Echo) // replace Echo with real work
		})
	})
	for range 4 {
		wg.Go(func() { poll(workers, log, "send webhooks", time.Second, sender.SendNext) })
	}
	wg.Go(func() {
		poll(workers, log, "purge nonces", time.Minute, func(ctx context.Context) (bool, error) {
			_, err := store.PurgeNonces(ctx)
			return false, err
		})
	})

	srvErr := make(chan error, 1)
	go func() {
		if certFile != "" {
			srvErr <- srv.ListenAndServeTLS(certFile, keyFile)
		} else {
			srvErr <- srv.ListenAndServe()
		}
	}()
	log.Info("gateway started", "addr", srv.Addr, "tls", certFile != "")

	select {
	case err := <-srvErr:
		return err
	case <-ctx.Done():
		log.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx) // lets requests in flight finish
	}
}

// poll calls work until ctx ends, and pauses whenever there is nothing to do.
func poll(ctx context.Context, log *slog.Logger, name string, pause time.Duration, work func(context.Context) (bool, error)) {
	for ctx.Err() == nil {
		more, err := work(ctx)
		if err != nil && ctx.Err() == nil {
			log.Error(name, "error", err)
		}
		if more && err == nil {
			continue
		}
		select {
		case <-ctx.Done():
		case <-time.After(pause):
		}
	}
}
