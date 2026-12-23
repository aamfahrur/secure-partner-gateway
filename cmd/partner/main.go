// Command partner is an example partner built with the client SDK.
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/aamfahrur/secure-partner-gateway/client"
	"github.com/aamfahrur/secure-partner-gateway/secure"
)

const usage = `usage: partner COMMAND

  ping                    check the keys and the connection
  send ID TYPE JSON       send a message
  status ID               see what became of it
  listen ADDR             print webhooks as they arrive

Needs PARTNER_KEY (your secret) and GATEWAY_KEY (the gateway's public key).
GATEWAY_URL defaults to http://localhost:8082`

func main() {
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "partner:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	key, err := secure.ParsePrivateKey(os.Getenv("PARTNER_KEY"))
	if err != nil {
		return fmt.Errorf("PARTNER_KEY: %w", err)
	}
	server, err := secure.ParsePublicKey(os.Getenv("GATEWAY_KEY"))
	if err != nil {
		return fmt.Errorf("GATEWAY_KEY: %w", err)
	}
	c, err := client.New(cmp.Or(os.Getenv("GATEWAY_URL"), "http://localhost:8082"), key, server, nil)
	if err != nil {
		return err
	}

	switch command := args[0]; {
	case command == "ping" && len(args) == 1:
		id, err := c.Ping(ctx)
		if err != nil {
			return err
		}
		fmt.Println("connected as", id)
		return nil
	case command == "send" && len(args) == 4:
		if !json.Valid([]byte(args[3])) {
			return errors.New("the message is not valid JSON")
		}
		return show(c.Send(ctx, args[1], args[2], json.RawMessage(args[3])))
	case command == "status" && len(args) == 2:
		return show(c.Status(ctx, args[1]))
	case command == "listen" && len(args) == 2:
		srv := &http.Server{Addr: args[1], ReadTimeout: 10 * time.Second, Handler: client.WebhookHandler(server,
			func(_ context.Context, e client.Event) error { return show(e, nil) }, key)}
		return srv.ListenAndServe()
	}
	return errors.New(usage)
}

func show(v any, err error) error {
	if err != nil {
		return err
	}
	out, err := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(out))
	return err
}
