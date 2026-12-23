package client

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/aamfahrur/secure-partner-gateway/secure"
)

// Event is a webhook from the gateway. The same event can arrive more than once,
// so record its ID and ignore repeats.
type Event struct {
	ID   string  `json:"event_id"`
	Type string  `json:"type"` // message.processed or message.failed
	Data Receipt `json:"data"`
}

// WebhookHandler verifies and decrypts webhooks and passes them to handle. If
// handle returns an error, the gateway will send the event again later.
//
// The gateway encrypts to the newest key, so during a key rotation both the old
// and the new key should be given.
func WebhookHandler(server *secure.PublicKey, handle func(context.Context, Event) error, keys ...*secure.PrivateKey) http.Handler {
	own := map[string]*secure.PrivateKey{}
	for _, k := range keys {
		own[k.Public().ID()] = k
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil {
			http.Error(w, "unreadable body", http.StatusBadRequest)
			return
		}
		event, err := openEvent(r, body, server, own)
		if err != nil {
			http.Error(w, "webhook rejected", http.StatusUnauthorized)
			return
		}
		if err := handle(r.Context(), event); err != nil {
			http.Error(w, "webhook not processed", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

func openEvent(r *http.Request, body []byte, server *secure.PublicKey, own map[string]*secure.PrivateKey) (event Event, err error) {
	env, err := secure.FromHTTP(r.Header, body)
	if err != nil {
		return event, err
	}
	verified, err := env.Verify(server, secure.Webhook(r.Method, r.URL.RequestURI()), time.Now())
	if err != nil {
		return event, err
	}
	key, ok := own[env.RecipientKey]
	if !ok {
		return event, secure.ErrWrongKey
	}
	plaintext, err := verified.Open(key)
	if err != nil {
		return event, err
	}
	return event, json.Unmarshal(plaintext, &event)
}
