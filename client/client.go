// Package client is the Go SDK for partners. It encrypts and signs requests,
// and accepts a reply only if the gateway signed it for that exact request.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aamfahrur/secure-partner-gateway/secure"
)

const maxBody = 1 << 20

// ErrUntrustedReply means the reply was not provably made by the gateway, so
// the outcome of the request is unknown. Send the message again with the same ID,
// or ask for its status. Do not assume that it failed.
var ErrUntrustedReply = errors.New("reply is not authenticated")

// APIError is an error that the gateway signed, so it can be relied on.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string { return fmt.Sprintf("%s (%d): %s", e.Code, e.Status, e.Message) }

// Client talks to the gateway as one partner.
type Client struct {
	base   *url.URL
	key    *secure.PrivateKey
	server *secure.PublicKey
	http   *http.Client
}

// New returns a client that signs with key and trusts only the server key, which
// must come from the gateway's operator over a trusted channel. If httpClient is
// nil, a client with a 30 second timeout is used.
func New(baseURL string, key *secure.PrivateKey, server *secure.PublicKey, httpClient *http.Client) (*Client, error) {
	base, err := url.Parse(strings.TrimSuffix(baseURL, "/"))
	if err != nil || base.Host == "" {
		return nil, errors.New("base URL is invalid")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &Client{base, key, server, httpClient}, nil
}

// Receipt says what became of a message: received, processed or failed.
type Receipt struct {
	ID          string          `json:"message_id"`
	Type        string          `json:"type"`
	Status      string          `json:"status"`
	Result      json.RawMessage `json:"result,omitempty"`
	Error       string          `json:"error,omitempty"`
	ReceivedAt  time.Time       `json:"received_at"`
	ProcessedAt *time.Time      `json:"processed_at,omitempty"`
}

// Ping checks that both sides accept each other's keys and clocks, and returns
// the ID the gateway knows this partner by.
func (c *Client) Ping(ctx context.Context) (partnerID string, err error) {
	var reply struct {
		PartnerID string `json:"partner_id"`
	}
	err = c.call(ctx, "/v1/ping", struct{}{}, &reply)
	return reply.PartnerID, err
}

// Send delivers a message. The caller chooses the ID, which must be unique per
// message. Repeating a call with the same arguments is safe: the message is
// processed once.
func (c *Client) Send(ctx context.Context, id, messageType string, data any) (r Receipt, err error) {
	err = c.call(ctx, "/v1/messages", map[string]any{"message_id": id, "type": messageType, "data": data}, &r)
	return r, err
}

// Status returns the receipt of a message sent earlier.
func (c *Client) Status(ctx context.Context, id string) (r Receipt, err error) {
	err = c.call(ctx, "/v1/messages/status", map[string]string{"message_id": id}, &r)
	return r, err
}

func (c *Client) call(ctx context.Context, path string, request, reply any) error {
	plaintext, err := json.Marshal(request)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base.JoinPath(path).String(), nil)
	if err != nil {
		return err
	}
	// Signed from req.URL, so that it is exactly what goes over the wire.
	sent, err := secure.Seal(c.key, c.server, secure.Request(req.Method, req.URL.RequestURI()), plaintext, time.Now())
	if err != nil {
		return err
	}
	req.Body = io.NopCloser(bytes.NewReader(sent.Body))
	req.ContentLength = int64(len(sent.Body))
	sent.SetHeaders(req.Header)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return err
	}

	plaintext, err = c.open(resp, body, sent.Nonce)
	if err != nil {
		// The gateway cannot sign a rejection of an unknown sender. Its text
		// helps with debugging, but anyone on the network could have written it.
		if resp.Header.Get("Content-Type") == "application/json" {
			return fmt.Errorf("%w: HTTP %d, claims %.200q", ErrUntrustedReply, resp.StatusCode, body)
		}
		return fmt.Errorf("%w: HTTP %d, %w", ErrUntrustedReply, resp.StatusCode, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e struct {
			Error struct{ Code, Message string }
		}
		if err := json.Unmarshal(plaintext, &e); err != nil {
			return fmt.Errorf("decode error reply: %w", err)
		}
		return &APIError{resp.StatusCode, e.Error.Code, e.Error.Message}
	}
	if err := json.Unmarshal(plaintext, reply); err != nil {
		return fmt.Errorf("decode reply: %w", err)
	}
	return nil
}

func (c *Client) open(resp *http.Response, body []byte, nonce string) ([]byte, error) {
	env, err := secure.FromHTTP(resp.Header, body)
	if err != nil {
		return nil, err
	}
	verified, err := env.Verify(c.server, secure.Response(resp.StatusCode, nonce), time.Now())
	if err != nil {
		return nil, err
	}
	return verified.Open(c.key)
}
