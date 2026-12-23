// Package webhook delivers queued events to partners.
package webhook

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"

	"github.com/aamfahrur/secure-partner-gateway/internal/gateway"
	"github.com/aamfahrur/secure-partner-gateway/secure"
)

const (
	timeout     = 10 * time.Second
	lease       = 30 * time.Second // longer than timeout, so no two workers send at once
	maxAttempts = 10
	firstRetry  = 5 * time.Second
	maxRetry    = time.Hour
)

// Sender delivers events, each encrypted to its partner and signed.
type Sender struct {
	store    *gateway.Store
	key      *secure.PrivateKey
	client   *http.Client
	insecure bool
	log      *slog.Logger
}

// NewSender returns a sender that signs with key. If insecure is true it also
// delivers over plain HTTP and to private addresses, for local development.
func NewSender(store *gateway.Store, key *secure.PrivateKey, insecure bool, log *slog.Logger) *Sender {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if !insecure {
		// This sees the address that is really being connected to. Checking the
		// host name earlier would let DNS answer differently the second time.
		dialer.Control = func(_, address string, _ syscall.RawConn) error {
			addr, err := netip.ParseAddrPort(address)
			if err != nil {
				return err
			}
			if !isPublic(addr.Addr()) {
				return fmt.Errorf("%s is not a public address", addr.Addr())
			}
			return nil
		}
	}
	return &Sender{store: store, key: key, insecure: insecure, log: log, client: &http.Client{
		Timeout: timeout,
		// No Proxy: a proxy would connect for us and bypass the check above.
		Transport: &http.Transport{
			DialContext: dialer.DialContext, TLSHandshakeTimeout: 5 * time.Second,
			MaxIdleConnsPerHost: 2, IdleConnTimeout: time.Minute, ForceAttemptHTTP2: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

var special = func() (p []netip.Prefix) {
	for _, s := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "fec0::/10",
	} {
		p = append(p, netip.MustParsePrefix(s))
	}
	return p
}()

// isPublic reports whether an address is on the public internet, which rules
// out this machine, its network and cloud metadata services.
func isPublic(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range special {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// CheckURL reports whether a webhook URL is acceptable.
func CheckURL(raw string, insecure bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return errors.New("webhook URL is invalid")
	}
	if u.Scheme != "https" && (!insecure || u.Scheme != "http") {
		return errors.New("webhook URL must use https")
	}
	return nil
}

// SendNext delivers one event that is due and reports whether there was one.
func (s *Sender) SendNext(ctx context.Context) (bool, error) {
	w, err := s.store.ClaimWebhook(ctx, lease)
	if err != nil || w == nil {
		return false, err
	}
	log := s.log.With("event", w.ID, "attempt", w.Attempts)
	err = s.send(ctx, w)
	if err == nil {
		log.Info("webhook delivered")
		return true, s.store.WebhookDelivered(ctx, w.ID)
	}
	if ctx.Err() != nil {
		return true, ctx.Err() // shutting down; the lease will expire
	}
	var retryIn time.Duration // zero gives up
	if w.Attempts < maxAttempts {
		retryIn = min(firstRetry<<(w.Attempts-1), maxRetry)
	}
	log.Warn("webhook failed", "error", err, "retry_in", retryIn.String())
	return true, s.store.WebhookFailed(ctx, w.ID, err.Error(), retryIn)
}

func (s *Sender) send(ctx context.Context, w *gateway.Webhook) error {
	if err := CheckURL(w.URL, s.insecure); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, nil)
	if err != nil {
		return err
	}
	// Sealed again on each attempt, because the timestamp has to be fresh.
	env, err := secure.Seal(s.key, w.Key, secure.Webhook(req.Method, req.URL.RequestURI()), w.Payload, time.Now())
	if err != nil {
		return err
	}
	env.SetHeaders(req.Header)
	req.Body = io.NopCloser(bytes.NewReader(env.Body))
	req.ContentLength = int64(len(env.Body))
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10)) // lets the connection be reused
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("partner answered %s", resp.Status)
	}
	return nil
}
