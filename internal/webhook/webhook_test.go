package webhook

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/aamfahrur/secure-partner-gateway/internal/gateway"
	"github.com/aamfahrur/secure-partner-gateway/secure"
)

func TestIsPublic(t *testing.T) {
	for addr, want := range map[string]bool{
		"8.8.8.8": true, "2606:4700::1111": true,
		"127.0.0.1": false, "10.0.0.1": false, "172.16.0.1": false, "192.168.1.1": false,
		"169.254.169.254": false, "100.64.0.1": false, "0.0.0.0": false, "255.255.255.255": false,
		"224.0.0.1": false, "::1": false, "::": false, "fe80::1": false, "fd00::1": false,
		"::ffff:127.0.0.1": false, "64:ff9b::7f00:1": false, "2002:7f00:1::": false,
	} {
		if got := isPublic(netip.MustParseAddr(addr)); got != want {
			t.Errorf("isPublic(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestCheckURL(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://a.example/hook": true, "http://a.example/hook": false, "ftp://a.example": false,
		"https://user:pass@a.example": false, "https:///x": false, "nonsense": false,
	} {
		if got := CheckURL(raw, false) == nil; got != want {
			t.Errorf("CheckURL(%q) accepted=%v, want %v", raw, got, want)
		}
	}
	if err := CheckURL("http://localhost/hook", true); err != nil {
		t.Error(err)
	}
}

// localhost is a host name that resolves to a private address, like an attacker's
// DNS name would. The connection itself has to be refused.
func TestSendRefusesPrivateAddresses(t *testing.T) {
	reached := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer srv.Close()
	k, err := secure.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	s := NewSender(nil, k, false, slog.New(slog.DiscardHandler))
	target := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1) + "/hook"
	err = s.send(context.Background(), &gateway.Webhook{URL: target, Key: k.Public()})
	if err == nil || !strings.Contains(err.Error(), "not a public address") || reached {
		t.Errorf("got %v, reached=%v; want the connection refused", err, reached)
	}
}
