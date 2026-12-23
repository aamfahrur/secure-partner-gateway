// Package httpapi serves the partner API. Apart from the health check, every
// request must be encrypted and signed, and so is every reply to one.
package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/aamfahrur/secure-partner-gateway/internal/gateway"
	"github.com/aamfahrur/secure-partner-gateway/secure"
)

const maxBody = 64 << 10

// Keyring holds the gateway's own keys by ID. More than one can be active, so
// partners have time to switch to a new one.
type Keyring map[string]*secure.PrivateKey

// NewKeyring indexes keys by ID.
func NewKeyring(keys ...*secure.PrivateKey) Keyring {
	r := Keyring{}
	for _, k := range keys {
		r[k.Public().ID()] = k
	}
	return r
}

type api struct {
	store *gateway.Store
	keys  Keyring
	log   *slog.Logger
	now   func() time.Time
}

// New returns the API handler.
func New(store *gateway.Store, keys Keyring, log *slog.Logger) http.Handler {
	a := &api{store, keys, log, time.Now}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := store.Ping(r.Context()); err != nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, "ok\n")
	})
	// All are POST: identifiers stay in the encrypted body, out of URLs and logs.
	mux.HandleFunc("POST /v1/ping", a.secured(a.ping))
	mux.HandleFunc("POST /v1/messages", a.secured(a.receive))
	mux.HandleFunc("POST /v1/messages/status", a.secured(a.status))
	return mux
}

type errorBody struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func newError(code, message string) (e errorBody) {
	e.Error.Code, e.Error.Message = code, message
	return e
}

// reject answers a request whose sender is not proven. The reply is neither
// encrypted nor signed, because there is no trusted key to encrypt it to.
func reject(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(newError(code, message))
}

type operation func(ctx context.Context, partnerID string, body []byte) (status int, reply any, err error)

// secured authenticates and decrypts a request, runs op, and seals the reply.
// The order matters: nothing is stored before the signature is verified, and
// nothing is decrypted before the nonce is known to be new.
func (a *api) secured(op operation) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil {
			reject(w, http.StatusBadRequest, "unreadable_body", "The body is too large or incomplete.")
			return
		}
		env, err := secure.FromHTTP(r.Header, body)
		if err != nil {
			reject(w, http.StatusBadRequest, "malformed_envelope", "The Spg-* headers are missing or invalid.")
			return
		}
		log := a.log.With("sender_key", env.SenderKey, "path", r.URL.Path)
		own, ok := a.keys[env.RecipientKey]
		if !ok {
			reject(w, http.StatusBadRequest, "unknown_recipient", "The request is encrypted for a key this gateway does not have.")
			return
		}
		partnerID, partnerKey, err := a.store.PartnerByKey(ctx, env.SenderKey)
		if err != nil && !errors.Is(err, gateway.ErrNotFound) {
			log.Error("find partner", "error", err)
			reject(w, http.StatusInternalServerError, "internal", "Try again with the same message_id.")
			return
		}
		var verified *secure.Verified
		if err == nil {
			verified, err = env.Verify(partnerKey, secure.Request(r.Method, r.URL.RequestURI()), a.now())
		}
		if errors.Is(err, secure.ErrStale) {
			reject(w, http.StatusUnauthorized, "stale_timestamp", "The timestamp is more than 60 seconds off. Check your clock.")
			return
		} else if err != nil {
			// The reply does not say whether the key or the signature was wrong.
			log.Warn("request rejected", "reason", err)
			reject(w, http.StatusUnauthorized, "unauthorized", "The key is unknown or the signature is invalid.")
			return
		}

		// From here the sender is proven, so replies are sealed to it.
		status, reply := a.run(ctx, log, env, verified, own, partnerID, op)
		plaintext, err := json.Marshal(reply)
		if err == nil {
			env, err = secure.Seal(own, partnerKey, secure.Response(status, env.Nonce), plaintext, a.now())
		}
		if err != nil {
			log.Error("seal reply", "error", err)
			reject(w, http.StatusInternalServerError, "internal", "Try again with the same message_id.")
			return
		}
		env.SetHeaders(w.Header())
		w.WriteHeader(status)
		w.Write(env.Body)
	}
}

func (a *api) run(ctx context.Context, log *slog.Logger, env *secure.Envelope, v *secure.Verified,
	own *secure.PrivateKey, partnerID string, op operation) (int, any) {
	err := a.store.UseNonce(ctx, env.SenderKey, env.Nonce)
	var body []byte
	if err == nil {
		body, err = v.Open(own)
	}
	if err == nil {
		status, reply, opErr := op(ctx, partnerID, body)
		if opErr == nil {
			return status, reply
		}
		err = opErr
	}

	for _, known := range []struct {
		err    error
		status int
		code   string
	}{
		{gateway.ErrReplayed, http.StatusConflict, "replayed"},
		{secure.ErrDecrypt, http.StatusBadRequest, "undecryptable"},
		{errInvalid, http.StatusBadRequest, "invalid_request"},
		{gateway.ErrNotFound, http.StatusNotFound, "not_found"},
		{gateway.ErrIDConflict, http.StatusConflict, "id_conflict"},
	} {
		if errors.Is(err, known.err) {
			log.Warn("request refused", "partner", partnerID, "code", known.code)
			return known.status, newError(known.code, err.Error())
		}
	}
	log.Error("request failed", "partner", partnerID, "error", err)
	return http.StatusInternalServerError, newError("internal", "try again with the same message_id")
}

var (
	errInvalid = errors.New("invalid request")
	identifier = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

func decode(body []byte, into any) error {
	if !utf8.Valid(body) {
		return errInvalid
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(into); err != nil {
		return errInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return errInvalid
	}
	return nil
}

// ping lets a partner check its keys and clock without sending anything.
func (a *api) ping(_ context.Context, partnerID string, body []byte) (int, any, error) {
	if err := decode(body, &struct{}{}); err != nil {
		return 0, nil, err
	}
	return http.StatusOK, map[string]any{"partner_id": partnerID, "time": a.now().UTC()}, nil
}

func (a *api) receive(ctx context.Context, partnerID string, body []byte) (int, any, error) {
	var m gateway.Message
	if err := decode(body, &m); err != nil {
		return 0, nil, err
	}
	if !identifier.MatchString(m.ID) || !identifier.MatchString(m.Type) || len(m.Data) == 0 {
		return 0, nil, errInvalid
	}
	receipt, created, err := a.store.Receive(ctx, partnerID, m)
	if created {
		return http.StatusCreated, receipt, err
	}
	return http.StatusOK, receipt, err
}

func (a *api) status(ctx context.Context, partnerID string, body []byte) (int, any, error) {
	var req struct {
		ID string `json:"message_id"`
	}
	if err := decode(body, &req); err != nil {
		return 0, nil, err
	}
	if !identifier.MatchString(req.ID) {
		return 0, nil, errInvalid
	}
	receipt, err := a.store.FindReceipt(ctx, partnerID, req.ID)
	return http.StatusOK, receipt, err
}
