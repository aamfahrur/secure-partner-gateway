// Package gateway stores partners, their keys and the messages they send.
package gateway

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/aamfahrur/secure-partner-gateway/secure"
)

var (
	ErrNotFound    = errors.New("not found")
	ErrReplayed    = errors.New("nonce was already used")
	ErrTooManyKeys = errors.New("partner already has two active keys; revoke one first")
	ErrIDConflict  = errors.New("message ID was already used for a different message")
)

// Store is the gateway's PostgreSQL database.
type Store struct{ db *pgxpool.Pool }

// New returns a store that uses db.
func New(db *pgxpool.Pool) *Store { return &Store{db} }

// Ping checks that the database is reachable.
func (s *Store) Ping(ctx context.Context) error { return s.db.Ping(ctx) }

func newID(prefix string) string { return prefix + strings.ToLower(rand.Text()) }

// violates reports whether err is a violation of the named constraint.
func violates(err error, constraint string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.ConstraintName == constraint
}

// AddPartner registers a partner and returns its ID.
// An empty webhookURL means the partner gets no webhooks.
func (s *Store) AddPartner(ctx context.Context, name string, key *secure.PublicKey, webhookURL string) (string, error) {
	id := newID("ptr_")
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO partners (id, name, webhook_url) VALUES ($1, $2, NULLIF($3, ''))`,
			id, name, webhookURL); err != nil {
			return err
		}
		return insertKey(ctx, tx, id, key)
	})
	return id, err
}

func insertKey(ctx context.Context, tx pgx.Tx, partnerID string, key *secure.PublicKey) error {
	_, err := tx.Exec(ctx, `INSERT INTO partner_keys (id, partner_id, public_key) VALUES ($1, $2, $3)`,
		key.ID(), partnerID, key.String())
	if violates(err, "partner_keys_pkey") {
		return errors.New("key is already registered, or was revoked")
	}
	return err
}

// AddKey gives a partner a second active key, so it can rotate without downtime.
func (s *Store) AddKey(ctx context.Context, partnerID string, key *secure.PublicKey) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		// The lock keeps two calls from both counting one key.
		err := tx.QueryRow(ctx, `SELECT id FROM partners WHERE id = $1 FOR UPDATE`, partnerID).Scan(&partnerID)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		var active int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM partner_keys WHERE partner_id = $1 AND revoked_at IS NULL`,
			partnerID).Scan(&active); err != nil {
			return err
		}
		if active >= 2 {
			return ErrTooManyKeys
		}
		return insertKey(ctx, tx, partnerID, key)
	})
}

// RevokeKey makes a partner's key unusable from the next request on.
func (s *Store) RevokeKey(ctx context.Context, keyID string) error {
	tag, err := s.db.Exec(ctx, `UPDATE partner_keys SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, keyID)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// PartnerByKey finds the active partner that owns an active key.
func (s *Store) PartnerByKey(ctx context.Context, keyID string) (partnerID string, key *secure.PublicKey, err error) {
	var encoded string
	err = s.db.QueryRow(ctx, `
		SELECT p.id, k.public_key FROM partner_keys k JOIN partners p ON p.id = k.partner_id
		WHERE k.id = $1 AND k.revoked_at IS NULL AND p.active`, keyID).Scan(&partnerID, &encoded)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, ErrNotFound
	} else if err != nil {
		return "", nil, err
	}
	key, err = secure.ParsePublicKey(encoded)
	return partnerID, key, err
}

// UseNonce records a nonce, or returns ErrReplayed if the key used it before.
// Call it only after the signature is verified, or anyone could burn nonces.
func (s *Store) UseNonce(ctx context.Context, keyID, nonce string) error {
	// A message is accepted for at most twice MaxSkew. The rest is margin for a
	// difference between the clocks of the service and the database.
	tag, err := s.db.Exec(ctx, `
		INSERT INTO used_nonces (key_id, nonce, expires_at) VALUES ($1, $2, now() + $3) ON CONFLICT DO NOTHING`,
		keyID, nonce, 10*secure.MaxSkew)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrReplayed
	}
	return err
}

// PurgeNonces deletes nonces that are too old to be replayed.
func (s *Store) PurgeNonces(ctx context.Context) (int64, error) {
	tag, err := s.db.Exec(ctx, `DELETE FROM used_nonces WHERE expires_at < now()`)
	return tag.RowsAffected(), err
}

// Webhook is an event that is due for delivery.
type Webhook struct {
	ID       string
	URL      string
	Payload  []byte
	Attempts int // including this one
	Key      *secure.PublicKey
}

// ClaimWebhook returns the next event that is due, or nil. Unless it is
// finished, it becomes due again after lease, so a crash loses nothing.
func (s *Store) ClaimWebhook(ctx context.Context, lease time.Duration) (*Webhook, error) {
	var w Webhook
	var key string
	err := s.db.QueryRow(ctx, `
		UPDATE webhook_outbox o SET attempts = o.attempts + 1, next_attempt_at = now() + $1
		FROM (
			SELECT w.id, p.webhook_url, k.public_key
			FROM webhook_outbox w
			JOIN partners p ON p.id = w.partner_id AND p.active AND p.webhook_url IS NOT NULL
			CROSS JOIN LATERAL (SELECT public_key FROM partner_keys
				WHERE partner_id = p.id AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1) k
			WHERE w.delivered_at IS NULL AND w.failed_at IS NULL AND w.next_attempt_at <= now()
			ORDER BY w.next_attempt_at LIMIT 1 FOR UPDATE OF w SKIP LOCKED
		) due
		WHERE o.id = due.id
		RETURNING o.id, due.webhook_url, o.payload, o.attempts, due.public_key`, lease).
		Scan(&w.ID, &w.URL, &w.Payload, &w.Attempts, &key)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("claim webhook: %w", err)
	}
	w.Key, err = secure.ParsePublicKey(key)
	return &w, err
}

// WebhookDelivered records that the partner accepted an event.
func (s *Store) WebhookDelivered(ctx context.Context, id string) error {
	_, err := s.db.Exec(ctx, `UPDATE webhook_outbox SET delivered_at = now(), last_error = NULL WHERE id = $1`, id)
	return err
}

// WebhookFailed schedules another attempt, or gives up if retryIn is zero.
func (s *Store) WebhookFailed(ctx context.Context, id, reason string, retryIn time.Duration) error {
	_, err := s.db.Exec(ctx, `
		UPDATE webhook_outbox SET last_error = $2, next_attempt_at = now() + $3::interval,
			failed_at = CASE WHEN $4 THEN now() END
		WHERE id = $1 AND delivered_at IS NULL`, id, reason, retryIn, retryIn == 0)
	return err
}
