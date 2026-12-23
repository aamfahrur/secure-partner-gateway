package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Message is something one server tells another. The gateway does not look
// inside Data; that is up to the Handler.
type Message struct {
	ID   string          `json:"message_id"`
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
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

const receiptColumns = `message_id, type, status, result, COALESCE(error, ''), received_at, processed_at`

func scanReceipt(row pgx.Row, extra ...any) (r Receipt, err error) {
	var result []byte
	err = row.Scan(append([]any{&r.ID, &r.Type, &r.Status, &result, &r.Error, &r.ReceivedAt, &r.ProcessedAt}, extra...)...)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	r.Result = result
	return r, err
}

// Receive stores a message for processing. If the partner already sent the same
// message under this ID, nothing is stored and the existing receipt is returned.
func (s *Store) Receive(ctx context.Context, partnerID string, m Message) (r Receipt, created bool, err error) {
	var data bytes.Buffer
	if err := json.Compact(&data, m.Data); err != nil {
		return Receipt{}, false, err
	}
	// If the same ID is being inserted right now, this waits for the other
	// transaction to finish, so only one of them can store it.
	r, err = scanReceipt(s.db.QueryRow(ctx, `
		INSERT INTO messages (id, partner_id, message_id, type, data) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (partner_id, message_id) DO NOTHING RETURNING `+receiptColumns,
		newID("msg_"), partnerID, m.ID, m.Type, data.Bytes()))
	if !errors.Is(err, ErrNotFound) {
		return r, err == nil, err
	}
	var stored []byte
	r, err = scanReceipt(s.db.QueryRow(ctx, `SELECT `+receiptColumns+`, data FROM messages
		WHERE partner_id = $1 AND message_id = $2`, partnerID, m.ID), &stored)
	if err != nil {
		return Receipt{}, false, err
	}
	if r.Type != m.Type || !bytes.Equal(stored, data.Bytes()) {
		return Receipt{}, false, ErrIDConflict
	}
	return r, false, nil
}

// FindReceipt returns the receipt of one of the partner's own messages.
func (s *Store) FindReceipt(ctx context.Context, partnerID, messageID string) (Receipt, error) {
	return scanReceipt(s.db.QueryRow(ctx, `SELECT `+receiptColumns+` FROM messages
		WHERE partner_id = $1 AND message_id = $2`, partnerID, messageID))
}

// Event is the content of a webhook. Its ID is the same on every delivery
// attempt, so the receiver can recognise a repeat.
type Event struct {
	ID   string  `json:"event_id"`
	Type string  `json:"type"`
	Data Receipt `json:"data"`
}

// Handler does the actual work for a message and returns its result. An error
// marks the message as failed, and its text is sent to the partner.
//
// It runs while the message is locked. If the process dies before the result is
// committed, it runs again, so effects outside the database must be repeatable.
type Handler func(ctx context.Context, partnerID string, m Message) (result any, err error)

// Echo is the example handler. It returns what it was sent.
func Echo(_ context.Context, _ string, m Message) (any, error) {
	return map[string]any{"echo": m.Data}, nil
}

// ProcessNext handles the oldest waiting message and reports whether there was
// one. The result and the webhook about it are committed together.
func (s *Store) ProcessNext(ctx context.Context, handle Handler) (found bool, err error) {
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var id, partnerID string
		var m Message
		var data []byte
		err := tx.QueryRow(ctx, `SELECT id, partner_id, message_id, type, data FROM messages
			WHERE status = 'received' ORDER BY received_at LIMIT 1 FOR UPDATE SKIP LOCKED`).
			Scan(&id, &partnerID, &m.ID, &m.Type, &data)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		found = true
		m.Data = data

		status, reason := "processed", ""
		var result []byte
		value, err := handle(ctx, partnerID, m)
		if err == nil {
			result, err = json.Marshal(value)
		}
		if ctx.Err() != nil {
			return ctx.Err() // shutting down says nothing about the message
		}
		if err != nil {
			status, reason, result = "failed", err.Error(), nil
		}
		receipt, err := scanReceipt(tx.QueryRow(ctx, `
			UPDATE messages SET status = $2, result = $3, error = CASE WHEN $2 = 'failed' THEN $4 END, processed_at = now()
			WHERE id = $1 RETURNING `+receiptColumns, id, status, result, reason))
		if err != nil {
			return err
		}

		var notify bool
		if err := tx.QueryRow(ctx, `SELECT webhook_url IS NOT NULL FROM partners WHERE id = $1`,
			partnerID).Scan(&notify); err != nil || !notify {
			return err
		}
		event := Event{ID: newID("evt_"), Type: "message." + status, Data: receipt}
		payload, err := json.Marshal(event)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO webhook_outbox (id, partner_id, payload) VALUES ($1, $2, $3)`,
			event.ID, partnerID, payload)
		return err
	})
	return found && err == nil, err
}
