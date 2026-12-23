package secure

import (
	"encoding/base64"
	"net/http"
	"strconv"
)

// ContentType is the media type of an encrypted body.
const ContentType = "application/vnd.spg.encrypted"

const (
	headerSender    = "Spg-Sender-Key"
	headerRecipient = "Spg-Recipient-Key"
	headerTimestamp = "Spg-Timestamp"
	headerNonce     = "Spg-Nonce"
	headerSignature = "Spg-Signature"
)

// SetHeaders writes everything but the body to HTTP headers.
func (e *Envelope) SetHeaders(h http.Header) {
	h.Set("Content-Type", ContentType)
	h.Set(headerSender, e.SenderKey)
	h.Set(headerRecipient, e.RecipientKey)
	h.Set(headerTimestamp, strconv.FormatInt(e.Timestamp, 10))
	h.Set(headerNonce, e.Nonce)
	h.Set(headerSignature, base64.StdEncoding.EncodeToString(e.Signature))
}

// FromHTTP reads an envelope from HTTP headers and a body. The result is
// untrusted until it is verified.
func FromHTTP(h http.Header, body []byte) (*Envelope, error) {
	var v [5]string
	for i, name := range []string{headerSender, headerRecipient, headerTimestamp, headerNonce, headerSignature} {
		values := h.Values(name)
		// Repeated headers are refused: a proxy might read a different one.
		if len(values) != 1 || values[0] == "" || len(values[0]) > 128 {
			return nil, ErrMalformed
		}
		v[i] = values[0]
	}
	timestamp, err := strconv.ParseInt(v[2], 10, 64)
	if err != nil {
		return nil, ErrMalformed
	}
	signature, err := base64.StdEncoding.DecodeString(v[4])
	if err != nil {
		return nil, ErrMalformed
	}
	if len(v[3]) < 22 { // 128 bits in base64
		return nil, ErrMalformed
	}
	return &Envelope{
		SenderKey: v[0], RecipientKey: v[1], Timestamp: timestamp, Nonce: v[3],
		Signature: signature, Body: body,
	}, nil
}
