CREATE TABLE partners (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    webhook_url TEXT,
    active      BOOLEAN NOT NULL DEFAULT true,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Only public keys are stored, so a leaked database cannot sign as a partner.
CREATE TABLE partner_keys (
    id         TEXT PRIMARY KEY, -- fingerprint of public_key
    partner_id TEXT NOT NULL REFERENCES partners (id),
    public_key TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ
);
CREATE INDEX partner_keys_active ON partner_keys (partner_id, created_at) WHERE revoked_at IS NULL;

CREATE TABLE used_nonces (
    key_id     TEXT NOT NULL,
    nonce      TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (key_id, nonce)
);
CREATE INDEX used_nonces_expiry ON used_nonces (expires_at);

CREATE TABLE messages (
    id           TEXT PRIMARY KEY,
    partner_id   TEXT NOT NULL REFERENCES partners (id),
    message_id   TEXT NOT NULL, -- chosen by the partner
    type         TEXT NOT NULL,
    data         JSON NOT NULL, -- JSON and not JSONB, to keep the text as it was sent
    status       TEXT NOT NULL DEFAULT 'received' CHECK (status IN ('received', 'processed', 'failed')),
    result       JSON,
    error        TEXT,
    received_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    processed_at TIMESTAMPTZ,
    CONSTRAINT messages_once UNIQUE (partner_id, message_id),
    CONSTRAINT processed_has_time CHECK ((status = 'received') = (processed_at IS NULL)),
    CONSTRAINT failed_has_error CHECK ((status = 'failed') = (error IS NOT NULL))
);
CREATE INDEX messages_waiting ON messages (received_at) WHERE status = 'received';

-- Written in the same transaction as the message's result, so neither can exist
-- without the other.
CREATE TABLE webhook_outbox (
    id              TEXT PRIMARY KEY, -- the event ID, the same on every attempt
    partner_id      TEXT NOT NULL REFERENCES partners (id),
    payload         BYTEA NOT NULL,
    attempts        INT NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    delivered_at    TIMESTAMPTZ,
    failed_at       TIMESTAMPTZ,
    last_error      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX webhook_outbox_due ON webhook_outbox (next_attempt_at)
    WHERE delivered_at IS NULL AND failed_at IS NULL;
