// Package testdb gives each test its own PostgreSQL schema.
package testdb

import (
	"context"
	"crypto/rand"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/aamfahrur/secure-partner-gateway/internal/gateway"
)

// New returns a migrated store and its connection pool. It skips the test when
// TEST_DATABASE_URL is not set.
func New(t *testing.T) (*gateway.Store, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	schema := "test_" + strings.ToLower(rand.Text())

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.MaxConns = 20 // enough for requests to really overlap
	db, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	if _, err := db.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	})
	s := gateway.New(db)
	for range 2 { // the migrations must be safe to run again
		if err := s.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
	}
	return s, db
}
