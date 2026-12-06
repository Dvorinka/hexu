//go:build dbtest

package api

import (
	"context"
	"os"
	"sync"
	"testing"

	"github.com/dvorinka/hexu/internal/store"
)

var (
	apiDBTestOnce  sync.Once
	apiDBTestStore *store.Store
	apiDBTestErr   error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if apiDBTestStore != nil {
		apiDBTestStore.Close()
	}
	os.Exit(code)
}

func openAPIDBTestStore(t *testing.T) (*store.Store, context.Context) {
	t.Helper()
	dsn := os.Getenv("DATABASE_URL_TEST")
	if dsn == "" {
		t.Skip("DATABASE_URL_TEST is not set")
	}
	ctx := context.Background()
	apiDBTestOnce.Do(func() {
		st, err := store.Open(ctx, dsn)
		if err != nil {
			apiDBTestErr = err
			return
		}
		if err := st.Migrate(ctx, dsn); err != nil {
			st.Close()
			apiDBTestErr = err
			return
		}
		apiDBTestStore = st
	})
	if apiDBTestErr != nil {
		t.Fatalf("open/migrate test database: %v", apiDBTestErr)
	}
	return apiDBTestStore, ctx
}
