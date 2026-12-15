//go:build dbtest

package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/secrets"
	"github.com/dvorinka/hexu/internal/store"
)

// TestScheduledSIEMFlushDB proves the leader-tick scheduled flush delivers
// pending audit events to enabled sinks, respects the disabled-interval
// kill switch, gates repeat ticks inside the interval, and never touches
// disabled sinks.
func TestScheduledSIEMFlushDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var bodies []string
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer collector.Close()
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(bodies)
	}

	ct, nonce, err := cipher.Encrypt("siem-secret-value")
	if err != nil {
		t.Fatal(err)
	}
	sink, err := st.CreateSIEMSink(ctx, store.SIEMSink{
		OrgID: owner.OrgID, Name: "scheduled-wh", Mode: "webhook", Endpoint: collector.URL,
		SecretCT: ct, SecretNonce: nonce, Enabled: true,
	})
	if err != nil {
		t.Fatalf("CreateSIEMSink: %v", err)
	}
	disabledCollector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("disabled SIEM sink received a scheduled delivery")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer disabledCollector.Close()
	if _, err := st.CreateSIEMSink(ctx, store.SIEMSink{
		OrgID: owner.OrgID, Name: "disabled-wh", Mode: "webhook", Endpoint: disabledCollector.URL, Enabled: false,
	}); err != nil {
		t.Fatalf("CreateSIEMSink disabled: %v", err)
	}

	st.Audit(ctx, owner.OrgID, &owner.ID, "test.scheduled.flush", "seed-1")
	st.Audit(ctx, owner.OrgID, &owner.ID, "test.scheduled.flush", "seed-2")

	// Interval disabled: no delivery.
	offSrv := New(&config.Config{Env: "development", SessionTTL: time.Hour, SIEMFlushInterval: 0}, st, cipher, zap.NewNop(), nil)
	if err := offSrv.ProcessDueSIEMFlush(ctx); err != nil {
		t.Fatalf("ProcessDueSIEMFlush disabled: %v", err)
	}
	if got := count(); got != 0 {
		t.Fatalf("disabled interval delivered %d batches, want 0", got)
	}

	// Enabled: delivers pending events and advances the cursor.
	onSrv := New(&config.Config{Env: "development", SessionTTL: time.Hour, SIEMFlushInterval: time.Minute}, st, cipher, zap.NewNop(), nil)
	if err := onSrv.ProcessDueSIEMFlush(ctx); err != nil {
		t.Fatalf("ProcessDueSIEMFlush: %v", err)
	}
	if got := count(); got < 1 {
		t.Fatalf("scheduled flush delivered %d batches, want >=1", got)
	}
	joined := ""
	for _, b := range bodies {
		joined += b
	}
	if !strings.Contains(joined, "test.scheduled.flush") {
		t.Fatalf("delivered payload missing seeded audit action: %s", joined[:min(len(joined), 300)])
	}
	updated, err := st.SIEMSinkByID(ctx, owner.OrgID, sink.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.DeliveredCount < 2 {
		t.Fatalf("delivered_count=%d, want >=2 seeded events", updated.DeliveredCount)
	}
	if updated.LastError != "" {
		t.Fatalf("last_error=%q, want empty", updated.LastError)
	}

	// Immediate repeat tick is gated by the interval: no new delivery
	// even though the scheduled-flush audit event itself is pending.
	before := count()
	if err := onSrv.ProcessDueSIEMFlush(ctx); err != nil {
		t.Fatalf("ProcessDueSIEMFlush gated: %v", err)
	}
	if got := count(); got != before {
		t.Fatalf("gated tick delivered (before=%d after=%d), want no-op", before, got)
	}
}
