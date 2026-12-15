//go:build dbtest

package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"
)

func osvRow(id string, modified time.Time, summary string, names ...string) OSVRecordRow {
	raw := []byte(`{"id":"` + id + `","summary":"` + summary + `"}`)
	sum := sha256.Sum256(raw)
	return OSVRecordRow{ID: id, Modified: modified, Raw: raw, SHA256: hex.EncodeToString(sum[:]), Names: names}
}

func TestOSVMirrorLookupReadyAndStaleGuard(t *testing.T) {
	st, ctx := openDBTestStore(t)
	eco := "npm"
	id := "GHSA-mirror-dbtest-1"
	t.Cleanup(func() {
		_, _ = st.pool.Exec(context.Background(), `DELETE FROM osv_record_packages WHERE ecosystem=$1 AND record_id=$2`, eco, id)
		_, _ = st.pool.Exec(context.Background(), `DELETE FROM osv_records WHERE id=$1`, id)
	})

	modified := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	if err := st.UpsertOSVRecords(ctx, eco, []OSVRecordRow{osvRow(id, modified, "newer", "lodash")}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	// An older copy of the same record must not overwrite the newer stored one.
	stale := osvRow(id, modified.Add(-time.Hour), "stale", "lodash")
	if err := st.UpsertOSVRecords(ctx, eco, []OSVRecordRow{stale}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	got, err := st.LookupOSVMirrorPackages(ctx, eco, []string{"lodash"})
	if err != nil {
		t.Fatal(err)
	}
	// The mirror is global (no org scope); other tests may index the same
	// package name, so assert on this test's record id specifically.
	var mine *OSVRecordRow
	for i := range got["lodash"] {
		if got["lodash"][i].ID == id {
			mine = &got["lodash"][i]
		}
	}
	if mine == nil || mine.SHA256 != osvRow(id, modified, "newer", "lodash").SHA256 {
		t.Fatalf("lookup after stale upsert = %+v, want the newer record %s", got["lodash"], id)
	}

	if _, err := st.OSVMirrorEcosystem(ctx, eco); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishOSVMirrorSync(ctx, eco, OSVMirrorSyncResult{Cursor: &modified, Bootstrapped: true, Recount: true}); err != nil {
		t.Fatal(err)
	}
	ready, err := st.ReadyOSVMirrorEcosystems(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !ready[eco] {
		t.Fatalf("ecosystem %s not reported ready: %v", eco, ready)
	}
}
