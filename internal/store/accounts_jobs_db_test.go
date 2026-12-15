//go:build dbtest

package store

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/auth"
)

func TestAccountsSessionsAndAPITokensLifecycle(t *testing.T) {
	st, ctx := openDBTestStore(t)
	suffix := uuid.NewString()[:8]
	orgSlug := "boot-" + suffix
	email := "boot-" + suffix + "@example.invalid"

	pwHash, err := auth.HashPassword("password-1234")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	u1, err := st.Bootstrap(ctx, orgSlug, "Boot Org "+suffix, email, "Boot Admin", pwHash)
	if err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = st.pool.Exec(bg, `DELETE FROM orgs WHERE id=$1`, u1.OrgID)
		_, _ = st.pool.Exec(bg, `DELETE FROM users WHERE id=$1`, u1.ID)
	})
	if u1.Role != "owner" {
		t.Fatalf("bootstrapped user role = %q, want owner", u1.Role)
	}
	// Repeat Bootstrap must be idempotent.
	u2, err := st.Bootstrap(ctx, orgSlug, "Boot Org "+suffix, email, "Boot Admin", pwHash)
	if err != nil {
		t.Fatalf("repeat Bootstrap: %v", err)
	}
	if u2.ID != u1.ID || u2.OrgID != u1.OrgID {
		t.Fatalf("repeat Bootstrap diverged: first=(%s,%s) second=(%s,%s)", u1.ID, u1.OrgID, u2.ID, u2.OrgID)
	}

	// Sessions: valid -> lookup succeeds, delete -> ErrNotFound, expired -> ErrNotFound.
	_, sessHash, err := auth.NewToken("")
	if err != nil {
		t.Fatalf("NewToken session: %v", err)
	}
	if err := st.CreateSession(ctx, u1.ID, sessHash, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	gotUser, err := st.UserBySession(ctx, sessHash)
	if err != nil || gotUser.ID != u1.ID {
		t.Fatalf("UserBySession got=(%v, %v), want %s", gotUser.ID, err, u1.ID)
	}
	if err := st.DeleteSession(ctx, sessHash); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	if _, err := st.UserBySession(ctx, sessHash); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked session lookup err = %v, want ErrNotFound", err)
	}

	_, expiredSessHash, err := auth.NewToken("")
	if err != nil {
		t.Fatalf("NewToken expired session: %v", err)
	}
	if err := st.CreateSession(ctx, u1.ID, expiredSessHash, time.Now().UTC().Add(-time.Minute)); err != nil {
		t.Fatalf("CreateSession (expired): %v", err)
	}
	if _, err := st.UserBySession(ctx, expiredSessHash); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired session lookup err = %v, want ErrNotFound", err)
	}

	// API tokens: active -> resolves with LastUsedAt set; expired -> ErrNotFound; revoke -> once ok, repeat ErrNotFound.
	plainTok, tokHash, err := auth.NewToken(auth.APIPrefix)
	if err != nil {
		t.Fatalf("NewToken API: %v", err)
	}
	future := time.Now().UTC().Add(24 * time.Hour)
	rec, err := st.CreateAPIToken(ctx, u1.ID, "ci-read", auth.TokenPrefix(plainTok), tokHash, []string{"read"}, &future)
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}
	tokUser, tokRow, err := st.UserAndTokenByAPIToken(ctx, tokHash)
	if err != nil || tokUser.ID != u1.ID || tokRow.ID != rec.ID || tokRow.LastUsedAt == nil {
		t.Fatalf("UserAndTokenByAPIToken got user=%v row=%+v err=%v", tokUser.ID, tokRow, err)
	}

	expTok, expTokHash, err := auth.NewToken(auth.APIPrefix)
	if err != nil {
		t.Fatalf("NewToken expired API: %v", err)
	}
	past := time.Now().UTC().Add(-time.Minute)
	if _, err := st.CreateAPIToken(ctx, u1.ID, "expired", auth.TokenPrefix(expTok), expTokHash, []string{"read"}, &past); err != nil {
		t.Fatalf("CreateAPIToken (expired): %v", err)
	}
	if _, _, err := st.UserAndTokenByAPIToken(ctx, expTokHash); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired API token lookup err = %v, want ErrNotFound", err)
	}

	if err := st.RevokeAPIToken(ctx, u1.ID, rec.ID); err != nil {
		t.Fatalf("RevokeAPIToken: %v", err)
	}
	if err := st.RevokeAPIToken(ctx, u1.ID, rec.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("repeat RevokeAPIToken err = %v, want ErrNotFound", err)
	}
	if _, _, err := st.UserAndTokenByAPIToken(ctx, tokHash); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked API token lookup err = %v, want ErrNotFound", err)
	}
}

func TestJobsPriorityConcurrentClaimAndRetry(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgA, _ := newDBTestOrgAndUser(t, st, ctx)
	orgB, _ := newDBTestOrgAndUser(t, st, ctx)

	// Negative priorities ensure our test jobs outrank any unrelated rows in hexu_dbtest.
	lowJob, err := st.EnqueueJob(ctx, orgA, nil, "dbtest.low", json.RawMessage(`{"step":"low"}`), -400)
	if err != nil {
		t.Fatalf("enqueue low job: %v", err)
	}
	highJob, err := st.EnqueueJob(ctx, orgA, nil, "dbtest.high", json.RawMessage(`{"step":"high"}`), -500)
	if err != nil {
		t.Fatalf("enqueue high job: %v", err)
	}

	// Cross-org isolation on JobByID.
	if _, err := st.JobByID(ctx, orgB, highJob.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-org JobByID err = %v, want ErrNotFound", err)
	}

	// Priority ordering: high (-500) must be claimed before low (-400).
	claimed1, err := st.ClaimJob(ctx)
	if err != nil {
		t.Fatalf("first ClaimJob: %v", err)
	}
	if claimed1.ID != highJob.ID {
		t.Fatalf("expected high-priority job %s first, got %s", highJob.ID, claimed1.ID)
	}
	// Retry once with immediate run_at.
	if err := st.FailJob(ctx, highJob.ID, claimed1.LeaseOwner, claimed1.Attempts, "transient error", true, 0); err != nil {
		t.Fatalf("FailJob retry=true: %v", err)
	}
	retried, err := st.JobByID(ctx, orgA, highJob.ID)
	if err != nil || retried.Status != "queued" {
		t.Fatalf("retried job state=(%q, %v), want queued", retried.Status, err)
	}

	// Concurrent claims for the 2 queued jobs must yield both cleanly without duplicates.
	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]Job, 2)
	claimErrs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			j, claimErr := st.ClaimJob(ctx)
			claimErrs[idx] = claimErr
			results[idx] = j
		}(i)
	}
	close(start)
	wg.Wait()
	for i, claimErr := range claimErrs {
		if claimErr != nil {
			t.Fatalf("concurrent ClaimJob %d failed: %v", i, claimErr)
		}
	}
	if results[0].ID == results[1].ID {
		t.Fatalf("concurrent ClaimJob returned duplicate job id %s", results[0].ID)
	}
	claimedByID := map[uuid.UUID]Job{results[0].ID: results[0], results[1].ID: results[1]}
	if _, ok := claimedByID[highJob.ID]; !ok {
		t.Fatalf("concurrent ClaimJob did not claim high job: %v", results)
	}
	if _, ok := claimedByID[lowJob.ID]; !ok {
		t.Fatalf("concurrent ClaimJob did not claim low job: %v", results)
	}
	hi, lo := claimedByID[highJob.ID], claimedByID[lowJob.ID]

	// Complete one with FinishJob and terminate the other with FailJob(retry=false).
	if err := st.FinishJob(ctx, highJob.ID, hi.LeaseOwner, hi.Attempts); err != nil {
		t.Fatalf("FinishJob: %v", err)
	}
	if err := st.FailJob(ctx, lowJob.ID, lo.LeaseOwner, lo.Attempts, "permanent error", false, 0); err != nil {
		t.Fatalf("FailJob retry=false: %v", err)
	}
	doneHigh, err := st.JobByID(ctx, orgA, highJob.ID)
	if err != nil || doneHigh.Status != "succeeded" || doneHigh.Error != "" {
		t.Fatalf("finished job wrong: %+v err=%v", doneHigh, err)
	}
	doneLow, err := st.JobByID(ctx, orgA, lowJob.ID)
	if err != nil || doneLow.Status != "failed" || doneLow.Error != "permanent error" {
		t.Fatalf("failed job wrong: %+v err=%v", doneLow, err)
	}
}
