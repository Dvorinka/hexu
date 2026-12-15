//go:build dbtest

package store

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestOIDCProviderLifecycleAndJIT(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, _ := newDBTestOrgAndUser(t, st, ctx)
	prov, err := st.CreateOIDCProvider(ctx, OIDCProvider{
		OrgID: orgID, Slug: "corp-" + uuid.NewString()[:6], DisplayName: "Corp", IssuerURL: "https://example.com",
		ClientID: "cid", ClientSecretCT: []byte{1, 2}, ClientSecretNonce: []byte{3}, Scopes: []string{"openid"},
		JITEnabled: true, DefaultRole: "member", GroupClaim: "groups", GroupTeamMap: json.RawMessage(`{}`), Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Auth state single-use.
	err = st.CreateOIDCAuthState(ctx, "state-"+uuid.NewString(), orgID, prov.ID, "verifier", "nonce", "/", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	// JIT provision.
	user, err := st.JITProvisionUser(ctx, orgID, "jit-"+prov.Slug+"@example.invalid", "JIT User", "unused-hash", "member")
	if err != nil {
		t.Fatal(err)
	}
	if user.OrgID != orgID {
		t.Fatalf("org mismatch %v", user.OrgID)
	}
	if err := st.UpsertExternalIdentity(ctx, orgID, user.ID, prov.ID, "sub-1", user.Email); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ExternalIdentityBySubject(ctx, prov.ID, "sub-1"); err != nil {
		t.Fatal(err)
	}
	// Sessions inventory.
	s1, s2 := "hash-"+uuid.NewString(), "hash-"+uuid.NewString()
	if err := st.CreateSessionWithMeta(ctx, user.ID, s1, time.Now().Add(time.Hour), "ua-1", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSessionWithMeta(ctx, user.ID, s2, time.Now().Add(time.Hour), "ua-2", "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	sessions, err := st.ListSessions(ctx, user.ID, s1)
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 2 {
		t.Fatalf("sessions=%d", len(sessions))
	}
	current := 0
	for _, s := range sessions {
		if s.Current {
			current++
		}
	}
	if current != 1 {
		t.Fatalf("current markers=%d", current)
	}
	if err := st.RevokeAllSessionsExcept(ctx, user.ID, s1); err != nil {
		t.Fatal(err)
	}
	sessions, _ = st.ListSessions(ctx, user.ID, s1)
	if len(sessions) != 1 {
		t.Fatalf("after revoke-all sessions=%d", len(sessions))
	}
	if err := st.DeleteOIDCProvider(ctx, orgID, prov.ID); err != nil {
		t.Fatal(err)
	}
}
