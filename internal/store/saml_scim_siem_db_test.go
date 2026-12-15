//go:build dbtest

package store

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestSAMLSCIMSIEMLifecycle(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, userID := newDBTestOrgAndUser(t, st, ctx)

	// SAML provider + auth state single-use + identity.
	prov, err := st.CreateSAMLProvider(ctx, SAMLProvider{
		OrgID: orgID, Slug: "corp-" + uuid.NewString()[:6], DisplayName: "Corp",
		IdPEntityID: "https://idp.example.com", IdPSSOURL: "https://idp.example.com/sso",
		IdPCertificatePEM: "-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----",
		JITEnabled:        true, DefaultRole: "member", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if prov.DefaultRole != "member" || prov.AttributeEmail != "email" {
		t.Fatalf("defaults: %+v", prov)
	}
	reqID := "_req-" + uuid.NewString()
	if err := st.CreateSAMLAuthState(ctx, reqID, orgID, prov.ID, "/dash", time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	state, err := st.ConsumeSAMLAuthState(ctx, reqID)
	if err != nil || state.RedirectTo != "/dash" {
		t.Fatalf("consume state: %v %+v", err, state)
	}
	if _, err := st.ConsumeSAMLAuthState(ctx, reqID); err == nil {
		t.Fatal("state must be single-use")
	}
	if err := st.UpsertSAMLIdentity(ctx, orgID, userID, prov.ID, "subject-1", "a@example.invalid"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SAMLIdentityBySubject(ctx, prov.ID, "subject-1"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteSAMLProvider(ctx, orgID, prov.ID); err != nil {
		t.Fatal(err)
	}

	// SCIM token lifecycle.
	tok, err := st.CreateSCIMToken(ctx, orgID, "provisioner", "hash-"+uuid.NewString(), "hexu_scim_ab", &userID)
	if err != nil {
		t.Fatal(err)
	}
	found, err := st.SCIMTokenByHash(ctx, tok.TokenHash)
	if err != nil || found.ID != tok.ID {
		t.Fatalf("by hash: %v %+v", err, found)
	}
	if err := st.TouchSCIMToken(ctx, tok.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeSCIMToken(ctx, orgID, tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SCIMTokenByHash(ctx, tok.TokenHash); err == nil {
		t.Fatal("revoked token must not resolve")
	}

	// SCIM user deactivate/reactivate.
	jitUser, err := st.JITProvisionUser(ctx, orgID, "scim-"+uuid.NewString()[:6]+"@example.invalid", "SCIM User", "unused", "member")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.DeactivateSCIMUser(ctx, orgID, jitUser.ID, false); err != nil {
		t.Fatal(err)
	}
	rec, err := st.SCIMUserByID(ctx, orgID, jitUser.ID)
	if err != nil || rec.Active() {
		t.Fatalf("deactivated rec: %v %+v", err, rec)
	}
	if _, err := st.ReactivateSCIMUser(ctx, orgID, jitUser.ID); err != nil {
		t.Fatal(err)
	}
	if rec, _ = st.SCIMUserByID(ctx, orgID, jitUser.ID); !rec.Active() {
		t.Fatal("reactivated user must be active")
	}

	// SIEM sink cursor semantics.
	sink, err := st.CreateSIEMSink(ctx, SIEMSink{
		OrgID: orgID, Name: "wh", Mode: "webhook", Endpoint: "https://example.com/hook",
		HeadersJSON: json.RawMessage(`{}`), Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	st.Audit(ctx, orgID, &userID, "test.event.one", "one")
	st.Audit(ctx, orgID, &userID, "test.event.two", "two")
	events, err := st.AuditEventsAfterCursor(ctx, orgID, nil, nil, 200)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) < 2 {
		t.Fatalf("events=%d", len(events))
	}
	// Ascending deterministic order.
	for i := 1; i < len(events); i++ {
		if events[i].CreatedAt.Before(events[i-1].CreatedAt) {
			t.Fatalf("not ascending at %d", i)
		}
	}
	last := events[len(events)-1]
	// Error must not advance cursor.
	if err := st.RecordSIEMError(ctx, orgID, sink.ID, "boom"); err != nil {
		t.Fatal(err)
	}
	afterErr, _ := st.SIEMSinkByID(ctx, orgID, sink.ID)
	if afterErr.CursorEventID != nil || afterErr.LastError != "boom" {
		t.Fatalf("after error: %+v", afterErr)
	}
	if err := st.AdvanceSIEMCursor(ctx, orgID, sink.ID, last, len(events)); err != nil {
		t.Fatal(err)
	}
	after, _ := st.SIEMSinkByID(ctx, orgID, sink.ID)
	if after.CursorEventID == nil || *after.CursorEventID != last.ID || after.DeliveredCount != int64(len(events)) || after.LastError != "" {
		t.Fatalf("after advance: %+v", after)
	}
	rest, err := st.AuditEventsAfterCursor(ctx, orgID, after.CursorCreatedAt, after.CursorEventID, 200)
	if err != nil {
		t.Fatal(err)
	}
	if len(rest) != 0 {
		t.Fatalf("cursor must exclude delivered, got %d", len(rest))
	}
	if err := st.DeleteSIEMSink(ctx, orgID, sink.ID); err != nil {
		t.Fatal(err)
	}
}
