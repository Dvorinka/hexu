//go:build dbtest

package store

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
)

func TestTeamsOrgMembersAndProjectACLsDB(t *testing.T) {
	st, ctx := openDBTestStore(t)
	orgID, ownerID := newDBTestOrgAndUser(t, st, ctx)
	otherOrgID, _ := newDBTestOrgAndUser(t, st, ctx)

	alice, err := st.CreateOrgMember(ctx, orgID, "alice-"+orgID.String()[:8]+"@example.invalid", "Alice Sec", "hash", "member")
	if err != nil {
		t.Fatalf("CreateOrgMember alice: %v", err)
	}
	bob, err := st.CreateOrgMember(ctx, orgID, "bob-"+orgID.String()[:8]+"@example.invalid", "Bob Dev", "hash", "member")
	if err != nil {
		t.Fatalf("CreateOrgMember bob: %v", err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = st.pool.Exec(bg, `DELETE FROM users WHERE id IN ($1,$2)`, alice.UserID, bob.UserID)
	})

	// Duplicate email must fail with ErrExists.
	if _, err := st.CreateOrgMember(ctx, orgID, alice.Email, "Dup", "hash", "member"); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate email err = %v, want ErrExists", err)
	}

	// Cannot demote the sole owner.
	if _, err := st.UpdateOrgMemberRole(ctx, orgID, ownerID, "owner", "admin"); !errors.Is(err, ErrConflict) {
		t.Fatalf("demote last owner err = %v, want ErrConflict", err)
	}

	// Promote alice to admin and back to member.
	if promoted, err := st.UpdateOrgMemberRole(ctx, orgID, alice.UserID, "admin", "admin"); err != nil || promoted.Role != "admin" {
		t.Fatalf("promote alice = (%+v, %v)", promoted, err)
	}
	if demoted, err := st.UpdateOrgMemberRole(ctx, orgID, alice.UserID, "admin", "member"); err != nil || demoted.Role != "member" {
		t.Fatalf("demote alice = (%+v, %v)", demoted, err)
	}

	projOpen := newDBTestProject(t, st, ctx, orgID, "open-repo", "active")
	projSec := newDBTestProject(t, st, ctx, orgID, "sec-repo", "active")
	otherProj := newDBTestProject(t, st, ctx, otherOrgID, "other-org", "active")

	teamRead, err := st.CreateTeam(ctx, orgID, "appsec-readers", "AppSec Readers", "read access", &ownerID)
	if err != nil {
		t.Fatalf("CreateTeam read: %v", err)
	}
	teamMaint, err := st.CreateTeam(ctx, orgID, "appsec-maintainers", "AppSec Maintainers", "maintain access", &ownerID)
	if err != nil {
		t.Fatalf("CreateTeam maintain: %v", err)
	}
	if _, err := st.CreateTeam(ctx, orgID, "appsec-readers", "Duplicate", "", &ownerID); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate slug err = %v, want ErrExists", err)
	}

	// Cross-org grants and memberships must fail ErrNotFound.
	if _, err := st.UpsertTeamProjectGrant(ctx, orgID, teamRead.ID, otherProj.ID, "read", &ownerID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-org project grant err = %v, want ErrNotFound", err)
	}
	if _, err := st.UpsertTeamMember(ctx, otherOrgID, teamRead.ID, alice.UserID, "member"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-org team member err = %v, want ErrNotFound", err)
	}

	// Add alice to both teams, grant read + maintain on projSec so effective perm resolves to maintain.
	if _, err := st.UpsertTeamMember(ctx, orgID, teamRead.ID, alice.UserID, "member"); err != nil {
		t.Fatalf("UpsertTeamMember read: %v", err)
	}
	if _, err := st.UpsertTeamMember(ctx, orgID, teamMaint.ID, alice.UserID, "maintainer"); err != nil {
		t.Fatalf("UpsertTeamMember maint: %v", err)
	}
	if _, err := st.UpsertTeamProjectGrant(ctx, orgID, teamRead.ID, projSec.ID, "read", &ownerID); err != nil {
		t.Fatalf("grant read: %v", err)
	}
	if _, err := st.UpsertTeamProjectGrant(ctx, orgID, teamMaint.ID, projSec.ID, "maintain", &ownerID); err != nil {
		t.Fatalf("grant maintain: %v", err)
	}

	// Unrestricted project stays triage for everyone; restricted project resolves highest granted rank vs none.
	for _, tc := range []struct {
		name     string
		userID   uuid.UUID
		projID   uuid.UUID
		wantPerm string
	}{
		{"alice open", alice.UserID, projOpen.ID, "triage"},
		{"bob open", bob.UserID, projOpen.ID, "triage"},
		{"alice restricted highest", alice.UserID, projSec.ID, "maintain"},
		{"bob restricted denied", bob.UserID, projSec.ID, "none"},
	} {
		perm, exists, err := st.EffectiveProjectPermission(ctx, orgID, tc.userID, tc.projID)
		if err != nil || !exists || perm != tc.wantPerm {
			t.Fatalf("%s = (perm=%q, exists=%v, err=%v), want %q", tc.name, perm, exists, err, tc.wantPerm)
		}
	}

	aliceVisible, err := st.VisibleProjectsForUser(ctx, orgID, alice.UserID)
	if err != nil || len(aliceVisible) != 2 {
		t.Fatalf("VisibleProjectsForUser alice = (%d, %v), want 2", len(aliceVisible), err)
	}
	bobVisible, err := st.VisibleProjectsForUser(ctx, orgID, bob.UserID)
	if err != nil || len(bobVisible) != 1 || bobVisible[0].ID != projOpen.ID {
		t.Fatalf("VisibleProjectsForUser bob = (%+v, %v), want only projOpen", bobVisible, err)
	}

	// PortfolioReport respects WithProjectViewer context ACL filtering.
	unfilteredPortfolio, err := st.PortfolioReport(ctx, orgID)
	if err != nil || len(unfilteredPortfolio.Projects) != 2 {
		t.Fatalf("unfiltered PortfolioReport = (%d, %v), want 2", len(unfilteredPortfolio.Projects), err)
	}
	alicePortfolio, err := st.PortfolioReport(WithProjectViewer(ctx, alice.UserID), orgID)
	if err != nil || len(alicePortfolio.Projects) != 2 {
		t.Fatalf("alice PortfolioReport = (%d, %v), want 2", len(alicePortfolio.Projects), err)
	}
	bobPortfolio, err := st.PortfolioReport(WithProjectViewer(ctx, bob.UserID), orgID)
	if err != nil || len(bobPortfolio.Projects) != 1 || bobPortfolio.Projects[0].ProjectID != projOpen.ID {
		t.Fatalf("bob PortfolioReport = (%+v, %v), want only projOpen", bobPortfolio.Projects, err)
	}

	// Team detail counts + cleanup paths.
	loaded, members, grants, err := st.TeamByID(ctx, orgID, teamMaint.ID)
	if err != nil || loaded.MemberCount != 1 || loaded.ProjectCount != 1 || len(members) != 1 || len(grants) != 1 {
		t.Fatalf("TeamByID = (%+v, m=%d, g=%d, err=%v)", loaded, len(members), len(grants), err)
	}
	if err := st.DeleteTeamProjectGrant(ctx, orgID, teamMaint.ID, projSec.ID); err != nil {
		t.Fatalf("DeleteTeamProjectGrant: %v", err)
	}
	permAfterDrop, _, err := st.EffectiveProjectPermission(ctx, orgID, alice.UserID, projSec.ID)
	if err != nil || permAfterDrop != "read" {
		t.Fatalf("alice perm after maintain revoke = (%q, %v), want read", permAfterDrop, err)
	}
	if err := st.RemoveTeamMember(ctx, orgID, teamRead.ID, alice.UserID); err != nil {
		t.Fatalf("RemoveTeamMember: %v", err)
	}
	if err := st.DeleteTeam(ctx, orgID, teamMaint.ID); err != nil {
		t.Fatalf("DeleteTeam: %v", err)
	}
}
