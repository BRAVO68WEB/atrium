package service

import (
	"path/filepath"
	"testing"

	"github.com/bravo68web/atrium/internal/database"
	"github.com/bravo68web/atrium/internal/repository"
)

func TestConsentScopesStayOnTheToken(t *testing.T) {
	db, err := database.New(filepath.Join(t.TempDir(), "access.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(); err != nil {
		t.Fatal(err)
	}
	access := NewAccessService(repository.NewRoleRepository(db), nil, nil, nil)
	got, err := access.Narrow("user-1", "", []string{"openid", TokenVaultScope, ScopeConsentClaim, "projects:read"})
	if err != nil {
		t.Fatal(err)
	}
	if joinScopes(got) != "openid token_vault scope_consent" {
		t.Fatalf("narrow %v", got)
	}
}
