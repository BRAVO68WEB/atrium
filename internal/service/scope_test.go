package service

import (
	"strings"
	"testing"
)

func TestGrantScopesKeepsBaselineAndCheckedOptional(t *testing.T) {
	requested := []string{"openid", "profile", "token_vault", ScopeConsentClaim, "token_vault", ""}
	checked := GrantScopes(requested, []string{" token_vault ", "admin"})
	if strings.Join(checked, " ") != "openid profile token_vault" {
		t.Fatalf("checked %v", checked)
	}
	unchecked := GrantScopes(requested, []string{"admin"})
	if strings.Join(unchecked, " ") != "openid profile" {
		t.Fatalf("unchecked %v", unchecked)
	}
	if OptionalScope("openid") || !OptionalScope(TokenVaultScope) {
		t.Fatal("optional set")
	}
	if ScopeLabel(TokenVaultScope) != "Provide agent access to Token Vault" {
		t.Fatalf("label %s", ScopeLabel(TokenVaultScope))
	}
	if !IncludesOptional(requested) || IncludesOptional([]string{"openid"}) {
		t.Fatal("includes optional")
	}
	marked := WithScopeConsent(append([]string{}, unchecked...))
	again := WithScopeConsent(marked)
	if strings.Join(again, " ") != "openid profile "+ScopeConsentClaim {
		t.Fatalf("marker %v", again)
	}
	public, selected := SplitScopeConsent(strings.Join(marked, " "))
	if public != "openid profile" || !selected {
		t.Fatalf("split %q %v", public, selected)
	}
	if PresentScope(strings.Join(marked, " ")) != "openid profile" {
		t.Fatal(PresentScope(strings.Join(marked, " ")))
	}
	if !SameScopeSet(marked, []string{"profile", "openid"}) || SameScopeSet(marked, []string{"openid"}) {
		t.Fatal("set compare")
	}
	if PublicScopes(nil) != nil {
		t.Fatal("nil scopes changed")
	}
}
