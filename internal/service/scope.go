package service

import (
	"strings"

	"github.com/bravo68web/atrium/internal/telemetry"
	"github.com/bravo68web/atrium/pkg/crypto"
)

const ManagementScope = "management"

const (
	TokenVaultScope   = "token_vault"
	ScopeConsentClaim = "scope_consent"
	ScopeConsentValue = "selected"
)

func ScopeLabel(scope string) string {
	defer telemetry.Step("service.ScopeLabel")()
	switch scope {
	case "openid":
		return "Sign you in"
	case "profile":
		return "Read your profile"
	case "email":
		return "Read your email address"
	case "offline_access":
		return "Stay signed in"
	case TokenVaultScope:
		return "Provide agent access to Token Vault"
	default:
		return scope
	}
}

func OptionalScope(scope string) bool {
	defer telemetry.Step("service.OptionalScope")()
	return scope == TokenVaultScope
}

func InternalScope(scope string) bool {
	defer telemetry.Step("service.InternalScope")()
	return scope == ScopeConsentClaim
}

func IncludesOptional(scopes []string) bool {
	defer telemetry.Step("service.IncludesOptional")()
	for _, scope := range scopes {
		if OptionalScope(scope) {
			return true
		}
	}
	return false
}

// GrantScopes keeps every requested scope the user cannot turn off.
// An optional scope is kept only when the submitted values include it.
// Submitted values outside the request are ignored.
func GrantScopes(requested, submitted []string) []string {
	defer telemetry.Step("service.GrantScopes")()
	chosen := map[string]struct{}{}
	for _, scope := range submitted {
		scope = strings.TrimSpace(scope)
		if scope != "" {
			chosen[scope] = struct{}{}
		}
	}
	out := make([]string, 0, len(requested))
	seen := map[string]struct{}{}
	for _, scope := range requested {
		scope = strings.TrimSpace(scope)
		if scope == "" || InternalScope(scope) {
			continue
		}
		if _, ok := seen[scope]; ok {
			continue
		}
		seen[scope] = struct{}{}
		if OptionalScope(scope) {
			if _, ok := chosen[scope]; !ok {
				continue
			}
		}
		out = append(out, scope)
	}
	return out
}

func WithScopeConsent(scopes []string) []string {
	defer telemetry.Step("service.WithScopeConsent")()
	if HasScope(scopes, ScopeConsentClaim) {
		return scopes
	}
	out := make([]string, len(scopes)+1)
	copy(out, scopes)
	out[len(scopes)] = ScopeConsentClaim
	return out
}

func PublicScopes(scopes []string) []string {
	defer telemetry.Step("service.PublicScopes")()
	if len(scopes) == 0 {
		return scopes
	}
	out := make([]string, 0, len(scopes))
	seen := map[string]struct{}{}
	for _, scope := range scopes {
		scope = strings.TrimSpace(scope)
		if scope == "" || InternalScope(scope) {
			continue
		}
		if _, ok := seen[scope]; ok {
			continue
		}
		seen[scope] = struct{}{}
		out = append(out, scope)
	}
	return out
}

func PresentScope(scope string) string {
	defer telemetry.Step("service.PresentScope")()
	return strings.Join(PublicScopes(strings.Fields(scope)), " ")
}

func SameScopeSet(a, b []string) bool {
	defer telemetry.Step("service.SameScopeSet")()
	left := PublicScopes(a)
	right := PublicScopes(b)
	if len(left) != len(right) {
		return false
	}
	seen := map[string]struct{}{}
	for _, scope := range left {
		seen[scope] = struct{}{}
	}
	for _, scope := range right {
		if _, ok := seen[scope]; !ok {
			return false
		}
	}
	return true
}

func SplitScopeConsent(scope string) (string, bool) {
	defer telemetry.Step("service.SplitScopeConsent")()
	parts := strings.Fields(scope)
	return strings.Join(PublicScopes(parts), " "), HasScope(parts, ScopeConsentClaim)
}

func StripManagement(scopes []string) []string {
	defer telemetry.Step("service.StripManagement")()
	if len(scopes) == 0 {
		return scopes
	}
	out := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if s != ManagementScope {
			out = append(out, s)
		}
	}
	return out
}

func HasScope(scopes []string, want string) bool {
	defer telemetry.Step("service.HasScope")()
	for _, s := range scopes {
		if s == want {
			return true
		}
	}
	return false
}

func HasGrant(grants []string, want string) bool {
	defer telemetry.Step("service.HasGrant")()
	for _, g := range grants {
		if g == want {
			return true
		}
	}
	return false
}

func AllowedScopes(requested string, clientScopes []string) ([]string, error) {
	defer telemetry.Step("service.AllowedScopes")()
	scopes := crypto.NormalizeScopes(requested)
	if len(scopes) == 0 {
		out := make([]string, len(clientScopes))
		copy(out, clientScopes)
		return out, nil
	}
	allowed := make(map[string]struct{}, len(clientScopes))
	for _, s := range clientScopes {
		allowed[s] = struct{}{}
	}
	for _, s := range scopes {
		if _, ok := allowed[s]; !ok {
			return nil, errInvalidScope(s)
		}
	}
	return scopes, nil
}

type scopeError string

func (e scopeError) Error() string { return string(e) }

func errInvalidScope(scope string) error {
	defer telemetry.Step("service.errInvalidScope")()
	return scopeError("scope " + scope + " is not allowed for this client")
}
