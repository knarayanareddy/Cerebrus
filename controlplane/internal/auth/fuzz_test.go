package auth

import (
	"strings"
	"testing"
)

// FuzzEffectiveRole checks scope handling: a valid result can never exceed
// the user's role, and tenant scopes stay bounded and well-formed.
func FuzzEffectiveRole(f *testing.F) {
	f.Add(RoleAdmin, "")
	f.Add(RoleViewer, "operator")
	f.Add(RoleOperator, "viewer,tenant:acme")
	f.Add(RoleViewer, "tenant:other")
	f.Add(RoleApprover, "tenant:bad/scope")
	f.Add("unknown", "admin")
	f.Add(RoleAdmin, "tenant:")
	f.Add(RoleAdmin, " , , ")
	f.Fuzz(func(t *testing.T, userRole string, scopesRaw string) {
		var scopes []string
		if scopesRaw != "" {
			scopes = strings.Split(scopesRaw, ",")
		}
		role, tenant, err := EffectiveRole(userRole, scopes)
		if err != nil {
			return
		}
		if !ValidRole(userRole) || !ValidRole(role) {
			t.Fatalf("invalid roles accepted: user=%q effective=%q", userRole, role)
		}
		if roleRank[role] > roleRank[userRole] {
			t.Fatalf("privilege escalation: user=%q effective=%q", userRole, role)
		}
		if tenant == "" || len(tenant) > 64 || strings.ContainsAny(tenant, " \t\r\n/") {
			t.Fatalf("invalid tenant returned: %q", tenant)
		}
	})
}

// FuzzValidatePassword checks bounds: accepted passwords stay within the
// documented length range.
func FuzzValidatePassword(f *testing.F) {
	f.Add("")
	f.Add("short")
	f.Add(strings.Repeat("a", MinPasswordLength))
	f.Add(strings.Repeat("a", 1024))
	f.Add(strings.Repeat("a", 1025))
	f.Fuzz(func(t *testing.T, password string) {
		err := ValidatePassword(password)
		if err == nil {
			if len(password) < MinPasswordLength || len(password) > 1024 {
				t.Fatalf("accepted out-of-range password length %d", len(password))
			}
		}
	})
}

// FuzzHashToken checks the token-hash output shape and determinism.
func FuzzHashToken(f *testing.F) {
	f.Add("")
	f.Add("aegis_sess_example")
	f.Add(strings.Repeat("x", 5000))
	f.Fuzz(func(t *testing.T, raw string) {
		first := HashToken(raw)
		second := HashToken(raw)
		if first != second {
			t.Fatal("HashToken is not deterministic")
		}
		if len(first) != 64 {
			t.Fatalf("HashToken length = %d, want 64", len(first))
		}
		id := TokenIDFromHash(first)
		if !strings.HasPrefix(id, "tok_") || len(id) > 20 {
			t.Fatalf("unexpected token id %q", id)
		}
	})
}
