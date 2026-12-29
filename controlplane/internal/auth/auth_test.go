package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordHashAndVerify(t *testing.T) {
	if err := ValidatePassword("short"); err == nil {
		t.Fatal("short password should fail validation")
	}
	if err := ValidatePassword("correct horse battery"); err != nil {
		t.Fatalf("valid password rejected: %v", err)
	}
	h1, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	h2, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if h1 == h2 {
		t.Fatal("hashes should use different salts")
	}
	if !strings.HasPrefix(h1, "scrypt$16384$8$1$") {
		t.Fatalf("unexpected hash format: %q", h1)
	}
	if !VerifyPassword("correct horse battery", h1) {
		t.Fatal("correct password rejected")
	}
	if VerifyPassword("wrong password here", h1) {
		t.Fatal("wrong password accepted")
	}
	for _, bad := range []string{"", "plain", "scrypt$1$2", "scrypt$x$8$1$abc$def", "scrypt$16384$8$1$!!!$!!!"} {
		if VerifyPassword("correct horse battery", bad) {
			t.Fatalf("malformed hash accepted: %q", bad)
		}
	}
}

func TestTokensAndIDs(t *testing.T) {
	raw, err := NewSessionToken()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(raw, "aegis_sess_") || len(raw) < 40 {
		t.Fatalf("unexpected session token: %q", raw)
	}
	if HashToken(raw) == raw || len(HashToken(raw)) != 64 {
		t.Fatal("token hash should be sha256 hex")
	}
	apiRaw, id, err := NewAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(apiRaw, "aegis_") || strings.HasPrefix(apiRaw, "aegis_sess_") {
		t.Fatalf("unexpected api token: %q", apiRaw)
	}
	if !strings.HasPrefix(id, "tok_") || TokenIDFromHash(HashToken(apiRaw)) != id {
		t.Fatalf("token id mismatch: %q vs %q", id, TokenIDFromHash(HashToken(apiRaw)))
	}
	uid, err := NewUserID()
	if err != nil || !strings.HasPrefix(uid, "usr_") {
		t.Fatalf("unexpected user id: %q %v", uid, err)
	}
}

func TestRBAC(t *testing.T) {
	cases := []struct {
		role string
		perm Permission
		want bool
	}{
		{RoleViewer, PermRead, true},
		{RoleViewer, PermRun, false},
		{RoleViewer, PermApprove, false},
		{RoleOperator, PermRun, true},
		{RoleOperator, PermTransition, true},
		{RoleOperator, PermApprove, false},
		{RoleApprover, PermApprove, true},
		{RoleApprover, PermTransition, true},
		{RoleApprover, PermRun, false},
		{RoleAdmin, PermAdmin, true},
		{RoleAdmin, PermRun, true},
		{"unknown", PermRead, false},
		{"", PermRead, false},
	}
	for _, c := range cases {
		if got := Allowed(c.role, c.perm); got != c.want {
			t.Errorf("Allowed(%q,%q)=%v want %v", c.role, c.perm, got, c.want)
		}
	}
}

func TestEffectiveRoleScopes(t *testing.T) {
	role, tenant, err := EffectiveRole(RoleAdmin, nil)
	if err != nil || role != RoleAdmin || tenant != "default" {
		t.Fatalf("plain admin: %q %q %v", role, tenant, err)
	}
	role, tenant, err = EffectiveRole(RoleAdmin, []string{"viewer", "tenant:acme"})
	if err != nil || role != RoleViewer || tenant != "acme" {
		t.Fatalf("scoped viewer: %q %q %v", role, tenant, err)
	}
	if _, _, err := EffectiveRole(RoleViewer, []string{"admin"}); err == nil {
		t.Fatal("viewer should not be able to get admin scope")
	}
	if _, _, err := EffectiveRole(RoleAdmin, []string{"superuser"}); err == nil {
		t.Fatal("unknown scope should be rejected")
	}
	if _, _, err := EffectiveRole(RoleAdmin, []string{"tenant:bad/id"}); err == nil {
		t.Fatal("bad tenant scope should be rejected")
	}
}

func TestCredentialsExpired(t *testing.T) {
	now := time.Now()
	past := now.Add(-time.Second)
	future := now.Add(time.Hour)
	if CredentialsExpired(now, &future, nil) {
		t.Fatal("future expiry should be valid")
	}
	if !CredentialsExpired(now, &past, nil) {
		t.Fatal("past expiry should be expired")
	}
	if CredentialsExpired(now, nil, nil) {
		t.Fatal("no expiry should be valid")
	}
	if !CredentialsExpired(now, &future, &past) {
		t.Fatal("revoked credentials should be expired")
	}
}
