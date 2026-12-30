package auth

import (
	"testing"
	"time"
)

func TestTOTPRFC6238VectorAndReplay(t *testing.T) {
	// RFC 6238 Appendix B SHA-1 test secret is ASCII "12345678901234567890".
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	at59 := time.Unix(59, 0).UTC()
	code, err := TOTPCodeAt(secret, at59.Unix()/TOTPPeriodSeconds)
	if err != nil {
		t.Fatal(err)
	}
	if code != "287082" {
		t.Fatalf("TOTP at T=59 = %q, want 287082", code)
	}
	step, ok := VerifyTOTP(secret, code, at59, 0)
	if !ok || step != 1 {
		t.Fatalf("VerifyTOTP valid code: step=%d ok=%v", step, ok)
	}
	if _, ok := VerifyTOTP(secret, code, at59, step); ok {
		t.Fatal("replayed step must be rejected")
	}
	if _, ok := VerifyTOTP(secret, "000000", at59, 0); ok {
		t.Fatal("wrong code accepted")
	}
	if _, ok := VerifyTOTP(secret, "abc123", at59, 0); ok {
		t.Fatal("non-numeric code accepted")
	}
	// One step of clock drift is accepted.
	next, err := TOTPCodeAt(secret, at59.Unix()/TOTPPeriodSeconds+1)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := VerifyTOTP(secret, next, at59, 0); !ok {
		t.Fatal("one-step window rejected")
	}
}

func TestTOTPSecretGenerationAndProvisioning(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	if len(secret) < 32 {
		t.Fatalf("secret too short: %d", len(secret))
	}
	code, err := TOTPCodeAt(secret, 100)
	if err != nil || len(code) != TOTPDigits {
		t.Fatalf("code=%q err=%v", code, err)
	}
	uri := TOTPProvisioningURI("AEGIS", "alice", secret)
	if uri[:15] != "otpauth://totp/" || len(uri) <= 30 {
		t.Fatalf("bad provisioning uri: %s", uri)
	}
}
