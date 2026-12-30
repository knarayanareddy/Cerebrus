package auth

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestMFAKeyParsingAndSecretEncryption(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	for _, raw := range []string{
		base64.StdEncoding.EncodeToString(key),
		strings.Repeat("30", 32),
	} {
		parsed, err := ParseMFAKey(raw)
		if err != nil || len(parsed) != MFAKeyBytes {
			t.Fatalf("parse %q: %v", raw, err)
		}
	}
	if parsed, err := ParseMFAKey(""); err != nil || parsed != nil {
		t.Fatalf("empty key must parse as nil: %v", err)
	}
	for _, bad := range []string{"not-base64!!!", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if _, err := ParseMFAKey(bad); err == nil {
			t.Fatalf("bad key accepted: %q", bad)
		}
	}

	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := EncryptMFASecret(key, secret)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sealed, "enc:v1:") || strings.Contains(sealed, secret) {
		t.Fatalf("stored value is not an encrypted envelope: %q", sealed)
	}
	plain, err := DecryptMFASecret(key, sealed)
	if err != nil || plain != secret {
		t.Fatalf("decrypt: %q %v", plain, err)
	}
	other := []byte("ffffffffffffffffffffffffffffffff")
	if _, err := DecryptMFASecret(other, sealed); err == nil {
		t.Fatal("wrong key decrypted secret")
	}
	if _, err := DecryptMFASecret(key, secret); err == nil {
		t.Fatal("plaintext stored secret must fail closed")
	}
	tampered := sealed[:len(sealed)-2] + "AA"
	if _, err := DecryptMFASecret(key, tampered); err == nil && tampered != sealed {
		t.Fatal("tampered ciphertext decrypted")
	}
	if _, err := EncryptMFASecret(nil, secret); err == nil {
		t.Fatal("encryption without key must fail")
	}
}
