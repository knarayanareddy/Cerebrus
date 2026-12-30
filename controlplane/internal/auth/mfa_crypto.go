package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"strings"
)

// MFAKeyBytes is the required size of the operator-provided MFA encryption key.
const MFAKeyBytes = 32

const mfaCipherPrefix = "enc:v1:"

var mfaCipherAAD = []byte("aegis:mfa:v1")

// ParseMFAKey parses an operator-provided MFA key. Accepted forms are a 32-byte
// key encoded as base64 (standard or raw) or as 64 hex characters. An empty
// value returns (nil, nil): MFA enrollment then fails closed until a key is set.
func ParseMFAKey(raw string) ([]byte, error) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return nil, nil
	}
	var key []byte
	var err error
	if len(text) == MFAKeyBytes*2 {
		if decoded, hexErr := hex.DecodeString(text); hexErr == nil {
			key = decoded
		}
	}
	if key == nil {
		key, err = base64.StdEncoding.DecodeString(text)
		if err != nil {
			key, err = base64.RawStdEncoding.DecodeString(text)
		}
		if err != nil {
			return nil, errors.New("MFA key must be base64 or hex encoded")
		}
	}
	if len(key) != MFAKeyBytes {
		return nil, errors.New("MFA key must decode to 32 bytes")
	}
	return key, nil
}

func newMFAStatusError(message string) error { return errors.New(message) }

// EncryptMFASecret seals a TOTP secret with AES-256-GCM using the operator key.
// Stored values carry a version prefix and never contain the plaintext secret.
func EncryptMFASecret(key []byte, secret string) (string, error) {
	if len(key) != MFAKeyBytes {
		return "", newMFAStatusError("MFA encryption key is not configured or has the wrong size")
	}
	if secret == "" {
		return "", newMFAStatusError("MFA secret must not be empty")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(secret), mfaCipherAAD)
	return mfaCipherPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// DecryptMFASecret opens a stored TOTP secret. Plaintext or malformed values
// fail closed.
func DecryptMFASecret(key []byte, stored string) (string, error) {
	if len(key) != MFAKeyBytes {
		return "", newMFAStatusError("MFA encryption key is not configured or has the wrong size")
	}
	if !strings.HasPrefix(stored, mfaCipherPrefix) {
		return "", newMFAStatusError("stored MFA secret is not encrypted")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, mfaCipherPrefix))
	if err != nil {
		return "", newMFAStatusError("stored MFA secret is malformed")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", newMFAStatusError("stored MFA secret is malformed")
	}
	nonce, ciphertext := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, mfaCipherAAD)
	if err != nil || len(plain) == 0 {
		return "", newMFAStatusError("stored MFA secret could not be decrypted")
	}
	return string(plain), nil
}
