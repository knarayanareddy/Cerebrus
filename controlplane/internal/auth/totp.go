package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// TOTP parameters (RFC 6238, SHA-1, 6 digits, 30 second period). These are the
// defaults accepted by common authenticator apps. The secret is returned once
// at enrollment and never logged.
const (
	TOTPPeriodSeconds = 30
	TOTPDigits        = 6
	TOTPWindow        = 1
	totpSecretBytes   = 20
)

var totpBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret returns a new random base32 secret (no padding).
func GenerateTOTPSecret() (string, error) {
	buf := make([]byte, totpSecretBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return totpBase32.EncodeToString(buf), nil
}

// TOTPCodeAt returns the six-digit code for one time step.
func TOTPCodeAt(secret string, step int64) (string, error) {
	normalized := strings.ToUpper(strings.TrimSpace(secret))
	if normalized == "" {
		return "", errors.New("empty TOTP secret")
	}
	key, err := totpBase32.DecodeString(normalized)
	if err != nil || len(key) == 0 {
		return "", errors.New("invalid TOTP secret")
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	binaryCode := (uint32(sum[offset])&0x7f)<<24 |
		uint32(sum[offset+1])<<16 |
		uint32(sum[offset+2])<<8 |
		uint32(sum[offset+3])
	mod := uint32(1)
	for i := 0; i < TOTPDigits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", TOTPDigits, binaryCode%mod), nil
}

// VerifyTOTP checks a six-digit code against a +/- one-step window and rejects
// steps at or before lastStep so a code cannot be replayed.
func VerifyTOTP(secret, code string, now time.Time, lastStep int64) (int64, bool) {
	if len(code) != TOTPDigits {
		return 0, false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return 0, false
		}
	}
	current := now.UTC().Unix() / TOTPPeriodSeconds
	for delta := int64(-TOTPWindow); delta <= int64(TOTPWindow); delta++ {
		step := current + delta
		if step <= lastStep || step < 0 {
			continue
		}
		expected, err := TOTPCodeAt(secret, step)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(expected), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
}

// TOTPProvisioningURI returns an otpauth:// URI for authenticator apps.
func TOTPProvisioningURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", strings.ToUpper(strings.TrimSpace(secret)))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(TOTPDigits))
	q.Set("period", fmt.Sprint(TOTPPeriodSeconds))
	return "otpauth://totp/" + label + "?" + q.Encode()
}
