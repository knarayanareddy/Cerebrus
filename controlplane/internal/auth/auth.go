// Package auth implements password hashing, opaque tokens, and role checks for
// the AEGIS control plane. Secrets are never logged.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/scrypt"
)

// Roles in increasing privilege order.
const (
	RoleViewer   = "viewer"
	RoleOperator = "operator"
	RoleApprover = "approver"
	RoleAdmin    = "admin"
)

// Permissions.
type Permission string

const (
	PermRead       Permission = "read"
	PermRun        Permission = "run"
	PermTransition Permission = "transition"
	PermApprove    Permission = "approve"
	PermAdmin      Permission = "admin"
)

var roleRank = map[string]int{
	RoleViewer: 1, RoleOperator: 2, RoleApprover: 2, RoleAdmin: 3,
}

// ValidRole reports whether role is one of the four control-plane roles.
func ValidRole(role string) bool {
	_, ok := roleRank[role]
	return ok
}

// Allowed reports whether role may perform perm. Deny by default.
func Allowed(role string, perm Permission) bool {
	switch role {
	case RoleAdmin:
		return true
	case RoleOperator:
		return perm == PermRead || perm == PermRun || perm == PermTransition
	case RoleApprover:
		return perm == PermRead || perm == PermTransition || perm == PermApprove
	case RoleViewer:
		return perm == PermRead
	default:
		return false
	}
}

// Principal is the authenticated caller attached to the request context.
type Principal struct {
	UserID    string
	Username  string
	Role      string
	TenantID  string
	TokenHash string
	IsAPI     bool
}

// Token generation.

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// NewSessionToken returns a raw bearer token. Only HashToken(raw) is stored.
func NewSessionToken() (string, error) {
	raw, err := randomHex(32)
	if err != nil {
		return "", err
	}
	return "aegis_sess_" + raw, nil
}

// NewAPIToken returns a raw API token and its id.
func NewAPIToken() (raw string, id string, err error) {
	h, err := randomHex(32)
	if err != nil {
		return "", "", err
	}
	raw = "aegis_" + h
	hash := HashToken(raw)
	id = "tok_" + hash[:16]
	return raw, id, nil
}

// HashToken is sha256 hex of a bearer token.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// TokenIDFromHash returns the public token id for a stored token hash.
func TokenIDFromHash(hash string) string {
	if len(hash) >= 16 {
		return "tok_" + hash[:16]
	}
	return "tok_" + hash
}

// NewUserID returns a new user id.
func NewUserID() (string, error) {
	h, err := randomHex(10)
	if err != nil {
		return "", err
	}
	return "usr_" + h, nil
}

// Password hashing (scrypt).

const (
	scryptN = 16384
	scryptR = 8
	scryptP = 1
	keyLen  = 32
	saltLen = 16
)

// MinPasswordLength is required for new users and bootstrap.
const MinPasswordLength = 12

// ValidatePassword enforces the minimum length.
func ValidatePassword(password string) error {
	if len(password) < MinPasswordLength {
		return fmt.Errorf("password must be at least %d characters", MinPasswordLength)
	}
	if len(password) > 1024 {
		return errors.New("password is too long")
	}
	return nil
}

// HashPassword returns "scrypt$N$r$p$saltB64$hashB64".
func HashPassword(password string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := scrypt.Key([]byte(password), salt, scryptN, scryptR, scryptP, keyLen)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("scrypt$%d$%d$%d$%s$%s", scryptN, scryptR, scryptP,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// VerifyPassword checks a password against an encoded hash in constant time.
func VerifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "scrypt" {
		return false
	}
	n, err1 := strconv.Atoi(parts[1])
	r, err2 := strconv.Atoi(parts[2])
	p, err3 := strconv.Atoi(parts[3])
	if err1 != nil || err2 != nil || err3 != nil || n <= 0 || r <= 0 || p <= 0 || n > 1<<20 || r > 32 || p > 4 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) == 0 {
		return false
	}
	key, err := scrypt.Key([]byte(password), salt, n, r, p, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(key, want) == 1
}

// CredentialsExpired reports whether a session/token time window has ended.
func CredentialsExpired(now time.Time, expiresAt *time.Time, revokedAt *time.Time) bool {
	if revokedAt != nil {
		return true
	}
	if expiresAt != nil && !now.Before(*expiresAt) {
		return true
	}
	return false
}

// EffectiveRole validates API token scopes against the owning user's role.
// A scope equal to a role name may only reduce (or keep) the user's privilege.
// A "tenant:<id>" scope selects the tenant. Unknown scopes are rejected.
func EffectiveRole(userRole string, scopes []string) (role string, tenant string, err error) {
	role = userRole
	tenant = "default"
	if !ValidRole(userRole) {
		return "", "", errors.New("invalid user role")
	}
	for _, raw := range scopes {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, "tenant:") {
			t := strings.TrimPrefix(s, "tenant:")
			if t == "" || len(t) > 64 || strings.ContainsAny(t, " \t\r\n/") {
				return "", "", errors.New("invalid tenant scope")
			}
			tenant = t
			continue
		}
		if ValidRole(s) {
			if roleRank[s] > roleRank[userRole] {
				return "", "", errors.New("scope exceeds user role")
			}
			// Choose the most restrictive role named in scopes.
			if roleRank[s] < roleRank[role] || role == userRole {
				role = s
			}
			continue
		}
		return "", "", fmt.Errorf("unknown scope: %s", s)
	}
	return role, tenant, nil
}
