package api

import (
	"context"
	"errors"
	"strings"

	"aegis-controlplane/internal/auth"
	"aegis-controlplane/internal/store"
)

// Bootstrap creates the first admin user from the environment when the users
// table is empty. It never logs the password.
func (s *Server) Bootstrap(ctx context.Context) error {
	count, err := s.store.CountUsers(ctx)
	if err != nil {
		return err
	}
	user := strings.TrimSpace(s.cfg.BootstrapAdminUser)
	pass := s.cfg.BootstrapAdminPassword
	if count > 0 {
		return nil
	}
	if user == "" && pass == "" {
		s.logLine(map[string]any{"level": "warn", "msg": "no users exist; set AEGIS_BOOTSTRAP_ADMIN_USER and AEGIS_BOOTSTRAP_ADMIN_PASSWORD to create the first admin"})
		return nil
	}
	if user == "" || pass == "" {
		return errors.New("both AEGIS_BOOTSTRAP_ADMIN_USER and AEGIS_BOOTSTRAP_ADMIN_PASSWORD are required together")
	}
	if !usernameRe.MatchString(user) {
		return errors.New("AEGIS_BOOTSTRAP_ADMIN_USER must be 3-64 characters of letters, digits, dot, dash, underscore")
	}
	if err := auth.ValidatePassword(pass); err != nil {
		return errors.New("AEGIS_BOOTSTRAP_ADMIN_PASSWORD: " + err.Error())
	}
	hash, err := auth.HashPassword(pass)
	if err != nil {
		return errors.New("could not hash bootstrap password")
	}
	id, err := auth.NewUserID()
	if err != nil {
		return errors.New("could not create bootstrap user id")
	}
	if err := s.store.CreateUser(ctx, store.User{
		UserID: id, Username: user, Role: auth.RoleAdmin, PasswordHash: hash, CreatedAt: s.now(),
	}); err != nil {
		return errors.New("could not create bootstrap admin user")
	}
	s.logLine(map[string]any{"level": "info", "msg": "bootstrap admin user created", "username": user})
	return nil
}
