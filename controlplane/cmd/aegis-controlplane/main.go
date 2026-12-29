// Command aegis-controlplane runs the AEGIS control-plane API server.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"aegis-controlplane/internal/api"
	"aegis-controlplane/internal/store"
)

func env(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func findMigrations(explicit string) string {
	if explicit != "" {
		return explicit
	}
	for _, candidate := range []string{"migrations/0001_init.sql", "../migrations/0001_init.sql", "../../migrations/0001_init.sql"} {
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
			return candidate
		}
	}
	return ""
}

func main() {
	logger := log.New(os.Stderr, "", 0)
	dsn := strings.TrimSpace(os.Getenv("AEGIS_DATABASE_URL"))
	if dsn == "" {
		fmt.Fprintln(os.Stderr, "aegis-controlplane: AEGIS_DATABASE_URL is required")
		os.Exit(2)
	}
	cfg := api.DefaultConfig()
	cfg.ListenAddr = env("AEGIS_LISTEN_ADDR", cfg.ListenAddr)
	cfg.ConsoleDir = env("AEGIS_CONSOLE_DIR", cfg.ConsoleDir)
	cfg.RunsDir = env("AEGIS_RUNS_DIR", cfg.RunsDir)
	cfg.BootstrapAdminUser = strings.TrimSpace(os.Getenv("AEGIS_BOOTSTRAP_ADMIN_USER"))
	cfg.BootstrapAdminPassword = os.Getenv("AEGIS_BOOTSTRAP_ADMIN_PASSWORD")
	cfg.DevInsecureHTTP = os.Getenv("AEGIS_INSECURE_HTTP") == "1"

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pg, err := store.OpenPostgres(ctx, dsn)
	if err != nil {
		// Do not print the DSN: it can contain a password.
		logger.Printf("{\"level\":\"error\",\"msg\":\"database connection failed\",\"ts\":%q}", time.Now().UTC().Format(time.RFC3339Nano))
		os.Exit(1)
	}
	defer pg.Close()

	migrations := findMigrations(strings.TrimSpace(os.Getenv("AEGIS_MIGRATIONS_PATH")))
	if migrations != "" {
		if err := pg.ApplyMigrationsFile(ctx, migrations); err != nil {
			logger.Printf("{\"level\":\"error\",\"msg\":\"migration failed\",\"path\":%q}", migrations)
			os.Exit(1)
		}
	} else {
		logger.Printf("{\"level\":\"warn\",\"msg\":\"migrations file not found; assuming the schema already exists\",\"ts\":%q}", time.Now().UTC().Format(time.RFC3339Nano))
	}

	srv := api.New(pg, cfg)
	if err := srv.Bootstrap(ctx); err != nil {
		logger.Printf("{\"level\":\"error\",\"msg\":\"bootstrap failed\",\"error\":%q}", err.Error())
		os.Exit(1)
	}
	if cfg.DevInsecureHTTP {
		logger.Printf("{\"level\":\"warn\",\"msg\":\"AEGIS_INSECURE_HTTP is set; terminate TLS in front of this server\",\"ts\":%q}", time.Now().UTC().Format(time.RFC3339Nano))
	}

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      0, // SSE streams stay open
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()
	logger.Printf("{\"level\":\"info\",\"msg\":\"listening\",\"addr\":%q,\"ts\":%q}", cfg.ListenAddr, time.Now().UTC().Format(time.RFC3339Nano))
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Printf("{\"level\":\"error\",\"msg\":\"server failed\",\"error\":%q}", err.Error())
		os.Exit(1)
	}
}
