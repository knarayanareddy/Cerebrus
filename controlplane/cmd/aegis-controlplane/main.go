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
	"aegis-controlplane/internal/auth"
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
	for _, candidate := range []string{"migrations", "../migrations", "../../migrations"} {
		if st, err := os.Stat(candidate); err == nil {
			if st.IsDir() {
				if files, err := migrationFiles(candidate); err == nil && len(files) > 0 {
					return candidate
				}
				continue
			}
			return candidate
		}
	}
	return ""
}

// migrationFiles returns the ordered SQL files for a migration file or
// directory path.  A directory is read in sorted file-name order so
// 0001_init.sql is applied before 0002_job_fence.sql (and so on).
func migrationFiles(path string) ([]string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return []string{path}, nil
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		files = append(files, path+"/"+entry.Name())
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no .sql migrations in %s", path)
	}
	return files, nil
}

func runHealthcheck() int {
	url := strings.TrimSpace(os.Getenv("AEGIS_HEALTHCHECK_URL"))
	if url == "" {
		url = "http://127.0.0.1:8080/healthz"
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(runHealthcheck())
	}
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
	cfg.MetricsToken = os.Getenv("AEGIS_METRICS_TOKEN")
	if raw := strings.TrimSpace(os.Getenv("AEGIS_MFA_KEY")); raw != "" {
		mfaKey, err := auth.ParseMFAKey(raw)
		if err != nil {
			logger.Printf("{\"level\":\"error\",\"msg\":\"invalid AEGIS_MFA_KEY\",\"ts\":%q}", time.Now().UTC().Format(time.RFC3339Nano))
			os.Exit(2)
		}
		cfg.MFAKey = mfaKey
	}
	for _, cidr := range strings.Split(os.Getenv("AEGIS_TRUSTED_PROXY_CIDRS"), ",") {
		if text := strings.TrimSpace(cidr); text != "" {
			cfg.TrustedProxyCIDRs = append(cfg.TrustedProxyCIDRs, text)
		}
	}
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
		files, err := migrationFiles(migrations)
		if err != nil {
			logger.Printf("{\"level\":\"error\",\"msg\":\"migration list failed\",\"path\":%q,\"error\":%q}", migrations, err.Error())
			os.Exit(1)
		}
		for _, file := range files {
			if err := pg.ApplyMigrationsFile(ctx, file); err != nil {
				logger.Printf("{\"level\":\"error\",\"msg\":\"migration failed\",\"path\":%q}", file)
				os.Exit(1)
			}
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
